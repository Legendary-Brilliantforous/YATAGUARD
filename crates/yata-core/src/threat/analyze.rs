//! File format analysis for the native threat engine: scripts, ELF/PE
//! executables, PDF/OLE/RTF documents, zip/OOXML/tar containers and
//! base64-obfuscated payloads.

use super::signatures::{self, CustomSignatures};
use super::{merge_hit, ContentHit, ThreatClass};
use crate::model::Severity;
use flate2::read::{DeflateDecoder, GzDecoder};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const SCRIPT_EXTS: &[&str] = &[
    "sh", "bash", "zsh", "ksh", "dash", "ash", "fish", "py", "pyw", "pl", "pm", "rb", "php",
    "php3", "php4", "php5", "phtml", "phar", "js", "mjs", "cjs", "jsx", "ts", "tsx", "ps1", "psm1",
    "vbs", "vbe", "bat", "cmd", "hta", "html", "htm", "svg", "jsp", "jspx", "asp", "aspx", "lua",
    "awk", "tcl", "groovy",
];

const SCRIPT_NAMES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zlogin",
    "authorized_keys",
    "rc.local",
    "crontab",
];

const DOC_EXTS: &[&str] = &[
    "pdf", "rtf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "odt",
    "ods", "odp", "msg",
];

const ARCHIVE_EXTS: &[&str] = &[
    "zip", "jar", "war", "ear", "apk", "tar", "docx", "docm", "xlsx", "xlsm", "pptx", "pptm",
    "odt", "ods", "odp",
];

const DANGEROUS_EXTS: &[&str] = &[
    "exe", "scr", "pif", "bat", "cmd", "com", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "ps1", "msi", "lnk",
];

const DECOY_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "jpg", "jpeg", "png", "gif", "txt", "xls", "xlsx", "mp3", "mp4", "zip",
    "rar", "csv",
];

fn extension_lower(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn file_name_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase()
}

fn is_script_name(name: &str) -> bool {
    if SCRIPT_NAMES.contains(&name) {
        return true;
    }
    let ext = name.rsplit('.').next().unwrap_or("");
    SCRIPT_EXTS.contains(&ext)
}

pub fn is_elf(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && bytes.starts_with(b"\x7fELF")
}

pub fn is_pe(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    off + 4 <= bytes.len() && &bytes[off..off + 4] == b"PE\0\0"
}

pub fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06")
}

fn is_ole(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])
}

pub fn is_tar(path: &str, bytes: &[u8]) -> bool {
    if extension_lower(path) == "tar" && bytes.len() >= 512 {
        return true;
    }
    bytes.len() >= 262 && &bytes[257..262] == b"ustar"
}

pub fn is_gzip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1f, 0x8b])
}

pub fn is_archive(path: &str, bytes: &[u8]) -> bool {
    if is_gzip(bytes) || is_zip(bytes) || is_tar(path, bytes) {
        return true;
    }
    ARCHIVE_EXTS.contains(&extension_lower(path).as_str())
}

fn has_script_shebang(bytes: &[u8]) -> bool {
    let trimmed = bytes.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(bytes);
    trimmed.starts_with(b"#!")
}

pub fn is_script(path: &str, bytes: &[u8]) -> bool {
    let name = file_name_lower(path);
    if is_script_name(&name) || has_script_shebang(bytes) {
        return true;
    }
    bytes
        .windows(7)
        .take(512)
        .any(|w| w.eq_ignore_ascii_case(b"<?php"))
}

/// True when the file deserves full reading rather than just a prefix/hash.
pub fn is_candidate(path: &Path, prefix: &[u8]) -> bool {
    let path_str = path.to_string_lossy();
    let ext = extension_lower(&path_str);
    let name = file_name_lower(&path_str);
    is_elf(prefix)
        || (prefix.len() >= 2 && &prefix[0..2] == b"MZ")
        || is_zip(prefix)
        || is_ole(prefix)
        || prefix.starts_with(b"%PDF-")
        || prefix.starts_with(b"{\\rtf")
        || has_script_shebang(prefix)
        || SCRIPT_EXTS.contains(&ext.as_str())
        || DOC_EXTS.contains(&ext.as_str())
        || ARCHIVE_EXTS.contains(&ext.as_str())
        || is_script_name(&name)
        || (prefix.len() >= 262 && &prefix[257..262] == b"ustar")
        || is_persistence_file(&path_str)
}

fn double_extension(name: &str) -> Option<String> {
    let parts: Vec<&str> = name.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let last = parts[parts.len() - 1].to_ascii_lowercase();
    if !DANGEROUS_EXTS.contains(&last.as_str()) {
        return None;
    }
    for part in &parts[..parts.len() - 1] {
        let p = part.to_ascii_lowercase();
        if DECOY_EXTS.contains(&p.as_str()) {
            return Some(format!(".{p}.{last}"));
        }
    }
    None
}

fn suspicious_file_name(name: &str) -> Option<(ThreatClass, &'static str)> {
    for (needle, class, why) in [
        (
            "kinsing",
            ThreatClass::Worm,
            "known Kinsing-family component name",
        ),
        (
            "kdevtmpfsi",
            ThreatClass::Worm,
            "known Kinsing-family component name",
        ),
        (
            "xmrig",
            ThreatClass::Miner,
            "known crypto-miner binary name",
        ),
        (
            "minerd",
            ThreatClass::Miner,
            "known crypto-miner binary name",
        ),
        (
            "cpuminer",
            ThreatClass::Miner,
            "known crypto-miner binary name",
        ),
        (
            "watchbog",
            ThreatClass::Worm,
            "known Watchbog-family component name",
        ),
        ("teamtnt", ThreatClass::Worm, "known TeamTNT component name"),
        (
            "mirai",
            ThreatClass::Worm,
            "known Mirai-family component name",
        ),
        (
            "gafgyt",
            ThreatClass::Worm,
            "known Gafgyt-family component name",
        ),
        (
            "bashlite",
            ThreatClass::Worm,
            "known Bashlite-family component name",
        ),
    ] {
        if name.contains(needle) {
            return Some((class, why));
        }
    }
    None
}

pub(crate) fn analyze_bytes(
    path: &str,
    bytes: &[u8],
    deep: bool,
    allow_binary_rules: bool,
    custom: &CustomSignatures,
    hits: &mut Vec<ContentHit>,
) {
    analyze_inner(path, bytes, deep, allow_binary_rules, custom, hits, 0);
}

#[allow(clippy::too_many_arguments)]
fn analyze_inner(
    path: &str,
    bytes: &[u8],
    deep: bool,
    allow_binary_rules: bool,
    custom: &CustomSignatures,
    hits: &mut Vec<ContentHit>,
    depth: usize,
) {
    let name = file_name_lower(path);
    if let Some(exts) = double_extension(&name) {
        merge_hit(
            hits,
            ContentHit::new(
                "path-double-extension",
                ThreatClass::Trojan,
                Severity::High,
                format!("misleading double extension {exts}"),
            ),
        );
    }
    if let Some((class, why)) = suspicious_file_name(&name) {
        merge_hit(
            hits,
            ContentHit::new("path-malware-name", class, Severity::High, why),
        );
    }

    signatures::scan_byte_signatures(bytes, custom, hits);
    if !custom.hashes.is_empty() && (bytes.len() <= 2 * 1024 * 1024 || deep) {
        signatures::scan_hash_signatures(bytes, custom, hits);
    }

    if is_persistence_file(path) && !looks_binary(bytes) {
        analyze_persistence(bytes, hits);
    }

    if is_elf(bytes) {
        analyze_elf(path, bytes, allow_binary_rules, hits);
    } else if is_pe(bytes) {
        analyze_pe(path, bytes, allow_binary_rules, hits);
    } else if is_gzip(bytes) {
        analyze_gzip(path, bytes, deep, allow_binary_rules, custom, hits, depth);
    } else if is_zip(bytes) {
        analyze_zip(path, bytes, deep, allow_binary_rules, custom, hits, depth);
    } else if is_ole(bytes) {
        analyze_ole(path, bytes, hits);
    } else if bytes.starts_with(b"%PDF-") {
        analyze_pdf(bytes, hits);
    } else if bytes.starts_with(b"{\\rtf") {
        analyze_rtf(bytes, hits);
    } else if is_tar(path, bytes) {
        analyze_tar(path, bytes, deep, allow_binary_rules, custom, hits, depth);
    } else if is_script(path, bytes)
        || (depth == 0 && is_executable_text_file(path) && !looks_binary(bytes))
    {
        analyze_script(path, bytes, deep, custom, hits, depth);
    }
}

/// True for files that define or run commands: systemd units and user units,
/// .desktop autostart entries, cron/init scripts and shell startup files.
fn is_persistence_file(path: &str) -> bool {
    let path_lower = path.to_ascii_lowercase();
    let name = file_name_lower(path);
    let ext = extension_lower(path);
    if matches!(
        ext.as_str(),
        "service" | "timer" | "socket" | "path" | "desktop"
    ) {
        return true;
    }
    if matches!(name.as_str(), "rc.local" | "crontab") {
        return true;
    }
    if path_lower.contains("/cron")
        || path_lower.contains("/init.d/")
        || path_lower.contains("/etc/systemd/")
        || path_lower.contains("/etc/xdg/autostart")
    {
        return true;
    }
    false
}

fn downloads_and_executes(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    let downloads = l.contains("curl ") || l.contains("wget ");
    let pipes = l.contains("| sh")
        || l.contains("| bash")
        || l.contains("|sh")
        || l.contains("|bash")
        || l.contains("sh -c")
        || l.contains("bash -c");
    let base64_pipe = l.contains("base64") && (l.contains("| sh") || l.contains("| bash"));
    downloads && (pipes || base64_pipe)
}

fn persistence_has_temp_path(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("/tmp/")
        || l.contains("/var/tmp/")
        || l.contains("/dev/shm/")
        || l.contains("/run/shm/")
}

/// Scan systemd units, desktop entries and cron/init scripts for command
/// lines that download-and-execute or run programs from temporary storage.
fn analyze_persistence(bytes: &[u8], hits: &mut Vec<ContentHit>) {
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if downloads_and_executes(line) {
            merge_hit(
                hits,
                ContentHit::new(
                    "persistence-download-exec",
                    ThreatClass::Trojan,
                    Severity::Critical,
                    "persistence file downloads and pipes a payload into a shell",
                ),
            );
        }
        if persistence_has_temp_path(line) {
            merge_hit(
                hits,
                ContentHit::new(
                    "persistence-temp-exec",
                    ThreatClass::Trojan,
                    Severity::High,
                    "persistence command line runs a program from temporary storage",
                ),
            );
        }
    }
}

/// Executable regular files that are not ELF/PE may be shebang-less shell or
/// script droppers stored under an arbitrary temporary name.
fn is_executable_text_file(path: &str) -> bool {
    if path.contains('!') {
        return false;
    }
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn analyze_gzip(
    path: &str,
    bytes: &[u8],
    deep: bool,
    allow_binary_rules: bool,
    custom: &CustomSignatures,
    hits: &mut Vec<ContentHit>,
    depth: usize,
) {
    if depth >= 2 {
        return;
    }
    const MAX_DECOMPRESSED: usize = 8 * 1024 * 1024;
    let cap = if deep {
        MAX_DECOMPRESSED
    } else {
        2 * 1024 * 1024
    };
    let mut decoded = Vec::new();
    if GzDecoder::new(bytes)
        .take((cap + 1) as u64)
        .read_to_end(&mut decoded)
        .is_err()
        || decoded.is_empty()
        || decoded.len() > cap
    {
        return;
    }
    let inner_path = format!("{path}!gzip");
    let known_container = is_elf(&decoded)
        || is_pe(&decoded)
        || is_zip(&decoded)
        || is_ole(&decoded)
        || is_gzip(&decoded)
        || is_tar(&inner_path, &decoded)
        || decoded.starts_with(b"%PDF-")
        || decoded.starts_with(b"{\\rtf");
    if !known_container && !looks_binary(&decoded) {
        analyze_script(
            &format!("{inner_path}.sh"),
            &decoded,
            deep,
            custom,
            hits,
            depth + 1,
        );
    } else {
        analyze_inner(
            &inner_path,
            &decoded,
            deep,
            allow_binary_rules,
            custom,
            hits,
            depth + 1,
        );
    }
}

fn looks_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    let non_text = sample
        .iter()
        .filter(|&&b| b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')))
        .count();
    non_text * 20 > sample.len().max(1)
}

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn is_temp_path(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn analyze_elf(path: &str, bytes: &[u8], allow_binary_rules: bool, hits: &mut Vec<ContentHit>) {
    if allow_binary_rules {
        signatures::scan_binary_strings(bytes, hits);
    } else {
        signatures::scan_strong_binary_strings(bytes, hits);
    }

    if signatures::find_subslice(bytes, b"UPX!") {
        merge_hit(
            hits,
            ContentHit::new(
                "packed-upx",
                ThreatClass::Packed,
                if allow_binary_rules {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "executable is packed with UPX-style compression",
            ),
        );
    }

    if allow_binary_rules {
        let executable_top_level = !path.contains('!')
            && std::fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false);
        if !path.contains('!') && is_temp_path(path) && executable_top_level {
            merge_hit(
                hits,
                ContentHit::new(
                    "elf-in-temp",
                    ThreatClass::Trojan,
                    Severity::Medium,
                    "executable binary stored in a temporary directory",
                ),
            );
        }
        if !path.contains('!') && is_temp_path(path) && bytes.len() >= 20 && bytes[16] == 3 {
            // e_type == ET_DYN (3) is a shared object; non-executable shared
            // objects in /tmp are still suspicious (preload-style staging).
            merge_hit(
                hits,
                ContentHit::new(
                    "elf-shared-in-temp",
                    ThreatClass::Trojan,
                    Severity::Medium,
                    "shared object stored in a temporary directory",
                ),
            );
        }
        if bytes.len() >= 64 {
            let class = bytes[4];
            let endian = bytes[6];
            let shoff_zero = match (class, endian) {
                (2, 1) if bytes.len() >= 48 => {
                    u64::from_le_bytes([
                        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45],
                        bytes[46], bytes[47],
                    ]) == 0
                }
                (2, 2) => {
                    u64::from_be_bytes([
                        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45],
                        bytes[46], bytes[47],
                    ]) == 0
                }
                (1, 1) if bytes.len() >= 36 => {
                    u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]) == 0
                }
                (1, 2) => u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]) == 0,
                _ => false,
            };
            let high_entropy =
                bytes.len() > 8192 && entropy(&bytes[..bytes.len().min(1024 * 1024)]) > 7.25;
            if shoff_zero && high_entropy {
                merge_hit(
                    hits,
                    ContentHit::new(
                        "elf-no-sections",
                        ThreatClass::Packed,
                        Severity::Medium,
                        "ELF has no section header table and high entropy (packed or stripped)",
                    ),
                );
            }
        }
        if bytes.len() > 8192 {
            let ent = entropy(&bytes[..bytes.len().min(1024 * 1024)]);
            if ent > 7.25 {
                merge_hit(
                    hits,
                    ContentHit::new(
                        "elf-high-entropy",
                        ThreatClass::Packed,
                        Severity::Medium,
                        format!("high entropy payload ({ent:.2} bits/byte) suggests packing or encryption"),
                    ),
                );
            }
        }
        if signatures::find_subslice(bytes, b"/etc/ld.so.preload") {
            merge_hit(
                hits,
                ContentHit::new(
                    "rootkit-preload-string",
                    ThreatClass::Rootkit,
                    Severity::High,
                    "binary references the dynamic-linker preload file",
                ),
            );
        }
    }
}

fn analyze_pe(path: &str, bytes: &[u8], allow_binary_rules: bool, hits: &mut Vec<ContentHit>) {
    let name = file_name_lower(path);
    let risky_location = is_temp_path(path) || name.starts_with('.');
    let has_double_ext = double_extension(&name).is_some();
    let ext = extension_lower(path);
    if ext != "dll" {
        merge_hit(
            hits,
            ContentHit::new(
                "pe-windows-executable",
                ThreatClass::Suspicious,
                if risky_location || has_double_ext {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "Windows PE executable on a Linux host (common attachment/dropper carrier)",
            ),
        );
    }
    if signatures::find_subslice(bytes, b"UPX!") {
        merge_hit(
            hits,
            ContentHit::new(
                "packed-upx",
                ThreatClass::Packed,
                if allow_binary_rules {
                    Severity::High
                } else {
                    Severity::Medium
                },
                "Windows executable is UPX-packed",
            ),
        );
    }
    signatures::scan_binary_strings(bytes, hits);
    let strings = signatures::extract_strings(bytes);
    if !strings.is_empty() {
        signatures::match_pe_strings(&strings, hits);
    }
}

fn analyze_script(
    path: &str,
    bytes: &[u8],
    _deep: bool,
    custom: &CustomSignatures,
    hits: &mut Vec<ContentHit>,
    depth: usize,
) {
    let text = String::from_utf8_lossy(bytes);
    let lower = text.to_ascii_lowercase();
    signatures::match_text(&lower, false, hits);

    let _ = path;
    if depth == 0 && bytes.len() < 2 * 1024 * 1024 {
        scan_base64_payloads(bytes, custom, hits);
    }
}

fn scan_base64_payloads(bytes: &[u8], custom: &CustomSignatures, hits: &mut Vec<ContentHit>) {
    let mut i = 0;
    let mut tokens = 0usize;
    let mut decoded_total = 0usize;
    while i < bytes.len() && tokens < 64 && decoded_total < 512 * 1024 {
        let b = bytes[i];
        if !b.is_ascii_alphanumeric() && b != b'+' && b != b'/' && b != b'=' {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() {
            let c = bytes[i];
            if c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=' {
                i += 1;
            } else {
                break;
            }
        }
        let len = i - start;
        if len < 40 || len % 4 != 0 || len > 1_000_000 {
            continue;
        }
        tokens += 1;
        let Some(decoded) = base64_decode(&bytes[start..i]) else {
            continue;
        };
        if decoded.len() < 16 {
            continue;
        }
        decoded_total += decoded.len();
        if is_pe(&decoded) || is_elf(&decoded) {
            merge_hit(
                hits,
                ContentHit::new(
                    "base64-embedded-executable",
                    ThreatClass::Trojan,
                    Severity::Critical,
                    "base64 blob decodes to an embedded executable binary",
                ),
            );
            continue;
        }
        let printable = decoded
            .iter()
            .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b))
            .count();
        if printable * 10 >= decoded.len() * 8 {
            let text = String::from_utf8_lossy(&decoded);
            let lower = text.to_ascii_lowercase();
            let mut decoded_hits = Vec::new();
            signatures::match_text(&lower, false, &mut decoded_hits);
            for mut hit in decoded_hits {
                hit.rule = format!("{}@base64", hit.rule);
                hit.note = format!("{} (inside base64 payload)", hit.note);
                merge_hit(hits, hit);
            }
            signatures::scan_byte_signatures(&decoded, custom, hits);
        }
    }
}

fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &c in input {
        if c == b'=' {
            break;
        }
        let val = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn analyze_zip(
    path: &str,
    bytes: &[u8],
    deep: bool,
    allow_binary_rules: bool,
    custom: &CustomSignatures,
    hits: &mut Vec<ContentHit>,
    depth: usize,
) {
    let entries = match zip_entries(bytes) {
        Some(e) if !e.is_empty() => e,
        _ => return,
    };
    let outer_name = file_name_lower(path);
    let outer_ext = extension_lower(path);
    let outer_risky = is_temp_path(path) || outer_name.starts_with('.');
    let macro_free_ooxml = matches!(outer_ext.as_str(), "docx" | "xlsx" | "pptx");
    let mut macro_reported = false;
    let mut stored_scanned = 0usize;

    for entry in &entries {
        let lower = entry.name.to_ascii_lowercase();
        if !macro_reported
            && (lower.contains("vbaproject.bin")
                || lower.contains("vbadata.xml")
                || (lower.ends_with(".xba") && lower.contains("basic/"))
                || lower.contains("basic/script"))
        {
            macro_reported = true;
            let severity = if macro_free_ooxml || outer_risky {
                Severity::High
            } else {
                Severity::Medium
            };
            merge_hit(
                hits,
                ContentHit::new(
                    "document-vba-macro",
                    ThreatClass::Trojan,
                    severity,
                    "container holds a VBA macro project",
                ),
            );
        }
        if lower.starts_with('/') || lower.split(['/', '\\']).any(|p| p == "..") {
            merge_hit(
                hits,
                ContentHit::new(
                    "archive-path-traversal",
                    ThreatClass::Suspicious,
                    Severity::Medium,
                    "archive entry uses an absolute or parent-traversal path",
                ),
            );
        }
        let leaf = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
        if let Some(exts) = double_extension(leaf) {
            merge_hit(
                hits,
                ContentHit::new(
                    "archive-double-extension",
                    ThreatClass::Trojan,
                    Severity::High,
                    format!("archive member has misleading double extension {exts}"),
                ),
            );
        }
        let inner_ext = leaf.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
        if DANGEROUS_EXTS.contains(&inner_ext)
            && inner_ext != "js"
            && inner_ext != "ps1"
            && !(inner_ext == "bat" || inner_ext == "cmd" || inner_ext == "vbs")
        {
            let high_risk = matches!(
                inner_ext,
                "scr" | "pif" | "vbs" | "vbe" | "hta" | "wsf" | "wsh" | "lnk"
            ) || double_extension(leaf).is_some();
            let severity = if high_risk {
                Severity::High
            } else {
                Severity::Medium
            };
            let note = if outer_risky {
                format!("archive member carries executable type .{inner_ext} (archive is in a temporary location)")
            } else {
                format!("archive member carries executable type .{inner_ext}")
            };
            merge_hit(
                hits,
                ContentHit::new(
                    "archive-executable-member",
                    ThreatClass::Trojan,
                    severity,
                    note,
                ),
            );
        }
        let entry_cap = if deep { 2 * 1024 * 1024 } else { 512 * 1024 };
        let entry_budget = if deep { 48 } else { 16 };
        if depth < 2
            && stored_scanned < entry_budget
            && (entry.method == 0 || entry.method == 8)
            && entry.uncomp_size > 0
            && entry.uncomp_size as usize <= entry_cap
        {
            if let Some(data) = zip_entry_bytes(bytes, entry, entry_cap) {
                stored_scanned += 1;
                let inner_path = format!("{path}!{}", entry.name);
                analyze_inner(
                    &inner_path,
                    &data,
                    deep,
                    allow_binary_rules,
                    custom,
                    hits,
                    depth + 1,
                );
            }
        }
    }
}

struct ZipEntry {
    name: String,
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    local_offset: u32,
}

fn u16le(bytes: &[u8], off: usize) -> Option<u16> {
    bytes
        .get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(bytes: &[u8], off: usize) -> Option<u32> {
    bytes
        .get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn zip_entries(bytes: &[u8]) -> Option<Vec<ZipEntry>> {
    if bytes.len() < 22 {
        return None;
    }
    let min = bytes.len().saturating_sub(65_557);
    let mut eocd = None;
    let mut i = bytes.len() - 22;
    loop {
        if bytes.get(i..i + 4) == Some(b"PK\x05\x06") {
            eocd = Some(i);
            break;
        }
        if i == min {
            break;
        }
        i -= 1;
    }
    let eocd = eocd?;
    let count = u16le(bytes, eocd + 10)? as usize;
    let offset = u32le(bytes, eocd + 16)? as usize;
    if count > 4096 || offset >= bytes.len() {
        return None;
    }
    let mut entries = Vec::with_capacity(count.min(256));
    let mut pos = offset;
    for _ in 0..count {
        if bytes.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let method = u16le(bytes, pos + 10)?;
        let comp_size = u32le(bytes, pos + 20)?;
        let uncomp_size = u32le(bytes, pos + 24)?;
        let name_len = u16le(bytes, pos + 28)? as usize;
        let extra_len = u16le(bytes, pos + 30)? as usize;
        let comment_len = u16le(bytes, pos + 32)? as usize;
        let local_offset = u32le(bytes, pos + 42)?;
        let name_end = pos + 46 + name_len;
        if name_end > bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[pos + 46..name_end]).into_owned();
        entries.push(ZipEntry {
            name,
            method,
            comp_size,
            uncomp_size,
            local_offset,
        });
        pos = name_end + extra_len + comment_len;
        if pos >= bytes.len() {
            break;
        }
    }
    Some(entries)
}

fn zip_raw_data<'a>(bytes: &'a [u8], entry: &ZipEntry) -> Option<&'a [u8]> {
    let off = entry.local_offset as usize;
    if bytes.get(off..off + 4) != Some(b"PK\x03\x04") {
        return None;
    }
    let name_len = u16le(bytes, off + 26)? as usize;
    let extra_len = u16le(bytes, off + 28)? as usize;
    let start = off + 30 + name_len + extra_len;
    let len = if entry.method == 0 {
        entry.uncomp_size as usize
    } else if entry.comp_size > 0 {
        entry.comp_size as usize
    } else {
        entry.uncomp_size as usize
    };
    let end = start.checked_add(len)?;
    bytes.get(start..end)
}

/// Extract a stored or deflate-compressed ZIP member, capped against zip bombs.
fn zip_entry_bytes(bytes: &[u8], entry: &ZipEntry, max_cap: usize) -> Option<Vec<u8>> {
    let raw = zip_raw_data(bytes, entry)?;
    if entry.method == 0 {
        return Some(raw.to_vec());
    }
    let cap = (entry.uncomp_size as usize).min(max_cap);
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    DeflateDecoder::new(raw)
        .take((cap + 1) as u64)
        .read_to_end(&mut out)
        .ok()?;
    if out.len() > cap {
        return None;
    }
    Some(out)
}

fn analyze_tar(
    path: &str,
    bytes: &[u8],
    deep: bool,
    allow_binary_rules: bool,
    custom: &CustomSignatures,
    hits: &mut Vec<ContentHit>,
    depth: usize,
) {
    let mut off = 0usize;
    let mut entries = 0usize;
    let mut scanned = 0usize;
    while off + 512 <= bytes.len() && entries < 2048 && scanned < 32 {
        let header = &bytes[off..off + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let raw_name = &header[0..100];
        let name_end = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len());
        let mut name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        if &header[257..262] == b"ustar" {
            let prefix = &header[345..500];
            let pend = prefix.iter().position(|&b| b == 0).unwrap_or(prefix.len());
            if pend > 0 {
                let p = String::from_utf8_lossy(&prefix[..pend]).into_owned();
                name = format!("{p}/{name}");
            }
        }
        let size_field = &header[124..136];
        let size_text: String = size_field
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as char)
            .collect();
        let size = usize::from_str_radix(size_text.trim(), 8).unwrap_or(0);
        let typeflag = header[156];
        entries += 1;
        let data_start = off + 512;
        let data_end = data_start.saturating_add(size);
        if data_end > bytes.len() {
            break;
        }
        let lower = name.to_ascii_lowercase();
        if lower.split('/').any(|p| p == "..") || lower.starts_with('/') {
            merge_hit(
                hits,
                ContentHit::new(
                    "archive-path-traversal",
                    ThreatClass::Suspicious,
                    Severity::Medium,
                    "tar entry uses an absolute or parent-traversal path",
                ),
            );
        }
        let leaf = lower.rsplit('/').next().unwrap_or(&lower);
        if double_extension(leaf).is_some() {
            merge_hit(
                hits,
                ContentHit::new(
                    "archive-double-extension",
                    ThreatClass::Trojan,
                    Severity::High,
                    "tar member has a misleading double extension",
                ),
            );
        }
        let inner_ext = leaf.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
        if matches!(
            inner_ext,
            "exe" | "scr" | "pif" | "vbs" | "vbe" | "hta" | "wsf" | "wsh" | "lnk" | "msi"
        ) {
            let high_risk = matches!(
                inner_ext,
                "scr" | "pif" | "vbs" | "vbe" | "hta" | "wsf" | "wsh" | "lnk"
            ) || double_extension(leaf).is_some();
            merge_hit(
                hits,
                ContentHit::new(
                    "archive-executable-member",
                    ThreatClass::Trojan,
                    if high_risk {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    format!("tar member carries executable type .{inner_ext}"),
                ),
            );
        }
        if depth < 2
            && scanned < 32
            && size > 0
            && size <= 2 * 1024 * 1024
            && (typeflag == b'0' || typeflag == 0)
        {
            scanned += 1;
            let inner_path = format!("{path}!{name}");
            analyze_inner(
                &inner_path,
                &bytes[data_start..data_end],
                deep,
                allow_binary_rules,
                custom,
                hits,
                depth + 1,
            );
        }
        let padded = size.saturating_add(511) & !511;
        off = data_start.saturating_add(padded);
    }
}

fn utf16le_ascii_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 4);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if bytes[i + 1] == 0 && (0x20..=0x7e).contains(&b) {
            out.push((b as char).to_ascii_lowercase());
            i += 2;
        } else {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            i += 1;
        }
    }
    out
}

fn analyze_ole(path: &str, bytes: &[u8], hits: &mut Vec<ContentHit>) {
    let narrow = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let wide = utf16le_ascii_lower(bytes);
    let combined = format!("{narrow}\n{wide}");
    let has_macro = combined.contains("vba")
        || combined.contains("macros")
        || combined.contains("_vba_project");
    if !has_macro {
        return;
    }
    let auto_run = combined.contains("autoopen")
        || combined.contains("document_open")
        || combined.contains("workbook_open")
        || combined.contains("auto_open");
    let suspicious_api = combined.contains("wscript.shell")
        || combined.contains("createobject")
        || combined.contains("urldownloadtofile")
        || combined.contains("shell.application")
        || combined.contains("powershell")
        || combined.contains("cmd.exe");
    if auto_run && suspicious_api {
        merge_hit(
            hits,
            ContentHit::new(
                "document-macro-dropper",
                ThreatClass::Trojan,
                Severity::High,
                "Office document contains auto-running macro with shell/download API",
            ),
        );
    } else if auto_run {
        merge_hit(
            hits,
            ContentHit::new(
                "document-macro-autoopen",
                ThreatClass::Suspicious,
                Severity::Medium,
                "Office document contains auto-running VBA macros",
            ),
        );
    } else {
        let ext = extension_lower(path);
        let severity = if matches!(ext.as_str(), "docm" | "xlsm" | "pptm") {
            Severity::Low
        } else {
            Severity::Medium
        };
        merge_hit(
            hits,
            ContentHit::new(
                "document-macro-project",
                ThreatClass::Suspicious,
                severity,
                "Office document contains a VBA macro project",
            ),
        );
    }
}

fn analyze_pdf(bytes: &[u8], hits: &mut Vec<ContentHit>) {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let has_js_name = lower.contains("/javascript");
    let has_js_key = has_js_name || lower.contains("/js ");
    let has_launch = lower.contains("/launch");
    let has_embedded = lower.contains("/embeddedfile")
        || lower.contains("/richmedia")
        || lower.contains("/xfa")
        || lower.contains("/aa ");
    if !has_js_key && !has_launch && !has_embedded {
        return;
    }
    let obfuscated = lower.contains("eval(")
        || lower.contains("unescape(")
        || lower.contains("fromcharcode")
        || lower.contains("%u00");
    let embedded_exec = has_embedded
        && ((lower.contains("mz") && lower.contains("pe\\0\\0")) || lower.contains("\\x7felf"));
    if has_launch || embedded_exec || (obfuscated && (has_js_key || has_embedded)) {
        merge_hit(
            hits,
            ContentHit::new(
                "pdf-active-content",
                ThreatClass::Trojan,
                Severity::High,
                "PDF combines obfuscated script, launch actions or embedded executables",
            ),
        );
    }
}

fn analyze_rtf(bytes: &[u8], hits: &mut Vec<ContentHit>) {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let has_obj = lower.contains("\\objdata") || lower.contains("\\objupdate");
    let payload = lower.contains("cmd.exe")
        || lower.contains("powershell")
        || lower.contains("mshta")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("javascript:");
    if has_obj && payload {
        merge_hit(
            hits,
            ContentHit::new(
                "rtf-embedded-object",
                ThreatClass::Trojan,
                Severity::High,
                "RTF document embeds an object with a network or shell payload",
            ),
        );
    } else if has_obj {
        merge_hit(
            hits,
            ContentHit::new(
                "rtf-embedded-object",
                ThreatClass::Suspicious,
                Severity::Low,
                "RTF document embeds an OLE object",
            ),
        );
    }
}
