//! Process and fileless-threat inspection using `/proc` only.

use super::signatures;
use super::{status_for_severity, ContentHit, ThreatClass};
use crate::model::{Severity, Status};
use crate::util;
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct ProcHit {
    pub pid: u32,
    pub label: String,
    pub target: String,
    pub class: ThreatClass,
    pub severity: Severity,
    pub rule: String,
    pub note: String,
    pub status: Status,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessScan {
    pub inspected: usize,
    pub stale: usize,
    pub hits: Vec<ProcHit>,
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn is_temp_location(path: &str) -> bool {
    path.starts_with("/tmp/")
        || path.starts_with("/var/tmp/")
        || path.starts_with("/dev/shm/")
        || path.starts_with("/run/shm/")
}

/// Bun (and similar runtimes) drop JIT-compiled modules into /tmp as
/// `.bun-<uid>-<hex>.so` / `.bun-<uid>-<hex>.node`. Those files are
/// legitimate runtime artifacts, not injected executables.
pub fn is_runtime_jit_temp(pathname: &str) -> bool {
    let path = pathname.trim_end_matches(" (deleted)");
    let Some(name) = path.rsplit('/').next() else {
        return false;
    };
    let Some(stem) = name
        .strip_suffix(".so")
        .or_else(|| name.strip_suffix(".node"))
    else {
        return false;
    };
    let Some(rest) = stem.strip_prefix(".bun-") else {
        return false;
    };
    let Some((uid, hex)) = rest.split_once('-') else {
        return false;
    };
    !uid.is_empty()
        && !hex.is_empty()
        && uid.chars().all(|c| c.is_ascii_digit())
        && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when an injected library path points at a temporary or hidden
/// directory, which makes the injection more suspicious.
fn env_path_is_risky(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/tmp/")
        || lower.contains("/var/tmp/")
        || lower.contains("/dev/shm/")
        || lower.contains("/run/shm/")
        || lower
            .split(':')
            .any(|p| p.rsplit('/').next().is_some_and(|n| n.starts_with('.')))
}

fn is_writable_deleted_location(path: &str) -> bool {
    if is_temp_location(path) {
        return true;
    }
    path.split('/').any(|part| {
        part.starts_with('.')
            && !matches!(part, ".local" | ".config" | ".cache" | ".var" | ".")
            && part.len() > 1
    })
}

#[allow(clippy::too_many_arguments)]
fn push_proc_hit(
    hits: &mut Vec<ProcHit>,
    seen: &mut HashSet<String>,
    pid: u32,
    label: &str,
    target: &str,
    rule: &str,
    class: ThreatClass,
    severity: Severity,
    note: impl Into<String>,
) {
    if hits.len() >= 256 || !seen.insert(rule.to_string()) {
        return;
    }
    hits.push(ProcHit {
        pid,
        label: label.to_string(),
        target: truncate(target, 180),
        class,
        severity,
        rule: rule.to_string(),
        note: note.into(),
        status: status_for_severity(severity),
    });
}

/// Inspect every readable process for known malware command lines, deleted or
/// memfd execution, dynamic-linker injection and executable writable mappings.
pub fn scan_processes(stop: &dyn Fn() -> bool) -> ProcessScan {
    let mut scan = ProcessScan::default();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return scan;
    };
    for entry in entries.flatten() {
        if stop() || scan.hits.len() >= 256 {
            break;
        }
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        scan.inspected += 1;
        let base = entry.path();
        let comm = util::read_trim(base.join("comm")).unwrap_or_default();
        let exe = std::fs::read_link(base.join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cmdline = util::read_capped(base.join("cmdline"), 8 * 1024)
            .map(|s| s.replace('\0', " ").trim().to_string())
            .unwrap_or_default();
        if comm.is_empty() && exe.is_empty() && cmdline.is_empty() {
            continue;
        }
        let label = if comm.is_empty() {
            format!("PID {pid}")
        } else {
            format!("PID {pid} {comm}")
        };
        let target = if exe.is_empty() { &cmdline } else { &exe };
        let hay = format!("{comm} {exe} {cmdline}").to_ascii_lowercase();
        let mut seen = HashSet::new();

        let mut content_hits: Vec<ContentHit> = Vec::new();
        signatures::scan_command_line(&hay, &mut content_hits);
        for hit in content_hits {
            push_proc_hit(
                &mut scan.hits,
                &mut seen,
                pid,
                &label,
                target,
                &hit.rule,
                hit.class,
                hit.severity,
                hit.note,
            );
        }

        if exe.starts_with("/memfd:") || exe.contains("memfd:") {
            push_proc_hit(
                &mut scan.hits,
                &mut seen,
                pid,
                &label,
                &exe,
                "process-memfd",
                ThreatClass::Backdoor,
                Severity::Critical,
                "fileless executable running from an in-memory file descriptor",
            );
        }
        if let Some(binary) = exe.strip_suffix(" (deleted)") {
            if is_writable_deleted_location(binary) {
                push_proc_hit(
                    &mut scan.hits,
                    &mut seen,
                    pid,
                    &label,
                    binary,
                    "process-deleted-temp",
                    ThreatClass::Trojan,
                    Severity::Critical,
                    "running from a deleted executable in a user-writable or hidden location",
                );
            } else {
                scan.stale += 1;
            }
        } else if is_temp_location(&exe) && !exe.is_empty() {
            let severity = if comm.starts_with('.') || exe.contains("/.") {
                Severity::High
            } else {
                Severity::Medium
            };
            push_proc_hit(
                &mut scan.hits,
                &mut seen,
                pid,
                &label,
                &exe,
                "process-temp-executable",
                ThreatClass::Trojan,
                severity,
                "process executable lives in a temporary directory",
            );
        }

        if let Some(environ) = util::read_capped(base.join("environ"), 16 * 1024) {
            for item in environ.split('\0') {
                if let Some(preload) = item.strip_prefix("LD_PRELOAD=") {
                    if !preload.trim().is_empty() {
                        let risky = env_path_is_risky(preload);
                        push_proc_hit(
                            &mut scan.hits,
                            &mut seen,
                            pid,
                            &label,
                            target,
                            "process-ld-preload",
                            ThreatClass::Rootkit,
                            if risky {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            format!("LD_PRELOAD injection: {}", truncate(preload, 120)),
                        );
                    }
                } else if let Some(audit) = item.strip_prefix("LD_AUDIT=") {
                    if !audit.trim().is_empty() {
                        let risky = env_path_is_risky(audit);
                        push_proc_hit(
                            &mut scan.hits,
                            &mut seen,
                            pid,
                            &label,
                            target,
                            "process-ld-audit",
                            ThreatClass::Rootkit,
                            if risky {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            format!("LD_AUDIT library injection: {}", truncate(audit, 120)),
                        );
                    }
                }
            }
        }

        if let Some(maps) = util::read_capped(base.join("maps"), 256 * 1024) {
            let mut mapped = HashSet::new();
            for line in maps.lines() {
                let mut parts = line.splitn(6, ' ');
                let perms = match parts.nth(1) {
                    Some(p) => p,
                    None => continue,
                };
                if !perms.contains('x') {
                    continue;
                }
                let Some(pathname) = parts.nth(3).map(str::trim) else {
                    continue;
                };
                if pathname.is_empty() {
                    continue;
                }
                let suspicious = is_temp_location(pathname)
                    || pathname.starts_with("/memfd:")
                    || pathname.contains(" (deleted)")
                        && is_writable_deleted_location(pathname.trim_end_matches(" (deleted)"));
                if suspicious
                    && !is_runtime_jit_temp(pathname)
                    && mapped.insert(pathname.to_string())
                {
                    push_proc_hit(
                        &mut scan.hits,
                        &mut seen,
                        pid,
                        &label,
                        &exe,
                        "process-maps-exec",
                        ThreatClass::Backdoor,
                        Severity::High,
                        format!("executable memory mapping from {}", truncate(pathname, 120)),
                    );
                }
            }
        }
    }
    scan
}

/// Entries configured in `/etc/ld.so.preload` (comments and blanks ignored).
pub fn preload_entries() -> Vec<String> {
    let Some(text) = util::read_text("/etc/ld.so.preload") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        for token in line.split_whitespace() {
            entries.push(token.to_string());
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::{env_path_is_risky, is_runtime_jit_temp};

    #[test]
    fn env_path_is_risky_flags_temp_and_hidden_paths() {
        assert!(env_path_is_risky("/tmp/libx.so"));
        assert!(env_path_is_risky("/var/tmp/x.so"));
        assert!(env_path_is_risky("/dev/shm/x.so"));
        assert!(env_path_is_risky("/run/shm/x.so"));
        assert!(env_path_is_risky("/home/u/.steal"));
        assert!(!env_path_is_risky("/usr/lib/libx.so"));
    }

    #[test]
    fn runtime_jit_temp_names_are_recognized() {
        assert!(is_runtime_jit_temp("/tmp/.bun-1000-1a2b3c4d.so"));
        assert!(is_runtime_jit_temp("/tmp/.bun-1000-1a2b3c4d.node"));
        assert!(is_runtime_jit_temp("/tmp/.bun-0-abcdef.so"));
    }

    #[test]
    fn other_paths_are_not_runtime_jit_temps() {
        assert!(!is_runtime_jit_temp("/tmp/malware.so"));
        assert!(!is_runtime_jit_temp("/tmp/.bun-1000-.so"));
        assert!(!is_runtime_jit_temp("/tmp/.bun-abc.so"));
        assert!(!is_runtime_jit_temp("/usr/lib/libsomething.so"));
        assert!(!is_runtime_jit_temp(""));
    }
}
