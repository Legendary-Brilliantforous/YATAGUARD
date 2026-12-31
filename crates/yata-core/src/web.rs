//! Offline-first web protection helpers.
//!
//! This module is deliberately read-only: it parses blocklists, composes a
//! managed `/etc/hosts` section, inspects downloaded files via the native
//! threat engine, and audits browser preferences for obvious hijack settings.
//! Nothing here writes system files; callers decide whether to apply a
//! generated hosts file or a browser fix after explicit user confirmation.
//!
//! The embedded default blocklist is intentionally tiny and honest: it only
//! contains reserved `.test` / `.example` documentation domains for local
//! reference and testing. Users can import their own trusted blocklist text
//! with [`WebBlocklist::load_text`], [`WebBlocklist::load_file`], or
//! [`WebBlocklist::embedded_default_with_bundle`].

use crate::model::Severity;
use crate::threat::{ThreatClass, ThreatHit};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Marker that starts the managed section in a hosts file.
pub const HOSTS_BEGIN_MARKER: &str = "# BEGIN YATA GUARD BLOCKLIST";
/// Marker that ends the managed section in a hosts file.
pub const HOSTS_END_MARKER: &str = "# END YATA GUARD BLOCKLIST";
/// Largest download file passed to the content scanner (16 MiB).
pub const DOWNLOAD_SCAN_LIMIT: usize = 16 * 1024 * 1024;
/// Note attached to the small built-in reference entries.
pub const EMBEDDED_DEFAULT_NOTE: &str =
    "reserved test/reference domain (RFC 2606); example entry only, not a live threat feed";

const DEFAULT_CATEGORY: &str = "uncategorized";

/// One blocked host and its classification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRule {
    pub host: String,
    pub category: String,
    pub note: String,
}

/// A set of host rules with normalized host lookup.
#[derive(Clone, Debug, Default)]
pub struct WebBlocklist {
    rules: Vec<BlockRule>,
    hosts: HashSet<String>,
}

impl WebBlocklist {
    /// Create an empty blocklist.
    pub fn new() -> Self {
        Self::default()
    }

    /// All rules in insertion order.
    pub fn rules(&self) -> &[BlockRule] {
        &self.rules
    }

    /// Number of rules in the list.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when no rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Normalize and add a host rule.
    ///
    /// Hosts are lowercased, trailing dots are removed, IP literals are
    /// canonicalized, and hostname labels are validated. Returns `false` when
    /// the host is not a valid hostname or IP literal.
    pub fn add_host(
        &mut self,
        host: impl AsRef<str>,
        category: impl AsRef<str>,
        note: impl AsRef<str>,
    ) -> bool {
        let Some(host) = normalize_host(host.as_ref()) else {
            return false;
        };
        let category = clean_text(category.as_ref());
        let note = clean_text(note.as_ref());

        if let Some(existing) = self
            .rules
            .iter_mut()
            .find(|rule| rule.host.as_str() == host.as_str())
        {
            if !category.is_empty() {
                existing.category = category.clone();
            }
            if !note.is_empty() {
                existing.note = note.clone();
            }
            return true;
        }

        let category = if category.is_empty() {
            DEFAULT_CATEGORY.to_string()
        } else {
            category
        };
        self.hosts.insert(host.clone());
        self.rules.push(BlockRule {
            host,
            category,
            note,
        });
        true
    }

    /// Merge another blocklist into this one.
    pub fn merge(&mut self, other: &WebBlocklist) {
        for rule in &other.rules {
            self.add_host(
                rule.host.as_str(),
                rule.category.as_str(),
                rule.note.as_str(),
            );
        }
    }

    /// Parse blocklist text into a new list.
    ///
    /// Blank lines and `#` comments are ignored. Supported line forms are:
    ///
    /// * `host`
    /// * `host category [note...]`
    /// * `0.0.0.0 host [category [note...]]`
    /// * `127.0.0.1 host [category [note...]]`
    pub fn load_text(text: &str) -> Self {
        let mut list = Self::new();
        list.merge_text(text);
        list
    }

    /// Parse and merge blocklist text into this list.
    pub fn merge_text(&mut self, text: &str) {
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (code, comment) = match trimmed.split_once('#') {
                Some((code, comment)) => (code.trim(), comment.trim()),
                None => (trimmed, ""),
            };
            if code.is_empty() {
                continue;
            }
            let tokens: Vec<&str> = code.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }
            let hosts_style = is_hosts_file_sink(tokens[0]);
            let (host, rest) = if hosts_style {
                if tokens.len() < 2 {
                    continue;
                }
                (tokens[1], &tokens[2..])
            } else {
                (tokens[0], &tokens[1..])
            };
            if hosts_style && is_loopback_hostname(host) {
                continue;
            }
            let mut category = rest.first().copied().unwrap_or("");
            let mut note = if rest.len() > 1 {
                rest[1..].join(" ")
            } else {
                String::new()
            };
            // Generated hosts lines look like `0.0.0.0 host # category`;
            // preserve that category when the line has no explicit fields.
            if hosts_style && rest.is_empty() && !comment.is_empty() {
                let mut words = comment.split_whitespace();
                category = words.next().unwrap_or("");
                note = words.collect::<Vec<_>>().join(" ");
            }
            self.add_host(host, category, note);
        }
    }

    /// Load a blocklist text file. Missing or unreadable files return an error.
    pub fn load_file(path: impl AsRef<Path>) -> std::io::Result<WebBlocklist> {
        let bytes = fs::read(path.as_ref())?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(Self::load_text(&text))
    }

    /// Small built-in reference list of reserved documentation/test domains.
    ///
    /// This is not a live malware feed. Import a trusted list with
    /// [`WebBlocklist::load_file`] or use
    /// [`WebBlocklist::embedded_default_with_bundle`] to combine it with a
    /// local bundle.
    pub fn embedded_default() -> Self {
        let mut list = Self::new();
        for (host, category) in [
            ("malware.test", "test-malware"),
            ("phishing.test", "test-phishing"),
            ("malware.example", "test-malware"),
            ("phishing.example", "test-phishing"),
        ] {
            list.add_host(host, category, EMBEDDED_DEFAULT_NOTE);
        }
        list
    }

    /// Built-in reference entries optionally merged with a local trusted
    /// blocklist bundle. A missing or unreadable bundle is ignored.
    pub fn embedded_default_with_bundle(path: impl AsRef<Path>) -> Self {
        let mut list = Self::embedded_default();
        if let Ok(bundle) = Self::load_file(path) {
            list.merge(&bundle);
        }
        list
    }

    /// Check an `http://` or `https://` URL against the list.
    ///
    /// Non-HTTP(S) schemes and malformed URLs return `None`. A rule for
    /// `example.com` also matches `sub.example.com`; IP literals match exactly.
    pub fn check_url(&self, url: &str) -> Option<&BlockRule> {
        let (_is_https, host) = parse_http_url(url)?;
        self.lookup_host(&host)
    }

    /// Check a hostname or IP literal against the list.
    pub fn check_host(&self, host: &str) -> Option<&BlockRule> {
        let host = normalize_host(host)?;
        self.lookup_host(&host)
    }

    /// Render rules as `/etc/hosts`-style `0.0.0.0 host # category` lines.
    pub fn format_hosts_file(&self) -> String {
        let mut rules: Vec<&BlockRule> = self.rules.iter().collect();
        rules.sort_by(|a, b| a.host.cmp(&b.host));
        let mut out = String::new();
        for rule in rules {
            let normalized = clean_text(&rule.category);
            let label = if normalized.is_empty() {
                DEFAULT_CATEGORY
            } else {
                normalized.as_str()
            };
            out.push_str("0.0.0.0 ");
            out.push_str(&rule.host);
            out.push_str(" # ");
            out.push_str(label);
            out.push('\n');
        }
        out
    }

    fn lookup_host(&self, host: &str) -> Option<&BlockRule> {
        let is_ip = host.parse::<IpAddr>().is_ok();
        let mut candidate = host;
        loop {
            if self.hosts.contains(candidate) {
                if let Some(rule) = self
                    .rules
                    .iter()
                    .find(|rule| rule.host.as_str() == candidate)
                {
                    return Some(rule);
                }
            }
            if is_ip {
                break;
            }
            let Some(dot) = candidate.find('.') else {
                break;
            };
            let parent = &candidate[dot + 1..];
            // Never let a single-label entry act as a TLD-wide parent rule.
            if !parent.contains('.') {
                break;
            }
            candidate = parent;
        }
        None
    }
}

fn clean_text(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_string()
}

fn normalize_host(raw: &str) -> Option<String> {
    let mut host = raw.trim().to_ascii_lowercase();
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        host = host[1..host.len() - 1].to_string();
    }
    while host.ends_with('.') {
        host.pop();
    }
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if host.starts_with('.') || host.contains("..") {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
    }
    Some(host)
}

fn is_hosts_file_sink(token: &str) -> bool {
    matches!(
        token,
        "0.0.0.0" | "127.0.0.1" | "::" | "::0" | "::1" | "0:0:0:0:0:0:0:0" | "0:0:0:0:0:0:0:1"
    )
}

fn is_loopback_hostname(host: &str) -> bool {
    matches!(
        host.trim_end_matches('.').to_ascii_lowercase().as_str(),
        "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback" | "broadcasthost"
    )
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

/// Parse an HTTP(S) URL into `(is_https, normalized_host)`.
fn parse_http_url(url: &str) -> Option<(bool, String)> {
    let url = url.trim();
    let (scheme, after) = url.split_once("://")?;
    let is_https = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    let authority_end = after
        .find(|ch| ['/', '?', '#'].contains(&ch))
        .unwrap_or(after.len());
    let authority = &after[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if hostport.is_empty() {
        return None;
    }
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let after_bracket = &rest[end + 1..];
        if !after_bracket.is_empty() {
            let port = after_bracket.strip_prefix(':')?;
            if !valid_port(port) {
                return None;
            }
        }
        inner
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        if !valid_port(port) {
            return None;
        }
        host
    } else {
        hostport
    };
    let host = normalize_host(host)?;
    Some((is_https, host))
}

/// Result of inspecting one downloaded file.
#[derive(Clone, Debug)]
pub struct DownloadVerdict {
    pub path: String,
    pub safe: bool,
    pub hits: Vec<ThreatHit>,
    pub verdict: String,
}

/// Inspect a downloaded file and classify it as safe, suspicious, malicious,
/// or unreadable.
///
/// Content inspection delegates to
/// `crate::threat::scan_file_for_protection` (bounded to
/// [`DOWNLOAD_SCAN_LIMIT`]). Risky filenames (double extensions, hidden
/// executables, macro-enabled documents, executables, archives and scripts)
/// also produce at least a `suspicious` verdict.
pub fn scan_download(path: &Path) -> DownloadVerdict {
    let display = path.to_string_lossy().into_owned();
    let Ok(meta) = fs::metadata(path) else {
        return unreadable_download(&display);
    };
    if !meta.is_file() || fs::File::open(path).is_err() {
        return unreadable_download(&display);
    }

    let mut hits = Vec::new();
    let mut risky = false;

    if meta.len() > DOWNLOAD_SCAN_LIMIT as u64 {
        risky = true;
        hits.push(ThreatHit {
            path: display.clone(),
            class: ThreatClass::Suspicious,
            severity: Severity::Medium,
            rule: "download-oversize".to_string(),
            note: format!(
                "file exceeds the {} MiB download inspection limit",
                DOWNLOAD_SCAN_LIMIT / (1024 * 1024)
            ),
        });
    } else {
        hits = crate::threat::scan_file_for_protection(path);
    }

    if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
        if let Some(note) = risky_download_name(name) {
            risky = true;
            if hits.is_empty() {
                hits.push(ThreatHit {
                    path: display.clone(),
                    class: ThreatClass::Suspicious,
                    severity: Severity::Medium,
                    rule: "download-risky-filename".to_string(),
                    note,
                });
            }
        }
    }

    let malicious = hits
        .iter()
        .any(|hit| matches!(hit.severity, Severity::Critical | Severity::High));
    let verdict = if malicious {
        "malicious"
    } else if risky || !hits.is_empty() {
        "suspicious"
    } else {
        "safe"
    };

    DownloadVerdict {
        path: display,
        safe: verdict == "safe",
        hits,
        verdict: verdict.to_string(),
    }
}

fn unreadable_download(path: &str) -> DownloadVerdict {
    DownloadVerdict {
        path: path.to_string(),
        safe: false,
        hits: Vec::new(),
        verdict: "unreadable".to_string(),
    }
}

const EXECUTABLE_EXTS: &[&str] = &[
    "exe", "scr", "com", "bat", "cmd", "pif", "msi", "msp", "cpl", "hta", "vbs", "vbe", "js",
    "jse", "wsf", "wsh", "ps1", "psm1", "jar", "lnk", "reg", "apk", "deb", "rpm", "run", "elf",
    "bin", "appimage", "desktop",
];

const SCRIPT_EXTS: &[&str] = &[
    "sh", "bash", "zsh", "ksh", "dash", "py", "pyw", "pl", "pm", "rb", "php", "lua", "ps1", "bat",
    "cmd", "vbs", "js", "jse", "hta", "jar",
];

const MACRO_DOC_EXTS: &[&str] = &[
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "ppsm", "xlsb",
];

const ARCHIVE_EXTS: &[&str] = &[
    "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "iso", "img", "cab", "ace", "dmg",
];

fn risky_download_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let trimmed = lower.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ext = Path::new(trimmed)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("");
    let dangerous_final = EXECUTABLE_EXTS.contains(&ext) || SCRIPT_EXTS.contains(&ext);

    if trimmed.starts_with('.') && dangerous_final {
        return Some(format!("hidden executable/script filename (.{ext})"));
    }
    if MACRO_DOC_EXTS.contains(&ext) {
        return Some(format!("macro-enabled document type (.{ext})"));
    }
    let parts: Vec<&str> = trimmed
        .trim_start_matches('.')
        .split('.')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() >= 3 && dangerous_final {
        return Some(format!("misleading double extension ending in .{ext}"));
    }
    if ARCHIVE_EXTS.contains(&ext) {
        return Some(format!("archive file type (.{ext}) requires care"));
    }
    if SCRIPT_EXTS.contains(&ext) {
        return Some(format!("script file type (.{ext}) requires care"));
    }
    if EXECUTABLE_EXTS.contains(&ext) {
        return Some(format!("executable/installer file type (.{ext})"));
    }
    None
}

/// A read-only browser hijack or risky-setting finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HijackFinding {
    pub browser: String,
    pub setting: String,
    pub current: String,
    pub expected: String,
    pub severity: String,
    pub note: String,
    pub fix_hint: String,
}

const HIJACK_SEARCH_DOMAINS: &[&str] = &[
    "search.hposts.com",
    "find.searchus.com",
    "dts.search.ask.com",
    "search.tb.ask.com",
    "mywebsearch.com",
];

const HIJACK_SEARCH_NAMES: &[&str] = &[
    "mywebsearch",
    "websearch",
    "searchus",
    "hposts",
    "dts.search",
    "search.tb.ask",
];

const SUSPICIOUS_QUERY_TOKENS: &[&str] = &[
    "search=",
    "q=",
    "query=",
    "redirect=",
    "url=",
    "aff",
    "partner=",
    "toolbar",
    "install",
    "src=",
    "click=",
    "track=",
    "cid=",
];

/// Audit existing browser profiles under the supplied home directories.
///
/// The audit is read-only and bounded. Missing homes or profiles return an
/// empty result. Findings are guidance only; no file is modified.
pub fn detect_hijacks(homes: &[PathBuf]) -> Vec<HijackFinding> {
    let mut findings = Vec::new();
    for home in homes {
        if !home.is_dir() {
            continue;
        }
        detect_firefox_home(home, &mut findings);
        detect_chromium_home(
            "Google Chrome",
            &home.join(".config/google-chrome"),
            &mut findings,
        );
        detect_chromium_home("Chromium", &home.join(".config/chromium"), &mut findings);
    }
    findings
}

fn detect_firefox_home(home: &Path, findings: &mut Vec<HijackFinding>) {
    let root = home.join(".mozilla/firefox");
    if let Ok(entries) = fs::read_dir(&root) {
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let profile = dir
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("profile")
                .to_string();
            if profile == "distribution" {
                continue;
            }
            for name in ["prefs.js", "user.js"] {
                let file = dir.join(name);
                if file.is_file() {
                    inspect_firefox_prefs("Firefox", &profile, &file, findings);
                }
            }
        }
    }
    for rel in [
        ".mozilla/firefox/distribution/policies.json",
        ".mozilla/distribution/policies.json",
    ] {
        let path = home.join(rel);
        if path.is_file() {
            inspect_firefox_policies(&path, findings);
        }
    }
}

fn detect_chromium_home(browser: &str, root: &Path, findings: &mut Vec<HijackFinding>) {
    if let Ok(entries) = fs::read_dir(root) {
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let prefs = dir.join("Preferences");
            if prefs.is_file() {
                let profile = dir
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("profile")
                    .to_string();
                inspect_chrome_preferences(browser, &profile, &prefs, findings);
            }
        }
    }
}

fn inspect_firefox_prefs(
    browser: &str,
    profile: &str,
    file: &Path,
    findings: &mut Vec<HijackFinding>,
) {
    let Some(text) = crate::util::read_capped(file, 512 * 1024) else {
        return;
    };
    let prefs = parse_firefox_prefs(&text);
    let file_name = file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("prefs.js");
    let source = format!("{profile}/{file_name}");

    if let Some(homepage) = lookup_pref(&prefs, "browser.startup.homepage") {
        for part in homepage
            .split('|')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            if let Some((severity, note)) = url_risk(part) {
                push_finding(
                    findings,
                    HijackFinding {
                        browser: browser.to_string(),
                        setting: "browser.startup.homepage".to_string(),
                        current: part.to_string(),
                        expected:
                            "a homepage you recognize, preferably an https:// URL (or about:blank)"
                                .to_string(),
                        severity: severity.to_string(),
                        note: format!("{note} in {source}"),
                        fix_hint: "Open Firefox Settings > Home, remove the unwanted homepage URL, and review installed extensions or software that may reset it.".to_string(),
                    },
                );
            }
        }
    }

    if let Some(engine) = lookup_pref(&prefs, "browser.search.defaultenginename") {
        let lower = engine.to_ascii_lowercase();
        if let Some(pattern) = HIJACK_SEARCH_NAMES
            .iter()
            .copied()
            .find(|&pattern| lower.contains(pattern))
        {
            push_finding(
                findings,
                HijackFinding {
                    browser: browser.to_string(),
                    setting: "browser.search.defaultenginename".to_string(),
                    current: engine.to_string(),
                    expected: "a search engine you chose intentionally".to_string(),
                    severity: "medium".to_string(),
                    note: format!(
                        "default search engine `{engine}` matches a known toolbar/hijack name `{pattern}` in {source}"
                    ),
                    fix_hint: "Open Firefox Settings > Search, choose your preferred engine, and remove unknown search toolbars or extensions.".to_string(),
                },
            );
        }
    }

    if let Some(raw) = lookup_pref(&prefs, "network.proxy.type") {
        if let Ok(mode) = raw.trim().parse::<i64>() {
            if mode != 0 {
                push_finding(
                    findings,
                    HijackFinding {
                        browser: browser.to_string(),
                        setting: "network.proxy.type".to_string(),
                        current: mode.to_string(),
                        expected: "0 (direct connection, no proxy)".to_string(),
                        severity: "low".to_string(),
                        note: format!(
                            "Firefox proxy type is {mode}; confirm this proxy is intentional ({source})"
                        ),
                        fix_hint: "Check Firefox Settings > Network Settings and remove any proxy you did not configure.".to_string(),
                    },
                );
            }
        }
    }

    let trr_uri = lookup_pref(&prefs, "network.trr.uri").unwrap_or("").trim();
    if let Some(raw_mode) = lookup_pref(&prefs, "network.trr.mode") {
        match raw_mode.trim().parse::<i64>() {
            Ok(mode) if (0..=5).contains(&mode) => {
                if mode != 0 && !trr_uri.is_empty() {
                    if let Some((severity, note)) = url_risk(trr_uri) {
                        push_finding(
                            findings,
                            HijackFinding {
                                browser: browser.to_string(),
                                setting: "network.trr.uri".to_string(),
                                current: trr_uri.to_string(),
                                expected: "a trusted https:// DNS-over-HTTPS resolver"
                                    .to_string(),
                                severity: severity.to_string(),
                                note: format!("{note} ({source})"),
                                fix_hint: "Review Firefox DNS-over-HTTPS settings and remove unknown TRR resolver URIs.".to_string(),
                            },
                        );
                    } else if mode == 3 && !trr_uri.to_ascii_lowercase().starts_with("https://") {
                        push_finding(
                            findings,
                            HijackFinding {
                                browser: browser.to_string(),
                                setting: "network.trr.uri".to_string(),
                                current: trr_uri.to_string(),
                                expected: "a trusted https:// DNS-over-HTTPS resolver"
                                    .to_string(),
                                severity: "medium".to_string(),
                                note: format!(
                                    "Firefox is forced to use TRR (mode 3) with a non-HTTPS resolver URI ({source})"
                                ),
                                fix_hint: "Review Firefox DNS-over-HTTPS settings and use a trusted resolver or turn TRR off.".to_string(),
                            },
                        );
                    }
                }
            }
            _ if !raw_mode.trim().is_empty() => {
                push_finding(
                    findings,
                    HijackFinding {
                        browser: browser.to_string(),
                        setting: "network.trr.mode".to_string(),
                        current: raw_mode.to_string(),
                        expected: "0-5".to_string(),
                        severity: "low".to_string(),
                        note: format!(
                            "Firefox network.trr.mode has an unexpected value `{raw_mode}` ({source})"
                        ),
                        fix_hint: "Review Firefox DNS-over-HTTPS settings; an unrecognized TRR mode may have been written by another program.".to_string(),
                    },
                );
            }
            _ => {}
        }
    }
}

fn lookup_pref<'a>(prefs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    prefs
        .iter()
        .rev()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn parse_firefox_prefs(text: &str) -> Vec<(String, String)> {
    let mut prefs = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with('#') {
            continue;
        }
        let Some(open) = line.find('"') else {
            continue;
        };
        let after_open = &line[open + 1..];
        let Some(close) = after_open.find('"') else {
            continue;
        };
        let key = &after_open[..close];
        if key.is_empty() {
            continue;
        }
        let after_key = &after_open[close + 1..];
        let Some(comma) = after_key.find(',') else {
            continue;
        };
        let value = parse_pref_value(&after_key[comma + 1..]);
        prefs.push((key.to_string(), value));
    }
    prefs
}

fn parse_pref_value(rest: &str) -> String {
    let value = rest.trim_start();
    if let Some(inner) = value.strip_prefix('"') {
        let mut out = String::new();
        let mut escape = false;
        for ch in inner.chars() {
            if escape {
                match ch {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    other => out.push(other),
                }
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                break;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        value.trim_end_matches([';', ')', ',']).trim().to_string()
    }
}

fn inspect_firefox_policies(path: &Path, findings: &mut Vec<HijackFinding>) {
    let Some(text) = crate::util::read_capped(path, 512 * 1024) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    let Some(policies) = json.get("policies") else {
        return;
    };
    if let Some(homepage) = policies.get("Homepage") {
        let url = homepage
            .get("URL")
            .and_then(|value| value.as_str())
            .or_else(|| homepage.as_str());
        if let Some(url) = url {
            if let Some((severity, note)) = url_risk(url) {
                push_finding(
                    findings,
                    HijackFinding {
                        browser: "Firefox".to_string(),
                        setting: "policies.Homepage.URL".to_string(),
                        current: url.to_string(),
                        expected:
                            "a homepage you recognize, preferably an https:// URL (or about:blank)"
                                .to_string(),
                        severity: severity.to_string(),
                        note: format!("{note} in {}", path.display()),
                        fix_hint: "Review the Firefox policy file with your administrator; enterprise policies can lock the homepage.".to_string(),
                    },
                );
            }
        }
    }
    if let Some(proxy) = policies.get("Proxy") {
        let mode = proxy
            .get("Mode")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        if !mode.is_empty()
            && !mode.eq_ignore_ascii_case("none")
            && !mode.eq_ignore_ascii_case("system")
        {
            push_finding(
                findings,
                HijackFinding {
                    browser: "Firefox".to_string(),
                    setting: "policies.Proxy".to_string(),
                    current: proxy.to_string(),
                    expected: "no proxy policy, or a proxy you recognize".to_string(),
                    severity: "low".to_string(),
                    note: format!(
                        "Firefox policy configures proxy mode `{mode}` ({})",
                        path.display()
                    ),
                    fix_hint: "Review the Firefox policy file with your administrator and remove unknown proxy settings.".to_string(),
                },
            );
        }
    }
}

fn inspect_chrome_preferences(
    browser: &str,
    profile: &str,
    path: &Path,
    findings: &mut Vec<HijackFinding>,
) {
    let Some(text) = crate::util::read_capped(path, 1024 * 1024) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    let source = format!("{profile}/Preferences");

    if let Some(homepage) = json.get("homepage").and_then(|value| value.as_str()) {
        let trimmed = homepage.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("chrome://newtab/")
            && !trimmed.eq_ignore_ascii_case("chrome://newtab")
        {
            if let Some((severity, note)) = url_risk(trimmed) {
                push_finding(
                    findings,
                    HijackFinding {
                        browser: browser.to_string(),
                        setting: "homepage".to_string(),
                        current: trimmed.to_string(),
                        expected:
                            "a homepage you recognize, preferably an https:// URL (or the New Tab page)"
                                .to_string(),
                        severity: severity.to_string(),
                        note: format!("{note} in {source} ({})", path.display()),
                        fix_hint: "Open the browser's On startup / Appearance settings, remove the unwanted homepage, and review extensions.".to_string(),
                    },
                );
            }
        }
    }

    if let Some(session) = json.get("session") {
        if let Some(urls) = session
            .get("startup_urls")
            .and_then(|value| value.as_array())
        {
            for url in urls.iter().filter_map(|value| value.as_str()) {
                if let Some((severity, note)) = url_risk(url) {
                    push_finding(
                        findings,
                        HijackFinding {
                            browser: browser.to_string(),
                            setting: "session.startup_urls".to_string(),
                            current: url.to_string(),
                            expected: "only startup pages you recognize over https://"
                                .to_string(),
                            severity: severity.to_string(),
                            note: format!("{note} in {source} ({})", path.display()),
                            fix_hint: "Open the browser's On startup settings and remove unknown startup pages.".to_string(),
                        },
                    );
                }
            }
        }
        if let Some(restore) = session.get("restore_on_startup") {
            if !restore
                .as_i64()
                .is_some_and(|value| (0..=5).contains(&value))
            {
                push_finding(
                    findings,
                    HijackFinding {
                        browser: browser.to_string(),
                        setting: "session.restore_on_startup".to_string(),
                        current: restore.to_string(),
                        expected: "integer 0-5".to_string(),
                        severity: "low".to_string(),
                        note: format!(
                            "Chromium session restore mode has an unexpected value in {source}"
                        ),
                        fix_hint: "Open the browser's On startup settings and choose the startup behavior you expect.".to_string(),
                    },
                );
            }
        }
    }
}

fn url_risk(url: &str) -> Option<(&'static str, String)> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (is_https, host) = parse_http_url(trimmed)?;
    if let Some(domain) = HIJACK_SEARCH_DOMAINS
        .iter()
        .copied()
        .find(|&domain| host.as_str() == domain || host.ends_with(&format!(".{domain}")))
    {
        return Some((
            "high",
            format!("URL points to known hijack/search-redirect domain {domain}"),
        ));
    }
    if !is_https && !is_local_host(&host) {
        let lower = trimmed.to_ascii_lowercase();
        let query = lower.split_once('?').map(|(_, query)| query).unwrap_or("");
        if !query.is_empty()
            && SUSPICIOUS_QUERY_TOKENS
                .iter()
                .any(|token| query.contains(token))
        {
            return Some((
                "medium",
                format!(
                    "Plain HTTP URL to non-local host {host} with redirect/search-like query parameters"
                ),
            ));
        }
    }
    None
}

fn is_local_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }
    false
}

fn push_finding(findings: &mut Vec<HijackFinding>, finding: HijackFinding) {
    let duplicate = findings.iter().any(|existing| {
        existing.browser == finding.browser
            && existing.setting == finding.setting
            && existing.current == finding.current
            && existing.expected == finding.expected
    });
    if !duplicate {
        findings.push(finding);
    }
}

/// Return a hosts file with the managed Yata Guard blocklist section
/// replaced idempotently.
///
/// Existing unrelated lines are preserved, old managed sections between the
/// begin/end markers are removed, and the result always ends with a newline.
/// This is a pure function and never writes to `/etc/hosts` itself.
pub fn apply_hosts_blocklist(existing_hosts: &str, blocklist: &WebBlocklist) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in existing_hosts.lines() {
        let trimmed = line.trim();
        if trimmed == HOSTS_BEGIN_MARKER {
            inside = true;
            continue;
        }
        if trimmed == HOSTS_END_MARKER {
            inside = false;
            continue;
        }
        if inside {
            continue;
        }
        kept.push(line);
    }
    while kept.last().is_some_and(|line| line.trim().is_empty()) {
        kept.pop();
    }

    let mut out = String::new();
    for line in kept {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(HOSTS_BEGIN_MARKER);
    out.push('\n');
    out.push_str(&blocklist.format_hosts_file());
    out.push_str(HOSTS_END_MARKER);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yata-web-test-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn url_parsing_and_parent_domain_matching() {
        let mut list = WebBlocklist::new();
        assert!(list.add_host("Example.COM.", "ads", "normalized"));
        assert!(!list.add_host("bad host", "x", ""));
        assert!(!list.add_host("-bad.example", "x", ""));
        assert!(!list.add_host("bad..example", "x", ""));

        let rule = list
            .check_url("https://user:pass@sub.example.com:8443/a?b=1#c")
            .expect("subdomain should match parent rule");
        assert_eq!(rule.host, "example.com");
        assert_eq!(rule.category, "ads");
        assert_eq!(
            list.check_url("http://example.com")
                .map(|rule| rule.host.as_str()),
            Some("example.com")
        );
        assert!(list.check_url("http://notexample.com").is_none());
        assert!(list.check_url("ftp://example.com/file").is_none());
        assert!(list.check_url("example.com").is_none());
        assert!(list.check_host("SUB.EXAMPLE.COM.").is_some());

        assert!(list.add_host("203.0.113.5", "blocked-ip", ""));
        assert!(list.check_url("http://203.0.113.5:8080/x").is_some());
        assert!(list.check_url("http://203.0.113.6/x").is_none());
    }

    #[test]
    fn parses_hosts_style_and_plain_lines() {
        let text = r#"
# comment
ads.example
tracker.example ads.example trackers
0.0.0.0 malware.test
127.0.0.1 telemetry.example telemetry analytics host
127.0.0.1 localhost
bad..example should-not-parse
0.0.0.0
"#;
        let list = WebBlocklist::load_text(text);
        assert_eq!(list.len(), 4);

        let ads = list.check_host("ads.example").expect("plain rule");
        assert_eq!(ads.category, "uncategorized");

        let tracker = list
            .check_host("sub.tracker.example")
            .expect("parent domain rule");
        assert_eq!(tracker.category, "ads.example");
        assert_eq!(tracker.note, "trackers");

        let malware = list
            .check_url("https://malware.test/path")
            .expect("hosts-style rule");
        assert_eq!(malware.host, "malware.test");

        let telemetry = list
            .check_host("telemetry.example")
            .expect("hosts-style rule with category and note");
        assert_eq!(telemetry.category, "telemetry");
        assert_eq!(telemetry.note, "analytics host");
        assert!(list.check_host("localhost").is_none());

        let formatted = list.format_hosts_file();
        assert!(formatted.contains("0.0.0.0 malware.test # uncategorized\n"));
        assert!(formatted.contains("0.0.0.0 tracker.example # ads.example\n"));

        let roundtrip = WebBlocklist::load_text(&formatted);
        assert_eq!(roundtrip.len(), 4);
        assert_eq!(
            roundtrip
                .check_host("malware.test")
                .expect("roundtrip rule")
                .category,
            "uncategorized"
        );

        let dir = temp_dir("load");
        let path = dir.join("list.txt");
        fs::write(&path, "file.example file-category\n").expect("write list");
        let loaded = WebBlocklist::load_file(&path).expect("load list file");
        assert!(loaded.check_host("file.example").is_some());
        assert!(WebBlocklist::load_file(dir.join("missing.txt")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_section_is_idempotent() {
        let mut list = WebBlocklist::new();
        list.add_host("ads.example", "ads", "");
        list.add_host("malware.test", "malware", "");
        let existing = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n";
        let once = apply_hosts_blocklist(existing, &list);
        let twice = apply_hosts_blocklist(&once, &list);

        assert_eq!(once, twice);
        assert!(once.starts_with(existing));
        assert!(once.ends_with('\n'));
        assert_eq!(once.matches(HOSTS_BEGIN_MARKER).count(), 1);
        assert_eq!(once.matches(HOSTS_END_MARKER).count(), 1);
        assert!(once.contains("0.0.0.0 ads.example # ads\n"));
        assert!(once.contains("0.0.0.0 malware.test # malware\n"));

        let mut updated = WebBlocklist::new();
        updated.add_host("new.example", "tracking", "");
        let replaced = apply_hosts_blocklist(&once, &updated);
        assert!(replaced.contains("127.0.0.1 localhost"));
        assert!(!replaced.contains("ads.example"));
        assert!(replaced.contains("0.0.0.0 new.example # tracking\n"));
        assert_eq!(apply_hosts_blocklist(&replaced, &updated), replaced);
    }

    #[test]
    fn embedded_default_uses_reserved_domains_only() {
        let list = WebBlocklist::embedded_default();
        assert!(list.len() >= 4);
        let rule = list
            .check_url("https://login.phishing.test/account")
            .expect("reserved test entry");
        assert_eq!(rule.host, "phishing.test");
        assert!(rule.note.contains("reserved"));
        assert!(list.check_url("https://malware.example/payload").is_some());
        assert!(list.check_url("https://example.com").is_none());
    }

    #[test]
    fn download_verdict_flags_risky_names_and_unreadable() {
        let dir = temp_dir("downloads");

        let safe_path = dir.join("notes.txt");
        fs::write(&safe_path, b"just harmless notes\n").expect("write safe file");
        let verdict = scan_download(&safe_path);
        assert!(verdict.safe);
        assert_eq!(verdict.verdict, "safe");
        assert!(verdict.hits.is_empty());

        let macro_path = dir.join("report.docm");
        fs::write(&macro_path, b"not a real document\n").expect("write macro-doc file");
        let verdict = scan_download(&macro_path);
        assert!(!verdict.safe);
        assert_eq!(verdict.verdict, "suspicious");
        assert!(verdict
            .hits
            .iter()
            .any(|hit| hit.rule == "download-risky-filename"));

        let archive_path = dir.join("bundle.zip");
        fs::write(&archive_path, b"plain bytes\n").expect("write archive file");
        let verdict = scan_download(&archive_path);
        assert!(!verdict.safe);
        assert_eq!(verdict.verdict, "suspicious");

        let double_path = dir.join("invoice.pdf.exe");
        fs::write(&double_path, b"plain bytes\n").expect("write double-extension file");
        let verdict = scan_download(&double_path);
        assert!(!verdict.safe);
        assert_ne!(verdict.verdict, "safe");

        let missing = scan_download(&dir.join("does-not-exist.bin"));
        assert!(!missing.safe);
        assert_eq!(missing.verdict, "unreadable");
        assert!(missing.hits.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hijack_detection_skips_missing_homes_and_flags_risky_prefs() {
        let parent = temp_dir("hijack");
        let missing = parent.join("no-such-home");
        assert!(detect_hijacks(std::slice::from_ref(&missing)).is_empty());

        let home = parent.join("home");
        let profile = home.join(".mozilla/firefox/test.default");
        fs::create_dir_all(&profile).expect("create firefox profile");
        let prefs_path = profile.join("prefs.js");
        let prefs = concat!(
            "user_pref(\"browser.startup.homepage\", \"http://search.hposts.com/?q=test\");\n",
            "user_pref(\"browser.search.defaultenginename\", \"MyWebSearch\");\n",
            "user_pref(\"network.proxy.type\", 1);\n",
        );
        fs::write(&prefs_path, prefs).expect("write firefox prefs");

        let chrome_profile = home.join(".config/google-chrome/Default");
        fs::create_dir_all(&chrome_profile).expect("create chrome profile");
        fs::write(
            chrome_profile.join("Preferences"),
            r#"{"homepage":"http://find.searchus.com/?aff=1","session":{"restore_on_startup":4,"startup_urls":["https://example.org"]}}"#,
        )
        .expect("write chrome prefs");

        let findings = detect_hijacks(std::slice::from_ref(&home));
        assert!(findings.iter().any(|finding| {
            finding.setting == "browser.startup.homepage"
                && finding.severity == "high"
                && finding.current.contains("search.hposts.com")
        }));
        assert!(findings
            .iter()
            .any(|finding| finding.setting == "browser.search.defaultenginename"));
        assert!(findings.iter().any(|finding| {
            finding.setting == "network.proxy.type" && finding.severity == "low"
        }));
        assert!(findings.iter().any(|finding| {
            finding.browser == "Google Chrome"
                && finding.setting == "homepage"
                && finding.severity == "high"
        }));
        assert_eq!(
            fs::read_to_string(&prefs_path).expect("read firefox prefs"),
            prefs
        );
        assert!(findings.iter().all(|finding| !finding.fix_hint.is_empty()));

        let _ = fs::remove_dir_all(&parent);
    }
}
