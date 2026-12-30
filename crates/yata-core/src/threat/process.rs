//! Process and fileless-threat inspection using `/proc` only.

use super::signatures;
use super::{status_for_severity, ContentHit, ThreatClass};
use crate::model::{Severity, Status};
use crate::util;
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct ProcHit {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub exe: String,
    pub cmdline: String,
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

/// Parent PID from a `/proc/<pid>/status` body, or 0 when absent/unparseable.
fn parse_ppid(status: &str) -> u32 {
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

/// Real UID (first number on the `Uid:` line of `/proc/<pid>/status`).
fn parse_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
}

/// Look up a user name for `uid` in `/etc/passwd` content (`name:x:uid:...`).
fn passwd_name_for_uid(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        fields.next()?; // password placeholder
        let id = fields.next()?.parse::<u32>().ok()?;
        (id == uid && !name.is_empty()).then(|| name.to_string())
    })
}

/// Resolve a UID to its passwd name, falling back to the numeric string.
fn resolve_user(uid: u32, passwd: &str) -> String {
    passwd_name_for_uid(passwd, uid).unwrap_or_else(|| uid.to_string())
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
    ppid: u32,
    user: &str,
    exe: &str,
    cmdline: &str,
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
        ppid,
        user: user.to_string(),
        exe: truncate(exe, 180),
        cmdline: truncate(cmdline, 240),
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
    let passwd = util::read_text("/etc/passwd").unwrap_or_default();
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
        let status = util::read_capped(base.join("status"), 4096).unwrap_or_default();
        let ppid = parse_ppid(&status);
        let user = parse_uid(&status)
            .map(|uid| resolve_user(uid, &passwd))
            .unwrap_or_default();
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
                ppid,
                &user,
                &exe,
                &cmdline,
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
                ppid,
                &user,
                &exe,
                &cmdline,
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
                    ppid,
                    &user,
                    &exe,
                    &cmdline,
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
                ppid,
                &user,
                &exe,
                &cmdline,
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
                            ppid,
                            &user,
                            &exe,
                            &cmdline,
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
                            ppid,
                            &user,
                            &exe,
                            &cmdline,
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
                        ppid,
                        &user,
                        &exe,
                        &cmdline,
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
    use super::{
        env_path_is_risky, is_runtime_jit_temp, parse_ppid, parse_uid, passwd_name_for_uid,
        resolve_user,
    };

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

    #[test]
    fn ppid_is_parsed_from_status() {
        let status =
            "Name:\tworker\nState:\tS (sleeping)\nPPid:\t4242\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_ppid(status), 4242);
        assert_eq!(parse_ppid("Name:\tinit\n"), 0);
        assert_eq!(parse_ppid("PPid:\tnot-a-number\n"), 0);
        assert_eq!(parse_ppid(""), 0);
    }

    #[test]
    fn real_uid_uses_first_uid_field() {
        let status = "Name:\tworker\nUid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_uid(status), Some(1000));
        assert_eq!(parse_uid("Uid:\t65534\t65534\t65534\t65534\n"), Some(65534));
        assert_eq!(parse_uid("Name:\tworker\n"), None);
        assert_eq!(parse_uid("Uid:\t\tnope\n"), None);
        assert_eq!(parse_uid(""), None);
    }

    #[test]
    fn passwd_entry_resolves_uid_name() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      alice:x:4242:4242:Alice:/home/alice:/bin/sh\n\
                      svc:x:5000:5000:Service:/nonexistent:/usr/sbin/nologin\n";
        assert_eq!(passwd_name_for_uid(passwd, 0).as_deref(), Some("root"));
        assert_eq!(passwd_name_for_uid(passwd, 4242).as_deref(), Some("alice"));
        assert_eq!(passwd_name_for_uid(passwd, 9999), None);
        assert_eq!(passwd_name_for_uid("", 4242), None);
        // malformed lines are ignored without breaking later entries
        let malformed = "broken\nalice:x:4242:4242:Alice:/home/alice:/bin/sh\n";
        assert_eq!(
            passwd_name_for_uid(malformed, 4242).as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn resolve_user_falls_back_to_numeric_uid() {
        let passwd = "alice:x:4242:4242:Alice:/home/alice:/bin/sh\n";
        assert_eq!(resolve_user(4242, passwd), "alice");
        assert_eq!(resolve_user(9999, passwd), "9999");
        assert_eq!(resolve_user(9999, ""), "9999");
    }
}
