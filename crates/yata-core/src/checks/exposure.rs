//! Exploit-prone system settings and attack-surface exposure.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::path::{Path, PathBuf};

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

// ---------------------------------------------------------------------------
// EXP-1001 Namespace, userfaultfd and io_uring exposure
// ---------------------------------------------------------------------------

crate::declare_check!(
    AttackSurface,
    run_attack_surface,
    CheckMeta {
        id: "EXP-1001",
        title: "Kernel attack-surface switches",
        category: Category::Exposure,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Unprivileged user namespaces, userfaultfd and io_uring widen the kernel surface an attacker can reach from an ordinary account; many real privilege-escalation exploits start there. Turning them down for unprivileged users blocks whole exploit classes before a patch exists.",
        remediation: "Add to /etc/sysctl.d/99-yata-hardening.conf: `vm.unprivileged_userfaultfd = 0`, `kernel.io_uring_disabled = 1`, and either `kernel.unprivileged_userns_clone = 0` or `kernel.apparmor_restrict_unprivileged_userns = 1` on Ubuntu 24.04+. Apply with `sudo sysctl --system`. Some sandboxed apps (Flatpak, browsers) rely on user namespaces; prefer the AppArmor toggle if available.",
        references: &[
            "https://docs.kernel.org/admin-guide/sysctl/kernel.html",
            "https://ubuntu.com/security/actively-exploited-vulnerabilities-catalogue",
        ],
        tags: &["kernel", "sysctl", "exploit-mitigation", "sandbox"],
    }
);

fn run_attack_surface(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();

    // User namespaces: either the Debian toggle or the Ubuntu AppArmor
    // restriction is an acceptable mitigation.
    let clone = util::sysctl_int("kernel.unprivileged_userns_clone");
    let apparmor_restrict = util::sysctl_int("kernel.apparmor_restrict_unprivileged_userns");
    match (clone, apparmor_restrict) {
        (None, None) => {
            tally.skipped += 1;
            details.push(
                Detail::new("Unprivileged user namespaces", "no toggle exposed")
                    .with_status(Status::Info)
                    .with_note("this kernel does not expose the sysctl"),
            );
        }
        _ => {
            let restricted = clone == Some(0) || apparmor_restrict == Some(1);
            let status = if restricted {
                Status::Pass
            } else {
                Status::Warning
            };
            tally.record(status);
            let value = format!(
                "unprivileged_userns_clone={}, apparmor_restrict_unprivileged_userns={}",
                clone.map_or_else(|| "n/a".into(), |v| v.to_string()),
                apparmor_restrict.map_or_else(|| "n/a".into(), |v| v.to_string()),
            );
            details.push(
                Detail::new("Unprivileged user namespaces", value)
                    .with_status(status)
                    .with_note(if restricted {
                        "new user namespaces are restricted"
                    } else {
                        "expected clone=0 or apparmor restriction=1"
                    }),
            );
        }
    }

    for (key, expected, note) in [
        (
            "vm.unprivileged_userfaultfd",
            "0",
            "userfaultfd can be abused to stall and race kernel memory operations",
        ),
        (
            "kernel.io_uring_disabled",
            "1 or 2",
            "io_uring has a long history of local privilege-escalation bugs",
        ),
    ] {
        match util::sysctl_int(key) {
            Some(value) => {
                let status = if key == "kernel.io_uring_disabled" {
                    if value >= 1 {
                        Status::Pass
                    } else {
                        Status::Warning
                    }
                } else if value == 0 {
                    Status::Pass
                } else {
                    Status::Warning
                };
                tally.record(status);
                let note = if status == Status::Pass {
                    "restricted"
                } else {
                    note
                };
                details.push(
                    Detail::new(key, value.to_string())
                        .with_status(status)
                        .with_note(format!("expected {expected}; {note}")),
                );
            }
            None => {
                tally.skipped += 1;
                details.push(
                    Detail::new(key, "unavailable")
                        .with_status(Status::Info)
                        .with_note("this kernel does not expose the setting"),
                );
            }
        }
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("attack-surface settings"),
        details,
        remediation: None,
    }
}

// ---------------------------------------------------------------------------
// EXP-1002 Polkit rules
// ---------------------------------------------------------------------------

crate::declare_check!(
    PolkitRules,
    run_polkit_rules,
    CheckMeta {
        id: "EXP-1002",
        title: "Polkit authorization rules",
        category: Category::Exposure,
        severity: Severity::High,
        privilege: Privilege::Root,
        why: "Polkit decides whether desktop actions need an administrator password. A rule that returns `polkit.Result.YES` for a group or local user hands out root-equivalent powers without prompting, and a writable rules file lets any local account add one.",
        remediation: "Review files in /etc/polkit-1/rules.d and /usr/share/polkit-1/rules.d. Remove rules you did not create that grant `polkit.Result.YES` or `AUTH_ADMIN_KEEP` to broad groups; keep files owned by root and not writable by others (`sudo chown root:root FILE && sudo chmod 644 FILE`).",
        references: &[
            "https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html",
            "https://man.archlinux.org/man/polkit.rules.8",
        ],
        tags: &["polkit", "privilege-escalation", "authorization", "rules"],
    }
);

fn run_polkit_rules(ctx: &ScanContext) -> CheckOutcome {
    if let Some(skipped) = ctx.needs_root("read /etc/polkit-1/rules.d") {
        return skipped;
    }
    let mut files: Vec<PathBuf> = Vec::new();
    for dir in [
        "/etc/polkit-1/rules.d",
        "/run/polkit-1/rules.d",
        "/usr/share/polkit-1/rules.d",
    ] {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|e| e == "rules") {
                files.push(path);
            }
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return CheckOutcome::pass("No polkit rules installed")
            .with(Detail::new("Polkit rules", "none found").with_status(Status::Pass));
    }

    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut scanned = 0usize;

    for file in files.iter().take(200) {
        let Some(facts) = util::facts(file) else {
            continue;
        };
        let in_system = file.starts_with("/etc/polkit-1") || file.starts_with("/run/polkit-1");
        if facts.uid != 0
            || util::is_group_writable(facts.mode)
            || util::is_world_writable(facts.mode)
        {
            tally.record(Status::Fail);
            details.push(
                Detail::new(file.display().to_string(), util::mode_string(facts.mode))
                    .with_status(Status::Fail)
                    .with_note(
                        "polkit rule files must be owned by root and not writable by others",
                    ),
            );
        }
        let Some(text) = util::read_capped(file, 256 * 1024) else {
            continue;
        };
        scanned += 1;
        for (index, raw) in text.lines().enumerate() {
            let line = raw.split("//").next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with("/*") || line.starts_with('*') {
                continue;
            }
            if let Some((status, reason)) = polkit_rule_risk(line, in_system) {
                tally.record(status);
                if details.len() < 25 {
                    details.push(
                        Detail::new(
                            format!("{}:{}", file.display(), index + 1),
                            truncate(line, 140),
                        )
                        .with_status(status)
                        .with_note(reason),
                    );
                }
            }
        }
    }

    if tally.pass + tally.warn + tally.fail == 0 {
        tally.record(Status::Pass);
        details.push(
            Detail::new(
                "Polkit rules",
                format!("{scanned} file(s) inspected, no passwordless grants"),
            )
            .with_status(Status::Pass),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: if tally.fail > 0 || tally.warn > 0 {
            format!(
                "{} polkit rule issue(s) across {scanned} file(s)",
                tally.fail + tally.warn
            )
        } else {
            format!("{scanned} polkit rule file(s), no passwordless grants found")
        },
        details,
        remediation: None,
    }
}

fn polkit_rule_risk(line: &str, in_system: bool) -> Option<(Status, &'static str)> {
    if !line.contains("polkit.Result.YES") {
        return None;
    }
    let scoped = line.contains("subject.isInGroup")
        || line.contains("subject.user")
        || line.contains("subject.local");
    let blanket = line.contains("return polkit.Result.YES")
        || line.contains("return \"yes\"")
        || line.contains("polkit.Result.YES;");
    let auth =
        line.contains("auth_admin") || line.contains("AUTH_ADMIN") || line.contains("AUTH_SELF");
    if auth {
        return None;
    }
    if scoped || blanket {
        // The same line can carry both the scope check and the return in
        // compact rules; flag anything that yields YES without admin auth.
        return Some((
            if in_system {
                Status::Warning
            } else {
                Status::Info
            },
            "rule grants polkit.Result.YES without administrator authentication",
        ));
    }
    None
}

// ---------------------------------------------------------------------------
// EXP-1003 Sensitive /etc ownership and executable-bit audit
// ---------------------------------------------------------------------------

crate::declare_check!(
    SensitiveConfig,
    run_sensitive_config,
    CheckMeta {
        id: "EXP-1003",
        title: "Sensitive configuration permissions",
        category: Category::Exposure,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "System authentication, PAM, udev, module and dynamic-linker configuration is read as root. If a local user can write such a file, they can usually gain root; executable bits on plain configuration are also a sign of tampering or a mistake.",
        remediation: "For each flagged path restore `sudo chown root:root PATH` and remove write/exec permissions as appropriate, for example `sudo chmod 644 PATH` (use 440 for sudoers.d). Reload the affected service (PAM changes affect new logins; test in a second terminal before closing your session).",
        references: &[
            "https://www.cisecurity.org/controls",
            "https://man7.org/linux/man-pages/man5/pam.d.5.html",
        ],
        tags: &["permissions", "etc", "pam", "udev", "privilege-escalation"],
    }
);

fn run_sensitive_config(ctx: &ScanContext) -> CheckOutcome {
    const DIRS: &[(&str, bool)] = &[
        ("/etc/pam.d", false),
        ("/etc/security", true),
        ("/etc/polkit-1", true),
        ("/etc/udev/rules.d", false),
        ("/etc/sysctl.d", false),
        ("/etc/ld.so.conf.d", false),
        ("/etc/profile.d", false),
        ("/etc/modprobe.d", false),
        ("/etc/modules-load.d", false),
        ("/etc/sudoers.d", false),
        ("/etc/cron.d", false),
    ];
    const FILES: &[&str] = &[
        "/etc/environment",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/ld.so.preload",
        "/etc/security/access.conf",
    ];

    let mut paths: Vec<PathBuf> = FILES.iter().map(PathBuf::from).collect();
    for (dir, recursive) in DIRS {
        let root = Path::new(dir);
        if !root.is_dir() {
            continue;
        }
        if *recursive {
            for entry in walkdir::WalkDir::new(root)
                .max_depth(2)
                .follow_links(false)
                .into_iter()
                .filter_map(Result::ok)
            {
                if ctx.expired() {
                    break;
                }
                if entry.file_type().is_file() {
                    paths.push(entry.path().to_path_buf());
                }
            }
        } else if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    paths.push(path);
                }
            }
        }
    }
    paths.sort();
    paths.dedup();

    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut checked = 0usize;

    for path in &paths {
        if ctx.expired() {
            break;
        }
        let Some(facts) = util::facts(path) else {
            continue;
        };
        if !facts.is_symlink {
            checked += 1;
        }
        let executable_allowed = path.starts_with("/etc/profile.d")
            && path.extension().is_some_and(|e| e == "sh" || e == "csh");
        let mut issues: Vec<(Status, String)> = Vec::new();
        if facts.uid != 0 {
            issues.push((Status::Fail, format!("owned by uid {}", facts.uid)));
        }
        if util::is_world_writable(facts.mode) {
            issues.push((Status::Fail, "world-writable configuration".into()));
        } else if util::is_group_writable(facts.mode) {
            issues.push((Status::Warning, "group-writable configuration".into()));
        }
        if !facts.is_dir
            && !executable_allowed
            && !path.starts_with("/etc/profile.d")
            && !path.starts_with("/etc/security")
            && facts.mode & 0o111 != 0
        {
            issues.push((
                Status::Warning,
                "configuration file has an executable bit set".into(),
            ));
        }
        for (status, reason) in issues {
            tally.record(status);
            if details.len() < 30 {
                details.push(
                    Detail::new(path.display().to_string(), util::mode_string(facts.mode))
                        .with_status(status)
                        .with_note(reason),
                );
            }
        }
    }

    if tally.pass + tally.warn + tally.fail == 0 {
        tally.record(Status::Pass);
        details.push(
            Detail::new(
                "Sensitive configuration",
                format!("{checked} file(s) checked, ownership and modes correct"),
            )
            .with_status(Status::Pass),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: if tally.fail > 0 || tally.warn > 0 {
            format!(
                "{} permission issue(s) in {checked} sensitive configuration file(s)",
                tally.fail + tally.warn
            )
        } else {
            format!("{checked} sensitive /etc file(s), ownership and modes correct")
        },
        details,
        remediation: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polkit_patterns() {
        assert!(polkit_rule_risk(
            "if (subject.isInGroup(\"sudo\")) return polkit.Result.YES;",
            true
        )
        .is_some());
        assert!(polkit_rule_risk("return polkit.Result.AUTH_ADMIN_KEEP;", true).is_none());
        assert!(polkit_rule_risk(
            "if (subject.isInGroup(\"wheel\")) return polkit.Result.AUTH_ADMIN;",
            true
        )
        .is_none());
        assert!(polkit_rule_risk(
            "polkit.addRule(function(action, subject) { return polkit.Result.YES; });",
            false
        )
        .is_some_and(|(s, _)| s == Status::Info));
    }

    #[test]
    fn truncation() {
        assert_eq!(truncate("hello", 10), "hello");
        assert_eq!(truncate("hello", 4), "hel…");
    }
}
