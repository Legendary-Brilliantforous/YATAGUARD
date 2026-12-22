//! Patching, support lifetime, malware signatures and clock trust.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::path::Path;

crate::declare_check!(
    AutoUpdates,
    run_auto_updates,
    CheckMeta {
        id: "UPD-301",
        title: "Automatic security updates",
        category: Category::Updates,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Most real-world Linux compromises use a vulnerability that already had a patch. Automatic security updates close that window while you sleep.",
        remediation: "Ubuntu/Zorin: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure --priority=low unattended-upgrades`. Fedora: `sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic.timer`.",
        references: &["https://help.ubuntu.com/community/AutomaticSecurityUpdates"],
        tags: &["updates", "patching", "unattended"],
    }
);

fn run_auto_updates(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let family = ctx.host.family.as_str();

    if family == "debian" || ctx.host.package_manager == "apt-get" {
        let periodic = util::read_text("/etc/apt/apt.conf.d/20auto-upgrades").unwrap_or_default();
        let lists = periodic
            .to_lowercase()
            .contains("update-package-lists \"1\"");
        let upgrade = periodic.to_lowercase().contains("unattended-upgrade \"1\"");
        tally.record(if upgrade {
            Status::Pass
        } else {
            Status::Warning
        });
        details.push(
            Detail::new(
                "Package list refresh",
                if lists { "automatic" } else { "not automatic" },
            )
            .with_status(if lists { Status::Pass } else { Status::Warning }),
        );
        details.push(
            Detail::new(
                "Security upgrades",
                if upgrade { "automatic" } else { "manual" },
            )
            .with_status(if upgrade {
                Status::Pass
            } else {
                Status::Warning
            })
            .with_note("APT::Periodic::Unattended-Upgrade \"1\";"),
        );

        let has_tool = Path::new("/usr/bin/unattended-upgrade").exists();
        tally.record(if has_tool {
            Status::Pass
        } else {
            Status::Warning
        });
        details.push(
            Detail::new(
                "unattended-upgrades",
                if has_tool {
                    "installed"
                } else {
                    "not installed"
                },
            )
            .with_status(if has_tool {
                Status::Pass
            } else {
                Status::Warning
            }),
        );

        let security_origin = util::read_text("/etc/apt/apt.conf.d/50unattended-upgrades")
            .map(|t| t.contains("-security") || t.to_lowercase().contains("security"))
            .unwrap_or(false);
        details.push(
            Detail::new(
                "Security origin enabled",
                if security_origin { "yes" } else { "not found" },
            )
            .with_status(if security_origin {
                Status::Pass
            } else {
                Status::Warning
            }),
        );
        if security_origin {
            tally.record(Status::Pass);
        } else {
            tally.record(Status::Warning);
        }
    } else if family == "rpm" {
        let automatic = util::read_text("/etc/dnf/automatic.conf").unwrap_or_default();
        let apply = automatic
            .lines()
            .any(|l| l.trim().starts_with("apply_updates") && l.contains("yes"));
        let timer = ctx.cmd_timeout(
            "systemctl",
            &["is-active", "dnf-automatic.timer"],
            std::time::Duration::from_secs(2),
        );
        let timer_active = timer.ok() && timer.stdout.trim() == "active";
        tally.record(if apply || timer_active {
            Status::Pass
        } else {
            Status::Warning
        });
        details.push(
            Detail::new(
                "dnf-automatic",
                if timer_active {
                    "timer active"
                } else {
                    "not active"
                },
            )
            .with_status(if timer_active {
                Status::Pass
            } else {
                Status::Warning
            }),
        );
        details.push(
            Detail::new("apply_updates", if apply { "yes" } else { "no" }).with_status(if apply {
                Status::Pass
            } else {
                Status::Warning
            }),
        );
    } else {
        return CheckOutcome::info(format!(
            "Automatic update guidance is not implemented for {}",
            ctx.host.os_name
        ))
        .with(Detail::new("Package manager", &ctx.host.package_manager).with_status(Status::Info));
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("automatic update settings"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    PendingUpdates,
    run_pending,
    CheckMeta {
        id: "UPD-302",
        title: "Pending updates and reboot",
        category: Category::Updates,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Updates that are downloaded but not installed leave known holes open. A pending kernel update also means the running kernel is still vulnerable until reboot.",
        remediation: "Install updates with `sudo apt upgrade` (or your package manager) and reboot when the kernel or core libraries change.",
        references: &["https://ubuntu.com/security/notices"],
        tags: &["updates", "security", "reboot"],
    }
);

fn run_pending(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();

    if ctx.host.family == "debian" {
        if let Some(text) = util::read_text("/var/lib/update-notifier/updates-available") {
            let (total, security) = parse_updates_available(&text);
            let status = if security > 0 {
                Status::Warning
            } else if total > 0 {
                Status::Info
            } else {
                Status::Pass
            };
            tally.record(if security > 0 {
                Status::Warning
            } else {
                Status::Pass
            });
            details.push(
                Detail::new(
                    "Available updates",
                    format!("{total} total, {security} security"),
                )
                .with_status(status)
                .with_note(if security > 0 {
                    "security updates should be installed promptly"
                } else {
                    "no pending security updates reported"
                }),
            );
        } else {
            details.push(
                Detail::new("Available updates", "not reported")
                    .with_status(Status::Info)
                    .with_note("the update-notifier cache is absent"),
            );
        }

        let stamp = [
            "/var/lib/apt/periodic/update-success-stamp",
            "/var/lib/apt/lists",
        ]
        .iter()
        .filter_map(util::facts)
        .map(|f| f.mtime)
        .max();
        if let Some(mtime) = stamp {
            let age = util::age_days(mtime);
            let status = if age > 14 {
                Status::Warning
            } else {
                Status::Pass
            };
            tally.record(status);
            details.push(
                Detail::new("Package index age", format!("{age} days"))
                    .with_status(status)
                    .with_note("refreshed automatically when updates are enabled"),
            );
        }
    } else {
        details.push(
            Detail::new("Update cache", "not inspected for this distribution")
                .with_status(Status::Info),
        );
    }

    if Path::new("/var/run/reboot-required").exists() {
        tally.record(Status::Warning);
        let reason = util::read_text("/var/run/reboot-required.pkgs")
            .map(|t| t.lines().take(4).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        details.push(
            Detail::new(
                "Reboot required",
                if reason.is_empty() {
                    "yes".into()
                } else {
                    reason
                },
            )
            .with_status(Status::Warning)
            .with_note("the running kernel or libraries are older than what is installed"),
        );
    } else {
        details.push(Detail::new("Reboot required", "no").with_status(Status::Pass));
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("update findings"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    SupportWindow,
    run_support_window,
    CheckMeta {
        id: "UPD-303",
        title: "Operating system support window",
        category: Category::Updates,
        severity: Severity::Critical,
        privilege: Privilege::User,
        why: "Once a distribution stops receiving security patches, every new vulnerability stays open forever. This is the most common reason an otherwise clean machine becomes unsafe.",
        remediation: "Plan an upgrade to a supported release before the end date. Ubuntu LTS users can extend 20.04/22.04 with Ubuntu Pro ESM if an upgrade is not possible yet.",
        references: &["https://endoflife.date/ubuntu", "https://endoflife.date/debian"],
        tags: &["eol", "support", "upgrade"],
    }
);

fn run_support_window(ctx: &ScanContext) -> CheckOutcome {
    let id = ctx.host.os_id.to_lowercase();
    let version = ctx.host.os_version.clone();
    if id.is_empty() {
        return CheckOutcome::skipped("Distribution could not be identified");
    }
    if matches!(
        id.as_str(),
        "arch" | "manjaro" | "opensuse-tumbleweed" | "gentoo"
    ) {
        return CheckOutcome::pass("Rolling release; no fixed end-of-life date")
            .with(Detail::new("Support model", "rolling").with_status(Status::Pass));
    }
    let Some((end_year, end_month)) = support_end(&id, &version) else {
        return CheckOutcome::info(format!(
            "Support end for {} {} is not in Yata Guard's table yet",
            ctx.host.os_name, version
        ))
        .with(Detail::new("Support window", "unknown").with_status(Status::Info));
    };

    let (now_year, now_month) = current_year_month();
    let months_left = (end_year - now_year) * 12 + end_month as i32 - now_month;
    let end_text = format!("{end_year}-{end_month:02}");

    if months_left < 0 {
        let esm = id == "ubuntu" && version.starts_with("20.04");
        let status = if esm { Status::Warning } else { Status::Fail };
        return CheckOutcome {
            status,
            summary: if esm {
                format!(
                    "{} {} is past standard support; Ubuntu Pro ESM is required",
                    ctx.host.os_name, version
                )
            } else {
                format!("{} {} is end-of-life", ctx.host.os_name, version)
            },
            details: vec![Detail::new("Support ended", end_text)
                .with_status(status)
                .with_note("no new security patches are published for this release")],
            remediation: None,
        };
    }

    let status = if months_left <= 6 {
        Status::Warning
    } else {
        Status::Pass
    };
    CheckOutcome {
        status,
        summary: if status == Status::Pass {
            format!("Supported until {end_text}")
        } else {
            format!("Support ends in {months_left} months ({end_text})")
        },
        details: vec![Detail::new("Support ends", end_text)
            .with_status(status)
            .with_note(format!("{months_left} months remaining"))],
        remediation: None,
    }
}

crate::declare_check!(
    MalwareScanner,
    run_malware_scanner,
    CheckMeta {
        id: "UPD-304",
        title: "Malware scanner and signatures",
        category: Category::Updates,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "Linux malware is real, and a scanner is also a safety net when you share files with Windows machines. An outdated signature database is nearly useless.",
        remediation: "Install a signature scanner for your distribution, refresh its database regularly, and scan downloads and shared folders. Choose a maintained package and review detections before removing files.",
        references: &["https://docs.clamav.net/"],
        tags: &["clamav", "malware", "signatures"],
    }
);

fn run_malware_scanner(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let installed = util::have("clamscan") || util::have("clamdscan");

    if !installed {
        tally.record(Status::Warning);
        details.push(
            Detail::new("Signature scanner", "not installed")
                .with_status(Status::Warning)
                .with_note("a scanner is optional on Linux but useful for shared files"),
        );
        return CheckOutcome {
            status: tally.status(),
            summary: "No malware scanner is installed".into(),
            details,
            remediation: None,
        };
    }

    let version = ctx.cmd_timeout(
        "clamscan",
        &["--version"],
        std::time::Duration::from_secs(3),
    );
    details.push(
        Detail::new(
            "Signature scanner",
            version.out().lines().next().unwrap_or("installed"),
        )
        .with_status(Status::Pass),
    );
    tally.record(Status::Pass);

    let mut newest: Option<i64> = None;
    for name in [
        "daily.cvd",
        "daily.cld",
        "main.cvd",
        "main.cld",
        "bytecode.cvd",
        "bytecode.cld",
    ] {
        if let Some(f) = util::facts(Path::new("/var/lib/clamav").join(name)) {
            newest = Some(newest.map_or(f.mtime, |m| m.max(f.mtime)));
        }
    }
    match newest {
        Some(mtime) => {
            let age = util::age_days(mtime);
            let status = if age > 7 {
                Status::Warning
            } else {
                Status::Pass
            };
            tally.record(status);
            details.push(
                Detail::new("Signature age", format!("{age} days"))
                    .with_status(status)
                    .with_note("freshclam should update this at least daily"),
            );
        }
        None => {
            tally.record(Status::Warning);
            details.push(
                Detail::new("Signatures", "no database found")
                    .with_status(Status::Warning)
                    .with_note("run `sudo freshclam` once"),
            );
        }
    }

    if service_active(ctx, "clamav-freshclam") || service_active(ctx, "clamav-daemon") {
        details.push(Detail::new("Signature scanner services", "active").with_status(Status::Pass));
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("scanner settings"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    Repositories,
    run_repositories,
    CheckMeta {
        id: "UPD-305",
        title: "Package source trust",
        category: Category::Updates,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "A package repository with signature checks disabled can deliver a tampered package straight into a root-owned update. Attackers know this and target repository configuration.",
        remediation: "Remove `trusted=yes` and `AllowInsecureRepositories` settings. Prefer signed repositories and keep third-party sources to a minimum you recognise.",
        references: &["https://wiki.debian.org/SecureApt"],
        tags: &["apt", "gpg", "repositories"],
    }
);

fn run_repositories(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut insecure = Vec::new();
    let mut third_party = Vec::new();
    let mut sources = 0usize;

    let mut paths = vec![std::path::PathBuf::from("/etc/apt/sources.list")];
    for dir in ["/etc/apt/sources.list.d", "/etc/yum.repos.d"] {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .extension()
                    .is_some_and(|e| e == "list" || e == "sources" || e == "repo")
                {
                    paths.push(path);
                }
            }
        }
    }

    for path in paths {
        let Some(text) = util::read_text(&path) else {
            continue;
        };
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            sources += 1;
            let lower = line.to_lowercase();
            if lower.starts_with("deb ") || lower.starts_with("deb-src ") {
                if lower.contains("trusted=yes") {
                    insecure.push(format!("{}: trusted=yes", path.display()));
                }
                if lower.contains("http://") {
                    details.push(
                        Detail::new("Unencrypted source", line.chars().take(96).collect::<String>())
                            .with_status(Status::Info)
                            .with_note("APT still verifies package signatures; https prevents metadata tampering"),
                    );
                }
                let official = [
                    "archive.ubuntu.com",
                    "security.ubuntu.com",
                    "ports.ubuntu.com",
                    "deb.debian.org",
                    "security.debian.org",
                    "packages.zorinos.com",
                ]
                .iter()
                .any(|host| lower.contains(host));
                if !official {
                    third_party.push(line.chars().take(96).collect::<String>());
                }
            }
            if lower.contains("gpgcheck=0") || lower.contains("repo_gpgcheck=0") {
                insecure.push(format!("{}: gpgcheck disabled", path.display()));
            }
        }
    }

    if let Ok(entries) = std::fs::read_dir("/etc/apt/apt.conf.d") {
        for entry in entries.flatten() {
            if let Some(text) = util::read_text(entry.path()) {
                let lower = text.to_lowercase();
                if lower.contains("allowinsecurerepositories \"true\"")
                    || lower.contains("allowdowngradetoinsecurerepositories \"true\"")
                {
                    insecure.push(format!(
                        "{}: insecure repositories allowed",
                        entry.path().display()
                    ));
                }
            }
        }
    }

    if !insecure.is_empty() {
        tally.record(Status::Fail);
        details.push(
            Detail::new("Signature checks disabled", insecure.join(" | "))
                .with_status(Status::Fail),
        );
    } else {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Signature checks", "enabled for all configured sources")
                .with_status(Status::Pass),
        );
    }

    if !third_party.is_empty() {
        details.push(
            Detail::new(
                "Third-party sources",
                format!("{} configured", third_party.len()),
            )
            .with_status(Status::Info)
            .with_note(third_party.join(" | ")),
        );
    }
    if sources == 0 {
        details.push(Detail::new("Sources", "no package sources found").with_status(Status::Info));
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("package source checks"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    ClockSync,
    run_clock,
    CheckMeta {
        id: "UPD-306",
        title: "Clock synchronization",
        category: Category::Updates,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "TLS certificates, sudo timestamps, logs and file signatures all depend on the clock. A drifting clock causes confusing failures and weakens audit trails.",
        remediation: "Enable systemd-timesyncd with `sudo timedatectl set-ntp true`, or run chrony. Check with `timedatectl`.",
        references: &["https://www.freedesktop.org/software/systemd/man/timedatectl.html"],
        tags: &["time", "ntp", "tls"],
    }
);

fn run_clock(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();

    let sync = ctx.cmd_timeout(
        "timedatectl",
        &["show", "-p", "NTPSynchronized", "--value"],
        std::time::Duration::from_secs(2),
    );
    let synchronized = if sync.ok() {
        Some(sync.stdout.trim() == "yes")
    } else if Path::new("/run/systemd/timesync/synchronized").exists() {
        Some(true)
    } else {
        None
    };

    match synchronized {
        Some(true) => {
            tally.record(Status::Pass);
            details.push(Detail::new("NTP synchronized", "yes").with_status(Status::Pass));
        }
        Some(false) => {
            tally.record(Status::Warning);
            details.push(
                Detail::new("NTP synchronized", "no")
                    .with_status(Status::Warning)
                    .with_note("check network access to the configured time servers"),
            );
        }
        None => {
            details.push(
                Detail::new("NTP synchronized", "unknown")
                    .with_status(Status::Info)
                    .with_note("timedatectl is unavailable"),
            );
        }
    }

    for unit in ["systemd-timesyncd", "chronyd", "ntpd"] {
        if service_active(ctx, unit) {
            tally.record(Status::Pass);
            details.push(Detail::new(unit, "active").with_status(Status::Pass));
            break;
        }
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("clock settings"),
        details,
        remediation: None,
    }
}

fn service_active(ctx: &ScanContext, unit: &str) -> bool {
    let out = ctx.cmd_timeout(
        "systemctl",
        &["is-active", unit],
        std::time::Duration::from_secs(2),
    );
    out.ok() && out.stdout.trim() == "active"
}

fn parse_updates_available(text: &str) -> (u32, u32) {
    let mut total = 0;
    let mut security = 0;
    for line in text.lines() {
        let lower = line.to_lowercase();
        let first_number = line.split_whitespace().find_map(|w| {
            w.trim_matches(|c: char| !c.is_ascii_digit())
                .parse::<u32>()
                .ok()
        });
        if let Some(n) = first_number {
            if lower.contains("security update") {
                security = n;
            } else if lower.contains("update") && total == 0 {
                total = n;
            }
        }
    }
    (total.max(security), security)
}

fn current_year_month() -> (i32, i32) {
    let iso = util::now_iso();
    let year = iso.get(0..4).and_then(|s| s.parse().ok()).unwrap_or(2026);
    let month = iso.get(5..7).and_then(|s| s.parse().ok()).unwrap_or(1);
    (year, month)
}

/// Standard support end dates. Deliberately conservative: a warning is better
/// than silently treating an unsupported release as safe.
fn support_end(id: &str, version: &str) -> Option<(i32, u32)> {
    let major = version.split('.').next().unwrap_or(version);
    match id {
        "ubuntu" => match version {
            "14.04" => Some((2019, 4)),
            "16.04" => Some((2021, 4)),
            "18.04" => Some((2023, 5)),
            "20.04" => Some((2025, 5)),
            "22.04" => Some((2027, 4)),
            "24.04" => Some((2029, 4)),
            "24.10" => Some((2025, 7)),
            "25.04" => Some((2026, 1)),
            "25.10" => Some((2026, 7)),
            "26.04" => Some((2031, 4)),
            _ => None,
        },
        "debian" => match major {
            "10" => Some((2024, 6)),
            "11" => Some((2026, 8)),
            "12" => Some((2028, 6)),
            "13" => Some((2030, 6)),
            _ => None,
        },
        "linuxmint" | "lmde" => match major {
            "20" => Some((2025, 4)),
            "21" => Some((2027, 4)),
            "22" => Some((2029, 4)),
            _ => None,
        },
        "zorin" => match major {
            "16" => Some((2025, 4)),
            "17" => Some((2027, 6)),
            "18" => Some((2029, 6)),
            _ => None,
        },
        "fedora" => match major {
            "40" => Some((2025, 5)),
            "41" => Some((2025, 12)),
            "42" => Some((2026, 5)),
            "43" => Some((2026, 12)),
            "44" => Some((2027, 5)),
            "45" => Some((2027, 12)),
            _ => None,
        },
        "pop" => match major {
            "22" => Some((2027, 4)),
            "24" => Some((2029, 4)),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_cache_parsing() {
        let text =
            "7 updates can be applied immediately.\n\n3 of these updates are security updates.\n";
        assert_eq!(parse_updates_available(text), (7, 3));
        let text = "1 update can be applied immediately.\n";
        assert_eq!(parse_updates_available(text), (1, 0));
    }

    #[test]
    fn support_table() {
        assert_eq!(support_end("ubuntu", "24.04"), Some((2029, 4)));
        assert_eq!(support_end("debian", "12"), Some((2028, 6)));
        assert_eq!(support_end("zorin", "18.2"), Some((2029, 6)));
    }
}
