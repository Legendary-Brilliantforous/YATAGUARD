//! System health and diagnostic checks.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

crate::declare_check!(
    DiskSpace,
    run_disk,
    CheckMeta {
        id: "DIA-701",
        title: "Disk space",
        category: Category::Diagnostics,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "A full root or home filesystem breaks logging, updates and the desktop itself, and makes recovery harder during an incident.",
        remediation: "Find large files with `du -xh --max-depth=2 / | sort -h | tail -20`, clear package caches (`sudo apt clean`), and remove old kernels or snap revisions.",
        references: &["https://man7.org/linux/man-pages/man2/statvfs.2.html"],
        tags: &["disk", "storage", "health"],
    }
);

fn run_disk(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mounts = util::read_text("/proc/mounts").unwrap_or_default();
    let mut seen = HashSet::new();
    let mut checked = 0usize;

    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let fstype = fields[2];
        let real = matches!(
            fstype,
            "ext2"
                | "ext3"
                | "ext4"
                | "xfs"
                | "btrfs"
                | "f2fs"
                | "jfs"
                | "reiserfs"
                | "vfat"
                | "exfat"
                | "ntfs"
                | "ntfs3"
                | "zfs"
                | "fuseblk"
        );
        if !real {
            continue;
        }
        let mount = fields[1].replace("\\040", " ");
        if !seen.insert(mount.clone()) {
            continue;
        }
        let Ok(stat) = rustix::fs::statvfs(mount.as_str()) else {
            continue;
        };
        if stat.f_blocks == 0 {
            continue;
        }
        checked += 1;
        let total = stat.f_blocks * stat.f_frsize;
        let avail = stat.f_bavail * stat.f_frsize;
        let used = total.saturating_sub(stat.f_bfree * stat.f_frsize);
        let pct = if used + avail > 0 {
            ((used as f64 / (used + avail) as f64) * 100.0).round() as u8
        } else {
            0
        };
        let status = if pct >= 95 {
            Status::Fail
        } else if pct >= 85 {
            Status::Warning
        } else {
            Status::Pass
        };
        tally.record(status);
        let inode_note = if stat.f_files > 0 {
            let inode_pct = util::percent(stat.f_files - stat.f_ffree, stat.f_files);
            if inode_pct >= 95 {
                format!("; inodes {inode_pct}% used")
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        details.push(
            Detail::new(
                mount,
                format!(
                    "{pct}% used, {} free of {}",
                    util::human_bytes(avail),
                    util::human_bytes(total)
                ),
            )
            .with_status(status)
            .with_note(format!("{fstype}{inode_note}")),
        );
    }

    if checked == 0 {
        return CheckOutcome::info("No real filesystems could be inspected")
            .with(Detail::new("Filesystems", "none readable").with_status(Status::Info));
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("filesystems"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    MemoryPressure,
    run_memory,
    CheckMeta {
        id: "DIA-702",
        title: "Memory and swap pressure",
        category: Category::Diagnostics,
        severity: Severity::Low,
        privilege: Privilege::User,
        why: "When memory runs out the desktop stutters or the kernel kills programs. Heavy swap use also wears SSDs and makes everything sluggish.",
        remediation: "Close heavy browser tabs or add RAM. If swap is almost full, check for a runaway process in the task monitor and reboot to clear a leak.",
        references: &["https://docs.kernel.org/filesystems/proc.html"],
        tags: &["memory", "swap", "performance"],
    }
);

fn run_memory(ctx: &ScanContext) -> CheckOutcome {
    let Some(meminfo) = util::read_text("/proc/meminfo") else {
        return CheckOutcome::error("Could not read /proc/meminfo");
    };
    let mut map = std::collections::HashMap::new();
    for line in meminfo.lines() {
        if let Some((key, rest)) = line.split_once(':') {
            if let Some(value) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                map.insert(key, value);
            }
        }
    }
    let total = *map.get("MemTotal").unwrap_or(&0);
    let available = *map.get("MemAvailable").unwrap_or(&0);
    let swap_total = *map.get("SwapTotal").unwrap_or(&0);
    let swap_free = *map.get("SwapFree").unwrap_or(&0);

    let mut details = Vec::new();
    let mut tally = Tally::default();

    if total > 0 {
        let used = total.saturating_sub(available);
        let pct = util::percent(used, total);
        let status = if pct >= 92 {
            Status::Warning
        } else {
            Status::Pass
        };
        tally.record(status);
        details.push(
            Detail::new(
                "Memory",
                format!(
                    "{} used of {} ({pct}%)",
                    util::human_bytes(used * 1024),
                    util::human_bytes(total * 1024)
                ),
            )
            .with_status(status),
        );
    }

    if swap_total > 0 {
        let used = swap_total.saturating_sub(swap_free);
        let pct = util::percent(used, swap_total);
        let status = if pct >= 80 {
            Status::Warning
        } else {
            Status::Pass
        };
        tally.record(status);
        details.push(
            Detail::new(
                "Swap",
                format!(
                    "{} of {} used ({pct}%)",
                    util::human_bytes(used * 1024),
                    util::human_bytes(swap_total * 1024)
                ),
            )
            .with_status(status),
        );
    } else {
        details.push(
            Detail::new("Swap", "none configured")
                .with_status(Status::Info)
                .with_note("fine with enough RAM; suspend-to-disk needs swap"),
        );
    }

    if let Some(loadavg) = util::read_text("/proc/loadavg") {
        if let Some(load) = loadavg
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
        {
            let threads = ctx.host.cpu_threads.max(1) as f64;
            let busy = load > threads * 1.25;
            details.push(
                Detail::new(
                    "Load average (1 min)",
                    format!("{load:.2} on {} threads", threads as usize),
                )
                .with_status(if busy { Status::Warning } else { Status::Info })
                .with_note(if busy {
                    "above one runnable task per thread"
                } else {
                    "normal"
                }),
            );
        }
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("memory checks"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    FailedUnits,
    run_failed_units,
    CheckMeta {
        id: "DIA-703",
        title: "Failed system services",
        category: Category::Diagnostics,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "A failed service is often the first visible symptom of a broken update or an intrusion attempt against a daemon. The logs say why.",
        remediation: "Read the reason with `systemctl status UNIT` and `journalctl -u UNIT -n 50`, then fix the configuration and run `sudo systemctl reset-failed UNIT`.",
        references: &["https://www.freedesktop.org/software/systemd/man/systemctl.html"],
        tags: &["systemd", "services", "health"],
    }
);

fn run_failed_units(ctx: &ScanContext) -> CheckOutcome {
    if ctx.host.init != "systemd" && !util::have("systemctl") {
        return CheckOutcome::skipped("systemd is not the init system");
    }
    let out = ctx.cmd_timeout(
        "systemctl",
        &["--failed", "--no-legend", "--no-pager", "--plain"],
        Duration::from_secs(4),
    );
    if !out.ok() {
        return CheckOutcome::skipped("systemd failed-unit state is not readable")
            .with(Detail::new("systemctl", out.describe()).with_status(Status::Info));
    }
    let units: Vec<String> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| {
            l.split_whitespace()
                .find(|token| token.contains('.') && !token.starts_with('●'))
                .map(str::to_string)
        })
        .take(20)
        .collect();

    if units.is_empty() {
        return CheckOutcome::pass("No failed system services")
            .with(Detail::new("Failed units", "none").with_status(Status::Pass));
    }
    let details = units
        .iter()
        .map(|unit| {
            Detail::new("Failed unit", unit.clone())
                .with_status(Status::Warning)
                .with_note("inspect with `systemctl status`")
        })
        .collect::<Vec<_>>();
    CheckOutcome {
        status: Status::Warning,
        summary: format!("{} failed system service(s)", units.len()),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    AuthAnomalies,
    run_auth_anomalies,
    CheckMeta {
        id: "DIA-704",
        title: "Failed authentication attempts",
        category: Category::Diagnostics,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "Hundreds of failed logins mean something is guessing credentials on an exposed service. A successful password login for root is worse.",
        remediation: "Disable password logins (see the SSH check), enable a maintained login-rate protection tool or firewall ban policy, and inspect `sudo journalctl -u ssh -n 100` for the source addresses.",
        references: &["https://www.ssh.com/academy/ssh/journalctl"],
        tags: &["logs", "authentication", "brute-force"],
    }
);

fn run_auth_anomalies(ctx: &ScanContext) -> CheckOutcome {
    let mut source = None;
    let mut text = String::new();
    for path in ["/var/log/auth.log", "/var/log/secure"] {
        if let Some(content) = util::read_capped(path, 2 * 1024 * 1024) {
            source = Some(path.to_string());
            text = content;
            break;
        }
    }
    if source.is_none() {
        let out = ctx.cmd_timeout(
            "journalctl",
            &[
                "-u",
                "ssh",
                "-u",
                "sshd",
                "--since",
                "24 hours ago",
                "-n",
                "500",
                "--no-pager",
                "-o",
                "cat",
            ],
            Duration::from_secs(5),
        );
        if out.ok() && !out.stdout.trim().is_empty() && !out.stdout.contains("No entries") {
            source = Some("journalctl (ssh, last 24h)".into());
            text = out.stdout;
        }
    }
    let Some(source) = source else {
        return CheckOutcome::skipped("Authentication logs are not readable as this user").with(
            Detail::new("Auth log", "needs adm group or elevated scan").with_status(Status::Info),
        );
    };

    let mut failed = 0usize;
    let mut invalid_user = 0usize;
    let mut root_success = 0usize;
    for line in text.lines() {
        if line.contains("Failed password") || line.contains("authentication failure") {
            failed += 1;
        }
        if line.contains("Invalid user") {
            invalid_user += 1;
        }
        if (line.contains("Accepted password for root")
            || line.contains("Accepted publickey for root"))
            && line.contains("sshd")
        {
            root_success += 1;
        }
    }

    let mut details = vec![Detail::new("Log source", source).with_status(Status::Info)];
    let mut tally = Tally::default();

    let fail_status = if failed > 500 {
        Status::Fail
    } else if failed > 20 {
        Status::Warning
    } else {
        Status::Pass
    };
    tally.record(fail_status);
    details.push(
        Detail::new("Failed password attempts", failed.to_string())
            .with_status(fail_status)
            .with_note(if failed > 20 {
                "something is guessing passwords; restrict the service"
            } else {
                "low volume"
            }),
    );
    if invalid_user > 0 {
        details.push(
            Detail::new("Logins for unknown users", invalid_user.to_string())
                .with_status(Status::Info)
                .with_note("a sign the service is being scanned"),
        );
    }
    if root_success > 0 {
        tally.record(Status::Warning);
        details.push(
            Detail::new("SSH logins as root", root_success.to_string())
                .with_status(Status::Warning)
                .with_note("confirm this was you and consider PermitRootLogin no"),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("authentication log checks"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    JournalHealth,
    run_journal,
    CheckMeta {
        id: "DIA-705",
        title: "System logging health",
        category: Category::Diagnostics,
        severity: Severity::Low,
        privilege: Privilege::User,
        why: "Without persistent logs you cannot tell what happened after a break-in or a crash. Volatile logs vanish at reboot.",
        remediation: "Ensure systemd-journald is running with `systemctl status systemd-journald`, and enable persistent storage with `sudo mkdir -p /var/log/journal && sudo systemd-tmpfiles --create --prefix /var/log/journal`.",
        references: &["https://www.freedesktop.org/software/systemd/man/systemd-journald.service.html"],
        tags: &["journal", "logs", "forensics"],
    }
);

fn run_journal(ctx: &ScanContext) -> CheckOutcome {
    if ctx.host.init != "systemd" && !util::have("systemctl") {
        return CheckOutcome::skipped("systemd-journald is not in use");
    }
    let active = ctx.cmd_timeout(
        "systemctl",
        &["is-active", "systemd-journald"],
        Duration::from_secs(2),
    );
    let is_active = active.ok() && active.stdout.trim() == "active";
    let mut details = Vec::new();
    let mut tally = Tally::default();

    if is_active {
        tally.record(Status::Pass);
        details.push(Detail::new("systemd-journald", "active").with_status(Status::Pass));
    } else {
        tally.record(Status::Fail);
        details.push(
            Detail::new("systemd-journald", "not active")
                .with_status(Status::Fail)
                .with_note("system events may not be recorded"),
        );
    }

    let persistent = Path::new("/var/log/journal").is_dir();
    if persistent {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Log storage", "persistent (/var/log/journal)").with_status(Status::Pass),
        );
    } else {
        tally.record(Status::Warning);
        details.push(
            Detail::new("Log storage", "volatile (cleared on reboot)")
                .with_status(Status::Warning)
                .with_note("enable persistent journald storage to keep evidence"),
        );
    }

    if let Ok(entries) = std::fs::read_dir("/var/log") {
        let mut writable = Vec::new();
        for entry in entries.flatten() {
            if let Some(f) = util::facts(entry.path()) {
                if util::is_world_writable(f.mode) {
                    writable.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        if !writable.is_empty() {
            tally.record(Status::Fail);
            details.push(
                Detail::new("World-writable log files", writable.join(", "))
                    .with_status(Status::Fail),
            );
        }
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("logging checks"),
        details,
        remediation: None,
    }
}
