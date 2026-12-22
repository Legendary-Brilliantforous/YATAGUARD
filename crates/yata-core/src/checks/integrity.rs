//! File-system integrity and tamper indicators.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

crate::declare_check!(
    SuidBinaries,
    run_suid,
    CheckMeta {
        id: "INT-601",
        title: "SUID and SGID binaries",
        category: Category::Integrity,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "A SUID-root program runs with root power even when you start it as yourself. Attackers drop SUID copies in obscure folders to keep a permanent way back in.",
        remediation: "For each unexpected binary run `dpkg -S PATH` to see which package owns it. If nothing owns it, isolate the file for analysis instead of deleting it, then remove the package that installed it.",
        references: &["https://wiki.archlinux.org/title/Security#SUID_and_SGID"],
        tags: &["suid", "privilege-escalation", "binaries"],
    }
);

fn run_suid(ctx: &ScanContext) -> CheckOutcome {
    let dirs = [
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/lib",
        "/usr/libexec",
        "/opt",
    ];
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut seen = 0usize;
    let mut unknown = 0usize;

    for dir in dirs {
        if !Path::new(dir).is_dir() {
            continue;
        }
        for entry in WalkDir::new(dir)
            .max_depth(3)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if ctx.expired() {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode();
            if mode & 0o6000 == 0 {
                continue;
            }
            seen += 1;
            let path = entry.path().to_string_lossy().into_owned();
            let bits = mode & 0o6000;
            let label = match bits {
                0o6000 => "SUID+SGID",
                0o4000 => "SUID",
                _ => "SGID",
            };
            let writable = util::is_world_writable(mode) || util::is_group_writable(mode);
            let known = is_known_suid(&path);
            let status = if writable {
                tally.record(Status::Fail);
                Status::Fail
            } else if known {
                Status::Pass
            } else {
                unknown += 1;
                tally.record(Status::Warning);
                Status::Warning
            };
            if details.len() < 30 {
                details.push(
                    Detail::new(
                        format!("{label} {path}"),
                        format!("{} owned by uid {}", util::mode_string(mode), meta.uid()),
                    )
                    .with_status(status)
                    .with_note(if writable {
                        "privileged binary is writable by non-root users"
                    } else if known {
                        "standard system binary"
                    } else {
                        "not in the known-good list; check which package owns it"
                    }),
                );
            }
        }
    }

    if seen == 0 {
        tally.record(Status::Pass);
        details.push(Detail::new("Privileged binaries", "none found").with_status(Status::Pass));
    } else if unknown == 0 && tally.fail == 0 {
        tally.record(Status::Pass);
        details.push(
            Detail::new(
                "Privileged binaries",
                format!("{seen} reviewed, all recognised"),
            )
            .with_status(Status::Pass),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: if tally.fail > 0 {
            format!(
                "{seen} privileged binaries, {} writable by non-root",
                tally.fail
            )
        } else if unknown > 0 {
            format!("{seen} privileged binaries, {unknown} worth reviewing")
        } else {
            format!("{seen} privileged binaries, all recognised")
        },
        details,
        remediation: None,
    }
}

crate::declare_check!(
    WorldWritable,
    run_world_writable,
    CheckMeta {
        id: "INT-602",
        title: "World-writable files in system paths",
        category: Category::Integrity,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Any local user or any program running as any user can overwrite a world-writable file. In /etc, /usr/local or /opt that means replacing configuration or code that root may execute.",
        remediation: "Remove the world-write bit with `sudo chmod o-w FILE`. If a directory needs a public scratch area, use the sticky bit (1777) or move it under /tmp.",
        references: &["https://wiki.archlinux.org/title/File_permissions_and_attributes"],
        tags: &["permissions", "world-writable", "tamper"],
    }
);

fn run_world_writable(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut found = 0usize;
    let mut scanned = 0usize;

    for (dir, depth) in [
        ("/etc", 4),
        ("/usr/local", 4),
        ("/opt", 4),
        ("/boot", 2),
        ("/srv", 2),
    ] {
        if !Path::new(dir).is_dir() {
            continue;
        }
        for entry in WalkDir::new(dir)
            .max_depth(depth)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if ctx.expired() {
                break;
            }
            if ctx.cancelled() {
                break;
            }
            let ft = entry.file_type();
            if ft.is_symlink() {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            scanned += 1;
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode();
            if !util::is_world_writable(mode) {
                continue;
            }
            found += 1;
            let path = entry.path().to_string_lossy().into_owned();
            let sticky_dir = meta.is_dir() && (mode & 0o1000 != 0);
            let status = if sticky_dir {
                Status::Info
            } else {
                Status::Fail
            };
            tally.record(status);
            if details.len() < 25 {
                details.push(
                    Detail::new(path, util::mode_string(mode))
                        .with_status(status)
                        .with_note(if sticky_dir {
                            "sticky world-writable directory"
                        } else {
                            "any user can modify this"
                        }),
                );
            }
        }
    }

    if found == 0 {
        tally.record(Status::Pass);
        details.push(
            Detail::new(
                "World-writable entries",
                format!("none in {scanned} paths scanned"),
            )
            .with_status(Status::Pass),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: if found == 0 {
            "No world-writable files in system paths".into()
        } else {
            format!(
                "{found} world-writable entr{} in system paths",
                if found == 1 { "y" } else { "ies" }
            )
        },
        details,
        remediation: None,
    }
}

crate::declare_check!(
    SshHostKeys,
    run_ssh_keys,
    CheckMeta {
        id: "INT-603",
        title: "SSH key permissions",
        category: Category::Integrity,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "An SSH private key readable by other users is a stolen identity. OpenSSH may refuse to use loose keys, but copies made before the fix stay loose.",
        remediation: "Run `chmod 600 ~/.ssh/id_*` (leave .pub files at 644), `chmod 700 ~/.ssh`, and `sudo chmod 600 /etc/ssh/ssh_host_*_key`. Set `chmod 600 ~/.ssh/authorized_keys`.",
        references: &["https://man.openbsd.org/ssh.1#FILES"],
        tags: &["ssh", "keys", "permissions"],
    }
);

fn run_ssh_keys(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut found_any = false;

    if Path::new("/etc/ssh").is_dir() {
        found_any = true;
        if let Ok(entries) = std::fs::read_dir("/etc/ssh") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !(name.starts_with("ssh_host_") && name.ends_with("_key")) {
                    continue;
                }
                let Some(f) = util::facts(entry.path()) else {
                    continue;
                };
                let mode = f.mode & 0o777;
                let status = if mode & 0o077 != 0 {
                    tally.record(Status::Fail);
                    Status::Fail
                } else {
                    tally.record(Status::Pass);
                    Status::Pass
                };
                details.push(
                    Detail::new(entry.path().display().to_string(), util::mode_string(mode))
                        .with_status(status)
                        .with_note(if status == Status::Pass {
                            "private key is owner-only"
                        } else {
                            "host private key is readable by other users"
                        }),
                );
            }
        }
    }

    for (_, home) in &ctx.homes {
        let ssh_dir = home.join(".ssh");
        if !ssh_dir.is_dir() {
            continue;
        }
        found_any = true;
        if let Some(f) = util::facts(&ssh_dir) {
            let mode = f.mode & 0o777;
            let status = if mode & 0o077 != 0 {
                Status::Warning
            } else {
                Status::Pass
            };
            tally.record(status);
            details.push(
                Detail::new(ssh_dir.display().to_string(), util::mode_string(mode))
                    .with_status(status)
                    .with_note("expected 700"),
            );
        }
        if let Ok(entries) = std::fs::read_dir(&ssh_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_private = name.starts_with("id_") && !name.ends_with(".pub");
                let is_authorized = name == "authorized_keys";
                if !is_private && !is_authorized {
                    continue;
                }
                let Some(f) = util::facts(entry.path()) else {
                    continue;
                };
                let mode = f.mode & 0o777;
                let too_open = if is_private {
                    mode & 0o077 != 0
                } else {
                    util::is_world_writable(f.mode) || util::is_group_writable(f.mode)
                };
                let status = if too_open {
                    tally.record(Status::Fail);
                    Status::Fail
                } else {
                    tally.record(Status::Pass);
                    Status::Pass
                };
                details.push(
                    Detail::new(entry.path().display().to_string(), util::mode_string(mode))
                        .with_status(status)
                        .with_note(if too_open {
                            "too permissive"
                        } else {
                            "owner-only"
                        }),
                );
            }
        }
    }

    if !found_any {
        return CheckOutcome::skipped("No SSH installation or keys found");
    }
    if tally.pass + tally.warn + tally.fail == 0 {
        tally.record(Status::Pass);
        details.push(
            Detail::new("SSH directories", "present, no private keys yet")
                .with_status(Status::Pass),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("SSH key permissions"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    RootkitArtifacts,
    run_rootkit_artifacts,
    CheckMeta {
        id: "INT-604",
        title: "Rootkit artifact locations",
        category: Category::Integrity,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "Classic rootkits hide in the same handful of places and redirect the kernel's module loader. These are quick, cheap indicators, not a full rootkit scan.",
        remediation: "If a file is found, do not delete it in a hurry; identify its package with `dpkg -S PATH`. A modified modprobe path means the kernel was likely tampered with; reinstall or investigate offline.",
        references: &["https://wiki.archlinux.org/title/Rootkit", "https://manpages.ubuntu.com/manpages/noble/man8/dpkg.8.html"],
        tags: &["rootkit", "artifacts", "kernel"],
    }
);

fn run_rootkit_artifacts(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let artifacts = [
        "/dev/.gcc",
        "/dev/.lib",
        "/dev/.kmod",
        "/dev/.hidden",
        "/dev/.sys",
        "/dev/.system",
        "/dev/.udev",
        "/dev/.initramfs",
        "/usr/lib/libproc.a",
        "/usr/lib/libproc.so",
        "/usr/lib/libshares.so",
        "/etc/.updated_hide",
        "/tmp/.hidden",
    ];
    let mut hits = 0usize;
    for path in artifacts {
        if Path::new(path).exists() {
            hits += 1;
            tally.record(Status::Warning);
            details.push(
                Detail::new(path, "present")
                    .with_status(Status::Warning)
                    .with_note("known rootkit artifact location; verify before removing"),
            );
        }
    }

    let modprobe = util::read_trim("/proc/sys/kernel/modprobe");
    match modprobe.as_deref() {
        Some(path) if !path.is_empty() => {
            let expected = path == "/sbin/modprobe" || path == "/usr/sbin/modprobe";
            let exists = Path::new(path).exists();
            let status = if expected && exists {
                Status::Pass
            } else {
                Status::Warning
            };
            tally.record(status);
            details.push(
                Detail::new("kernel.modprobe", path)
                    .with_status(status)
                    .with_note(if status == Status::Pass {
                        "standard module loader"
                    } else {
                        "module loader path is non-standard or missing"
                    }),
            );
        }
        _ => {
            details.push(Detail::new("kernel.modprobe", "unavailable").with_status(Status::Info));
        }
    }

    if hits == 0 {
        tally.record(Status::Pass);
        details.push(
            Detail::new(
                "Artifact locations",
                format!("{} checked, none present", artifacts.len()),
            )
            .with_status(Status::Pass),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("rootkit indicators"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    TempExecutables,
    run_temp_execs,
    CheckMeta {
        id: "INT-605",
        title: "Executables in temporary directories",
        category: Category::Integrity,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Legitimate software rarely leaves executable files in /tmp or /dev/shm. Malware stages payloads there because those directories are writable and often excluded from backups.",
        remediation: "Identify the file with `file PATH`, `stat PATH` and `lsof PATH` before removing it. Empty old files with `sudo find /tmp /var/tmp -type f -mtime +7`; reboot clears /tmp on most desktops.",
        references: &["https://man7.org/linux/man-pages/man5/hier.5.html"],
        tags: &["tmp", "executables", "staging"],
    }
);

fn run_temp_execs(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut found = 0usize;
    let mut appimages = 0usize;

    if let Some(f) = util::facts("/tmp") {
        let sticky = f.mode & 0o1000 != 0;
        let status = if sticky { Status::Pass } else { Status::Fail };
        tally.record(status);
        details.push(
            Detail::new("/tmp sticky bit", if sticky { "set" } else { "missing" })
                .with_status(status)
                .with_note("the sticky bit stops users deleting each other's files"),
        );
    }

    for dir in ["/tmp", "/dev/shm", "/var/tmp"] {
        if !Path::new(dir).is_dir() {
            continue;
        }
        for entry in WalkDir::new(dir)
            .max_depth(2)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if ctx.expired() {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path().to_string_lossy().into_owned();
            if path.contains("/.mount_")
                || path.contains("/.org.chromium.")
                || path.contains("/.com.google.Chrome.")
                || path.contains("/systemd-private-")
                || path.contains("/snap-private-tmp/")
            {
                appimages += 1;
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o111 == 0 {
                continue;
            }
            found += 1;
            let recent = util::age_days(meta.mtime()) == 0;
            let status = Status::Warning;
            tally.record(status);
            if details.len() < 20 {
                details.push(
                    Detail::new(path, format!("executable, {} bytes", meta.size()))
                        .with_status(status)
                        .with_note(if recent {
                            "created or changed today; inspect it"
                        } else {
                            "old executable in temporary storage"
                        }),
                );
            }
        }
    }

    if found == 0 && tally.fail == 0 {
        tally.record(Status::Pass);
        details.push(Detail::new("Temporary executables", "none found").with_status(Status::Pass));
    }
    if appimages > 0 {
        details.push(
            Detail::new(
                "Transient runtimes",
                format!("{appimages} browser/AppImage temp entries ignored"),
            )
            .with_status(Status::Info),
        );
    }
    let _ = ctx;

    CheckOutcome {
        status: tally.status(),
        summary: if found > 0 {
            format!("{found} executable(s) left in temporary directories")
        } else {
            "Temporary directories look clean".into()
        },
        details,
        remediation: None,
    }
}

fn is_known_suid(path: &str) -> bool {
    let mut normalized = path.to_string();
    for (from, to) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
    ] {
        if let Some(rest) = normalized.strip_prefix(from) {
            normalized = format!("{to}{rest}");
        }
    }
    const EXACT: &[&str] = &[
        "/usr/bin/sudo",
        "/usr/bin/su",
        "/usr/bin/passwd",
        "/usr/bin/chsh",
        "/usr/bin/chfn",
        "/usr/bin/newgrp",
        "/usr/bin/gpasswd",
        "/usr/bin/mount",
        "/usr/bin/umount",
        "/usr/bin/pkexec",
        "/usr/bin/fusermount",
        "/usr/bin/fusermount3",
        "/usr/bin/expiry",
        "/usr/bin/chage",
        "/usr/bin/wall",
        "/usr/bin/write",
        "/usr/bin/at",
        "/usr/bin/crontab",
        "/usr/bin/ssh-askpass",
        "/usr/sbin/unix_chkpwd",
        "/usr/sbin/pam_extrausers_chkpwd",
        "/usr/bin/bsd-write",
        "/usr/bin/mlock",
        "/usr/bin/newuidmap",
        "/usr/bin/newgidmap",
        "/usr/bin/ssh-agent",
        "/usr/sbin/pppd",
    ];
    if EXACT.contains(&normalized.as_str()) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "/dbus-daemon-launch-helper",
        "/ssh-keysign",
        "/polkit-agent-helper-1",
        "/utempter/utempter",
        "/Xorg.wrap",
        "/chrome-sandbox",
        "/snap-confine",
        "/pam_extrausers_chkpwd",
        "/virtualbox/VBoxHeadless",
        "/virtualbox/VBoxNetDHCP",
        "/virtualbox/VBoxSDL",
        "/virtualbox/VBoxNetAdpCtl",
        "/virtualbox/VirtualBoxVM",
        "/virtualbox/VBoxNetNAT",
    ];
    SUFFIXES.iter().any(|suffix| normalized.ends_with(suffix))
}

#[allow(dead_code)]
fn home_dirs(ctx: &ScanContext) -> Vec<PathBuf> {
    ctx.homes.iter().map(|(_, p)| p.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suid_allowlist() {
        assert!(is_known_suid("/usr/bin/sudo"));
        assert!(is_known_suid("/bin/su"));
        assert!(is_known_suid("/usr/lib/dbus-1.0/dbus-daemon-launch-helper"));
        assert!(is_known_suid("/usr/lib/x86_64-linux-gnu/utempter/utempter"));
        assert!(!is_known_suid("/usr/bin/evil"));
        assert!(!is_known_suid("/tmp/sudo"));
    }
}

// ---------------------------------------------------------------------------
// INT-606 Package file integrity
// ---------------------------------------------------------------------------

crate::declare_check!(
    PackageIntegrity,
    run_package_integrity,
    CheckMeta {
        id: "INT-606",
        title: "Package file integrity",
        category: Category::Integrity,
        severity: Severity::Critical,
        privilege: Privilege::User,
        why: "Installed files that differ from the package checksum or are missing mean the package database and disk disagree: possible tampering, bad downloads or half-written installs.",
        remediation: "Compare against a clean snapshot or reinstall the affected package from the archive: `sudo apt install --reinstall <pkg>` (or your package manager's reinstall), then verify again. Do not edit package-owned files by hand; prefer config files managed by the package.",
        references: &["https://manpages.ubuntu.com/manpages/noble/man1/dpkg.1.html"],
        tags: &["packages", "checksums", "corruption"],
    }
);

const CRITICAL_PACKAGES: &[&str] = &[
    "sudo",
    "passwd",
    "login",
    "libc6",
    "bash",
    "coreutils",
    "systemd",
    "policykit-1",
    "polkitd",
    "openssh-client",
];

fn is_installed(ctx: &ScanContext, pkg: &str) -> bool {
    let out = ctx.cmd_timeout(
        "dpkg-query",
        &["-W", "-f=${Status}", pkg],
        std::time::Duration::from_secs(1),
    );
    out.ok() && out.stdout.trim() == "install ok installed"
}

fn classify_dpkg_line(line: &str) -> Option<(Status, String, String)> {
    // Returns (status, path, reason). Paths are the only useful detail for a
    // human; the reason explains what dpkg reported.
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() < 2 {
        return None;
    }
    if tokens[0] == "missing" {
        if tokens.len() < 2 {
            return None;
        }
        return Some((
            Status::Warning,
            tokens[1].to_string(),
            "file missing".to_string(),
        ));
    }
    if tokens[1] == "c" {
        // Conffile: a checksum difference is expected after local edits.
        if tokens[0].contains('5') {
            let path = tokens.last().copied().unwrap_or("");
            return Some((
                Status::Info,
                path.to_string(),
                "conffile differs from package default (expected after local edits)".to_string(),
            ));
        }
        return None;
    }
    if tokens[0].contains('5') {
        let path = tokens.last().copied().unwrap_or("");
        return Some((
            Status::Fail,
            path.to_string(),
            "file differs from package checksum; possible corruption or tampering".to_string(),
        ));
    }
    None
}

fn run_package_integrity(ctx: &ScanContext) -> CheckOutcome {
    // debsums gives whole-machine coverage when installed.
    if util::have("debsums") {
        let out = ctx.cmd_timeout("debsums", &["-c"], std::time::Duration::from_secs(6));
        if out.timed_out || out.error.is_some() {
            return CheckOutcome::info(
                "debsums verification did not finish within the time budget",
            )
            .with(
                Detail::new("debsums", "stopped at the 6 s budget")
                    .with_status(Status::Info)
                    .with_note("run `debsums -c` manually for a full pass"),
            );
        }
        if !out.ok() {
            return CheckOutcome::info("debsums could not be started")
                .with(Detail::new("debsums", out.describe()).with_status(Status::Info));
        }
        let mut details = Vec::new();
        let mut fails = 0usize;
        for line in out.stdout.lines() {
            let line = line.trim();
            if line.is_empty() || line.ends_with(": OK") {
                continue;
            }
            if let Some((path, _)) = line.split_once(':') {
                let path = path.trim();
                if path.is_empty() {
                    continue;
                }
                fails += 1;
                details.push(
                    Detail::new(path.to_string(), "FAILED")
                        .with_status(Status::Fail)
                        .with_note("file differs from its recorded checksum; possible corruption or tampering"),
                );
            }
        }
        if fails == 0 {
            return CheckOutcome::pass("debsums verification completed: all files match")
                .with(Detail::new("debsums", "all files OK").with_status(Status::Pass));
        }
        return CheckOutcome {
            status: Status::Fail,
            summary: format!("{fails} file(s) failed checksum verification"),
            details,
            remediation: None,
        };
    }

    if !util::have("dpkg") && !util::have("rpm") {
        return CheckOutcome::skipped("No package manager verification is available (dpkg, debsums or rpm)")
            .with_remediation(
                "Install dpkg (`sudo apt install dpkg`), debsums (`sudo apt install debsums`) or rpm, or verify from a clean snapshot.",
            );
    }

    if util::have("dpkg") {
        let mut installed: Vec<&str> = Vec::new();
        for pkg in CRITICAL_PACKAGES {
            if is_installed(ctx, pkg) {
                installed.push(pkg);
            }
        }
        if installed.is_empty() {
            return CheckOutcome::info("No critical packages found to verify");
        }
        let mut args: Vec<&str> = Vec::new();
        args.push("--verify");
        for pkg in &installed {
            args.push(pkg);
        }
        let out = ctx.cmd_timeout("dpkg", &args, std::time::Duration::from_secs(8));
        if out.timed_out || out.error.is_some() {
            return CheckOutcome::info(
                "package verification did not finish within the time budget",
            )
            .with(
                Detail::new("dpkg --verify", "stopped at the 8 s budget")
                    .with_status(Status::Info)
                    .with_note("run `sudo dpkg --verify <package>...` manually for a full pass"),
            );
        }
        if !out.ok() {
            return CheckOutcome::info("dpkg --verify could not be started")
                .with(Detail::new("dpkg --verify", out.describe()).with_status(Status::Info));
        }
        let mut details = Vec::new();
        let mut warnings = 0usize;
        let mut infos = 0usize;
        for line in out.stdout.lines() {
            if let Some((status, path, reason)) = classify_dpkg_line(line) {
                match status {
                    Status::Warning => {
                        warnings += 1;
                        if details.len() < 20 {
                            details.push(
                                Detail::new(path, "missing")
                                    .with_status(status)
                                    .with_note(reason),
                            );
                        }
                    }
                    Status::Info => {
                        infos += 1;
                        if details.len() < 20 {
                            details.push(
                                Detail::new(path, "info")
                                    .with_status(status)
                                    .with_note(reason),
                            );
                        }
                    }
                    Status::Fail if details.len() < 20 => {
                        details.push(
                            Detail::new(path, "checksum mismatch")
                                .with_status(status)
                                .with_note(reason),
                        );
                    }
                    _ => {}
                }
            }
        }
        if warnings > 0 {
            return CheckOutcome {
                status: Status::Warning,
                summary: format!("{warnings} missing file(s) from package verification"),
                details,
                remediation: None,
            };
        }
        return CheckOutcome::pass("package verification completed: no differences")
            .with(
                Detail::new(
                    "dpkg --verify",
                    format!("{} package(s) checked", installed.len()),
                )
                .with_status(Status::Pass),
            )
            .with(
                Detail::new(
                    "Package notes",
                    format!("{infos} conffile difference(s) (expected after local edits)"),
                )
                .with_status(Status::Info),
            );
    }

    // rpm fallback
    let out = ctx.cmd_timeout("rpm", &["-Va"], std::time::Duration::from_secs(7));
    if out.timed_out || out.error.is_some() {
        return CheckOutcome::info("rpm verification did not finish within the time budget").with(
            Detail::new("rpm -Va", "stopped at the 7 s budget")
                .with_status(Status::Info)
                .with_note("run `sudo rpm -Va` manually for a full pass"),
        );
    }
    if !out.ok() {
        return CheckOutcome::info("rpm -Va could not be started")
            .with(Detail::new("rpm -Va", out.describe()).with_status(Status::Info));
    }
    let mut details = Vec::new();
    let mut warnings = 0usize;
    let mut fails = 0usize;
    for line in out.stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        if parts[1].contains('5') {
            fails += 1;
            details.push(
                Detail::new(
                    parts.last().copied().unwrap_or("").to_string(),
                    "checksum mismatch",
                )
                .with_status(Status::Fail)
                .with_note("file differs from its package checksum"),
            );
        } else if parts[1].contains('!') || parts[1].contains('M') {
            warnings += 1;
            details.push(
                Detail::new(
                    parts.last().copied().unwrap_or("").to_string(),
                    "missing or changed",
                )
                .with_status(Status::Warning)
                .with_note("file is missing or changed for the package"),
            );
        }
    }
    if fails > 0 || warnings > 0 {
        return CheckOutcome {
            status: Status::Fail,
            summary: format!(
                "{fails} checksum mismatch(es), {warnings} missing file(s) from rpm verification"
            ),
            details,
            remediation: None,
        };
    }
    CheckOutcome::pass("rpm verification completed: no differences")
        .with(Detail::new("rpm -Va", "no differences").with_status(Status::Pass))
}

// ---------------------------------------------------------------------------
// INT-607 Filesystem and drive error signals
// ---------------------------------------------------------------------------

crate::declare_check!(
    FilesystemErrorSignals,
    run_filesystem_error_signals,
    CheckMeta {
        id: "INT-607",
        title: "Filesystem and drive error signals",
        category: Category::Integrity,
        severity: Severity::Critical,
        privilege: Privilege::User,
        why: "A filesystem that reports delayed errors, a drive with SMART failure, or kernel I/O errors is degrading before it breaks; catching it early means replacing hardware or filesystem before data loss.",
        remediation: "Check filesystem error counters and SMART status of physical drives; if errors appear, test the drive on another machine or replace it, keep a backup, and check the kernel log for the underlying cause. Do not clear counters without understanding them.",
        references: &["https://www.kernel.org/doc/html/latest/admin-guide/mm-errors.html"],
        tags: &["disk", "filesystem", "errors", "smart"],
    }
);

fn block_device_names() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if ["loop", "ram", "zram", "dm", "md"]
                .iter()
                .any(|p| name.starts_with(p))
            {
                continue;
            }
            names.push(name);
        }
    }
    names.sort();
    names
}

fn run_filesystem_error_signals(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();

    // 1) ext* filesystem error counters.
    if let Ok(fs_entries) = std::fs::read_dir("/sys/fs") {
        for entry in fs_entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !["ext4", "ext3", "xfs", "btrfs", "f2fs"].contains(&name.as_str()) {
                continue;
            }
            if let Ok(files) = std::fs::read_dir(entry.path()) {
                for f in files.flatten() {
                    if f.file_name().to_string_lossy() != "errors_count" {
                        continue;
                    }
                    if let Some(text) = util::read_trim(f.path()) {
                        if let Ok(n) = text.parse::<u64>() {
                            if n > 0 {
                                tally.record(Status::Fail);
                                details.push(
                                    Detail::new(format!("/sys/fs/{name}/errors_count"), n.to_string())
                                        .with_status(Status::Fail)
                                        .with_note("filesystem reported delayed errors; check disk health and backups"),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 2) physical drives and SMART (root only).
    if ctx.root && util::have("smartctl") {
        for name in block_device_names() {
            let out = ctx.cmd_timeout(
                "smartctl",
                &["-H", &format!("/dev/{name}")],
                std::time::Duration::from_secs(2),
            );
            let text = format!("{}{}", out.stdout, out.stderr);
            if out.timed_out || text.contains("FAILED") {
                tally.record(Status::Fail);
                if details.len() < 15 {
                    details.push(
                        Detail::new(format!("/dev/{name}"), "FAILED")
                            .with_status(Status::Fail)
                            .with_note("SMART reports the drive as failed"),
                    );
                }
            } else if text.contains("PASSED") {
                tally.record(Status::Pass);
                if details.len() < 15 {
                    details.push(
                        Detail::new(format!("/dev/{name}"), "PASSED")
                            .with_status(Status::Pass)
                            .with_note("SMART completed the self-test"),
                    );
                }
            } else {
                tally.skipped += 1;
                if details.len() < 15 {
                    details.push(
                        Detail::new(format!("/dev/{name}"), "no SMART result")
                            .with_status(Status::Info)
                            .with_note("smartctl does not support this device"),
                    );
                }
            }
        }
    }

    // 3) recent kernel I/O errors.
    if util::have("journalctl") {
        let out = ctx.cmd_timeout(
            "journalctl",
            &["-k", "-p", "err", "--no-pager", "-n", "200"],
            std::time::Duration::from_secs(3),
        );
        if out.ok() {
            for line in out.stdout.lines() {
                let low = line.to_lowercase();
                let strong = low.contains("i/o error")
                    || low.contains("critical error")
                    || low.contains("fatal error");
                let soft = low.contains("ext4-fs")
                    || low.contains("xfs")
                    || low.contains("btrfs")
                    || low.contains("f2fs");
                if strong || soft {
                    let status = if strong {
                        Status::Fail
                    } else {
                        Status::Warning
                    };
                    tally.record(status);
                    if details.len() < 15 {
                        details.push(
                            Detail::new("kernel log", line.trim())
                                .with_status(status)
                                .with_note(if strong {
                                    "kernel reported a serious I/O or fatal error"
                                } else {
                                    "kernel reported a filesystem error"
                                }),
                        );
                    }
                }
            }
        }
    }

    if tally.pass + tally.warn + tally.fail == 0 {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Filesystem error signals", "none found")
                .with_status(Status::Pass)
                .with_note("no filesystem counters, SMART results or kernel I/O errors"),
        );
    }

    let summary = if tally.fail > 0 || tally.warn > 0 {
        tally.summary("filesystem error signals")
    } else {
        "No filesystem error signals found".to_string()
    };

    CheckOutcome {
        status: tally.status(),
        summary,
        details,
        remediation: None,
    }
}

#[cfg(test)]
mod int_ext_tests {
    use super::*;

    #[test]
    fn dpkg_line_classification() {
        assert!(classify_dpkg_line("??5??????  c /etc/pam.d/login")
            .is_some_and(|(s, _, _)| s == Status::Info));
        assert!(classify_dpkg_line("??5??????  /etc/mime.types")
            .is_some_and(|(s, _, _)| s == Status::Fail));
        assert!(classify_dpkg_line("missing     /usr/share/doc/x")
            .is_some_and(|(s, _, _)| s == Status::Warning));
        assert!(classify_dpkg_line("?????????  /usr/bin/foo").is_none());
        assert!(classify_dpkg_line("garbage").is_none());
    }
}
