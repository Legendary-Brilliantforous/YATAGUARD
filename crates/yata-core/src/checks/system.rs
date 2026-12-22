//! Kernel, boot and low-level system protections.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::path::Path;

crate::declare_check!(
    KernelMemory,
    run_kernel_memory,
    CheckMeta {
        id: "SYS-101",
        title: "Kernel memory protections",
        category: Category::System,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "These kernel switches make it much harder for a malicious program to read secrets, inject code into other processes, or turn a small bug into full system control.",
        remediation: "Add the recommended values to /etc/sysctl.d/99-yata-hardening.conf and run `sudo sysctl --system`. Keep ptrace_scope at 1 unless you use a debugger.",
        references: &["https://docs.kernel.org/admin-guide/sysctl/kernel.html"],
        tags: &["kernel", "sysctl", "exploit-mitigation"],
    }
);

fn run_kernel_memory(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();

    sysctl(
        &mut details,
        &mut tally,
        "kernel.randomize_va_space",
        "2",
        |v| match v {
            2 => Status::Pass,
            1 => Status::Warning,
            _ => Status::Fail,
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "kernel.kptr_restrict",
        "1 or 2",
        |v| {
            if v >= 1 {
                Status::Pass
            } else {
                Status::Warning
            }
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "kernel.dmesg_restrict",
        "1",
        |v| {
            if v == 1 {
                Status::Pass
            } else {
                Status::Warning
            }
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "kernel.yama.ptrace_scope",
        "1 or higher",
        |v| {
            if v >= 1 {
                Status::Pass
            } else {
                Status::Warning
            }
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "fs.suid_dumpable",
        "0",
        |v| match v {
            0 => Status::Pass,
            1 => Status::Warning,
            _ => Status::Fail,
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "vm.mmap_min_addr",
        "65536 or higher",
        |v| {
            if v >= 65536 {
                Status::Pass
            } else {
                Status::Warning
            }
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "kernel.unprivileged_bpf_disabled",
        "1 or 2",
        |v| {
            if v >= 1 {
                Status::Pass
            } else {
                Status::Warning
            }
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "kernel.perf_event_paranoid",
        "2 or higher",
        |v| {
            if v >= 2 {
                Status::Pass
            } else {
                Status::Warning
            }
        },
    );
    sysctl(
        &mut details,
        &mut tally,
        "dev.tty.ldisc_autoload",
        "0",
        |v| {
            if v == 0 {
                Status::Pass
            } else {
                Status::Warning
            }
        },
    );

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("kernel protections"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    NetworkSysctl,
    run_network_sysctl,
    CheckMeta {
        id: "SYS-102",
        title: "Network stack hardening",
        category: Category::System,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "Spoofed packets and redirect tricks are common on shared and public Wi-Fi. These switches make the kernel drop suspicious traffic before an app sees it.",
        remediation: "Set the listed net.* values in /etc/sysctl.d/99-yata-hardening.conf and apply with `sudo sysctl --system`.",
        references: &["https://docs.kernel.org/networking/ip-sysctl.html"],
        tags: &["network", "sysctl", "spoofing"],
    }
);

fn run_network_sysctl(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();

    for (key, expected, good) in [
        ("net.ipv4.conf.all.rp_filter", "1", 1),
        ("net.ipv4.tcp_syncookies", "1", 1),
        ("net.ipv4.conf.all.accept_redirects", "0", 0),
        ("net.ipv6.conf.all.accept_redirects", "0", 0),
        ("net.ipv4.conf.all.secure_redirects", "0", 0),
        ("net.ipv4.conf.all.accept_source_route", "0", 0),
        ("net.ipv6.conf.all.accept_source_route", "0", 0),
        ("net.ipv4.conf.all.send_redirects", "0", 0),
        ("net.ipv4.icmp_echo_ignore_broadcasts", "1", 1),
        ("net.ipv4.conf.all.log_martians", "1", 1),
    ] {
        sysctl(&mut details, &mut tally, key, expected, move |v| {
            if v == good {
                Status::Pass
            } else {
                Status::Warning
            }
        });
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("network protections"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    FilesystemProtection,
    run_filesystem,
    CheckMeta {
        id: "SYS-103",
        title: "Filesystem and link protections",
        category: Category::System,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "World-writable scratch space plus weak link handling is a classic way to trick a program into running an attacker's file with your permissions.",
        remediation: "Mount /tmp and /dev/shm with nosuid,nodev (and noexec where your apps allow it). Set fs.protected_* values in sysctl and remount.",
        references: &["https://docs.kernel.org/admin-guide/sysctl/fs.html"],
        tags: &["filesystem", "tmp", "symlink"],
    }
);

fn run_filesystem(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mounts = util::read_text("/proc/mounts").unwrap_or_default();

    if let Some(opts) = mount_options(&mounts, "/tmp") {
        let status = if opts.iter().any(|o| o == "nosuid") && opts.iter().any(|o| o == "nodev") {
            Status::Pass
        } else {
            Status::Warning
        };
        tally.record(status);
        details.push(
            Detail::new("/tmp mount options", opts.join(","))
                .with_status(status)
                .with_note("expected nosuid,nodev; add noexec if your applications tolerate it"),
        );
    } else {
        tally.skipped += 1;
        details.push(
            Detail::new("/tmp mount", "part of the root filesystem")
                .with_status(Status::Info)
                .with_note("a separate tmpfs with nosuid,nodev is stronger, but this is common on desktops"),
        );
    }

    if let Some(opts) = mount_options(&mounts, "/dev/shm") {
        let status = if opts.iter().any(|o| o == "nosuid") && opts.iter().any(|o| o == "nodev") {
            Status::Pass
        } else {
            Status::Warning
        };
        tally.record(status);
        details.push(
            Detail::new("/dev/shm mount options", opts.join(","))
                .with_status(status)
                .with_note("expected nosuid,nodev,noexec"),
        );
    }

    for (key, expected) in [
        ("fs.protected_symlinks", "1"),
        ("fs.protected_hardlinks", "1"),
        ("fs.protected_fifos", "1 or 2"),
        ("fs.protected_regular", "1 or 2"),
    ] {
        sysctl(&mut details, &mut tally, key, expected, |v| {
            if v >= 1 {
                Status::Pass
            } else {
                Status::Warning
            }
        });
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("filesystem protections"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    MandatoryAccessControl,
    run_mac,
    CheckMeta {
        id: "SYS-104",
        title: "Mandatory access control",
        category: Category::System,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "AppArmor or SELinux confines vulnerable programs even after they are exploited. Without it, one compromised app can read all your files.",
        remediation: "On Ubuntu/Zorin keep AppArmor enabled (it is on by default). Check `sudo aa-status`; do not disable profiles to silence warnings.",
        references: &["https://apparmor.net/", "https://selinuxproject.org/"],
        tags: &["apparmor", "selinux", "mac"],
    }
);

fn run_mac(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();

    let apparmor = util::read_trim("/sys/module/apparmor/parameters/enabled");
    match apparmor.as_deref() {
        Some("Y") => {
            tally.record(Status::Pass);
            let mut note = "enabled".to_string();
            if let Some(profiles) = util::read_text("/sys/kernel/security/apparmor/profiles") {
                let count = profiles.lines().filter(|l| !l.trim().is_empty()).count();
                if count > 0 {
                    note = format!("enabled, {count} profiles loaded");
                }
            }
            details.push(Detail::new("AppArmor", note).with_status(Status::Pass));
        }
        Some("N") => {
            tally.record(Status::Fail);
            details.push(
                Detail::new("AppArmor", "compiled in but disabled")
                    .with_status(Status::Fail)
                    .with_note("enable apparmor in the kernel command line"),
            );
        }
        _ => {
            details.push(Detail::new("AppArmor", "not available").with_status(Status::Info));
        }
    }

    let selinux = util::read_trim("/sys/fs/selinux/enforce");
    match selinux.as_deref() {
        Some("1") => {
            tally.record(Status::Pass);
            details.push(Detail::new("SELinux", "enforcing").with_status(Status::Pass));
        }
        Some("0") => {
            tally.record(Status::Warning);
            details.push(
                Detail::new("SELinux", "permissive")
                    .with_status(Status::Warning)
                    .with_note("permissive mode logs but does not block"),
            );
        }
        _ => {
            details.push(Detail::new("SELinux", "not active").with_status(Status::Info));
        }
    }

    if tally.pass == 0 && tally.warn == 0 {
        tally.record(Status::Fail);
        details.push(
            Detail::new("Confinement", "no MAC framework is enforcing")
                .with_status(Status::Fail)
                .with_note("install and enable AppArmor profiles for your distribution"),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("confinement layers"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    SecureBoot,
    run_secure_boot,
    CheckMeta {
        id: "SYS-105",
        title: "Secure Boot and firmware trust",
        category: Category::System,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "Secure Boot verifies the bootloader and kernel before they run, blocking bootkit-style malware that survives reinstalls.",
        remediation: "Enable Secure Boot in firmware settings. If a driver prevents boot, prefer a signed module over disabling Secure Boot.",
        references: &["https://wiki.archlinux.org/title/Unified_Extensible_Firmware_Interface/Secure_Boot"],
        tags: &["uefi", "boot", "firmware"],
    }
);

fn run_secure_boot(ctx: &ScanContext) -> CheckOutcome {
    if !Path::new("/sys/firmware/efi").exists() {
        return CheckOutcome::info("System boots in legacy BIOS mode")
            .with(Detail::new("Firmware", "legacy BIOS / CSM").with_status(Status::Info))
            .with(Detail::new(
                "Secure Boot",
                "not available in this boot mode",
            ));
    }

    let mut detail = Detail::new("Secure Boot", "unknown");
    if let Some(enabled) = read_secure_boot_var() {
        detail = if enabled {
            Detail::new("Secure Boot", "enabled").with_status(Status::Pass)
        } else {
            Detail::new("Secure Boot", "disabled")
                .with_status(Status::Warning)
                .with_note("firmware will boot unsigned code")
        };
    } else if let Some(text) = ctx
        .cmd_timeout(
            "mokutil",
            &["--sb-state"],
            std::time::Duration::from_secs(2),
        )
        .stdout
        .trim()
        .strip_prefix("SecureBoot ")
        .map(str::to_string)
    {
        detail = if text.starts_with("enabled") {
            Detail::new("Secure Boot", "enabled").with_status(Status::Pass)
        } else {
            Detail::new("Secure Boot", text).with_status(Status::Warning)
        };
    }

    let status = detail.status;
    CheckOutcome {
        status,
        summary: if status == Status::Pass {
            "Secure Boot is verifying the boot chain".into()
        } else if status == Status::Warning {
            "Secure Boot is off; boot integrity is unverified".into()
        } else {
            "Secure Boot state could not be read".into()
        },
        details: vec![detail],
        remediation: None,
    }
}

fn read_secure_boot_var() -> Option<bool> {
    let dir = std::fs::read_dir("/sys/firmware/efi/efivars").ok()?;
    for entry in dir.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("SecureBoot-") {
            let bytes = std::fs::read(entry.path()).ok()?;
            // 4 attribute bytes followed by the 1-byte EFI variable value.
            return bytes.get(4).map(|v| *v == 1);
        }
    }
    None
}

crate::declare_check!(
    KernelTaint,
    run_taint,
    CheckMeta {
        id: "SYS-106",
        title: "Kernel taint and module trust",
        category: Category::System,
        severity: Severity::Info,
        privilege: Privilege::User,
        why: "A tainted kernel has loaded unofficial or misbehaving code. Proprietary graphics drivers do this legitimately, but unexpected flags can signal tampering.",
        remediation: "Investigate unexpected taint flags with `dmesg | grep -i taint`. Prefer in-tree or signed drivers where possible.",
        references: &["https://docs.kernel.org/admin-guide/tainted-kernels.html"],
        tags: &["kernel", "modules", "rootkit"],
    }
);

fn run_taint(_ctx: &ScanContext) -> CheckOutcome {
    let Some(raw) = util::sysctl_int("kernel.tainted") else {
        return CheckOutcome::skipped("Kernel taint state is not exposed");
    };
    if raw == 0 {
        return CheckOutcome::pass("Kernel is not tainted")
            .with(Detail::new("Taint flags", "none").with_status(Status::Pass));
    }

    const FLAGS: [(u32, char, &str); 16] = [
        (0, 'P', "proprietary module"),
        (1, 'F', "module force-loaded"),
        (2, 'M', "machine check"),
        (3, 'B', "bad page"),
        (4, 'U', "user forced"),
        (5, 'D', "oops or die"),
        (6, 'A', "ACPI overridden"),
        (7, 'W', "warning"),
        (8, 'C', "staging driver"),
        (9, 'I', "firmware workaround"),
        (10, 'O', "out-of-tree module"),
        (11, 'E', "unsigned module"),
        (12, 'L', "soft lockup"),
        (13, 'K', "live patched"),
        (14, 'X', "auxiliary"),
        (15, 'T', "tech preview"),
    ];
    let serious = raw & ((1 << 2) | (1 << 3) | (1 << 5)) != 0;
    let mut labels = Vec::new();
    for (bit, letter, desc) in FLAGS {
        if raw & (1 << bit) != 0 {
            labels.push(format!("{letter} ({desc})"));
        }
    }
    let summary = format!("Kernel is tainted: {}", labels.join(", "));
    let status = if serious {
        Status::Warning
    } else {
        Status::Info
    };
    CheckOutcome {
        status,
        summary,
        details: vec![Detail::new("Taint flags", format!("{raw}"))
            .with_status(status)
            .with_note(if labels.is_empty() {
                "unknown bits set".into()
            } else {
                labels.join(", ")
            })],
        remediation: None,
    }
}

fn sysctl(
    details: &mut Vec<Detail>,
    tally: &mut Tally,
    key: &str,
    expected: &str,
    verdict: impl Fn(i64) -> Status,
) {
    match util::sysctl_int(key) {
        Some(value) => {
            let status = verdict(value);
            tally.record(status);
            details.push(
                Detail::new(key, value.to_string())
                    .with_status(status)
                    .with_note(format!("expected {expected}")),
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

/// Mount options for an exact mount point, or None if it is not a separate mount.
fn mount_options(mounts: &str, point: &str) -> Option<Vec<String>> {
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && unescape(fields[1]) == point {
            return Some(fields[3].split(',').map(str::to_string).collect());
        }
    }
    None
}

fn unescape(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mount_options() {
        let mounts = "/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n";
        assert_eq!(
            mount_options(mounts, "/tmp").unwrap(),
            vec!["rw", "nosuid", "nodev"]
        );
        assert!(mount_options(mounts, "/var").is_none());
    }
}
