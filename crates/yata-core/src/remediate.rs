//! Automated remediation and system-update engine for Yata Guard.
//!
//! Scans are read-only; system changes happen only through explicit,
//! user-initiated actions (`yata-cli fix <ID>`, `yata-cli update`, or the GUI
//! buttons after confirmation). Fixes are idempotent: they only touch the
//! Yata Guard managed files, preserve unrelated settings, verify what they
//! changed and report a clear outcome.

use crate::util;
use std::path::Path;
use std::time::Duration;

/// Outcome classification for a remediation or update action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixStatus {
    Fixed,
    PartiallyFixed,
    Failed,
    Unverified,
}

impl FixStatus {
    pub fn label(self) -> &'static str {
        match self {
            FixStatus::Fixed => "Fixed",
            FixStatus::PartiallyFixed => "Partially fixed",
            FixStatus::Failed => "Failed",
            FixStatus::Unverified => "Unable to verify",
        }
    }
}

/// Detailed result shown by the CLI and GUI after an action runs.
#[derive(Clone, Debug)]
pub struct FixOutcome {
    pub status: FixStatus,
    pub message: String,
}

impl FixOutcome {
    fn fixed(message: impl Into<String>) -> Self {
        Self {
            status: FixStatus::Fixed,
            message: message.into(),
        }
    }

    fn partial(message: impl Into<String>) -> Self {
        Self {
            status: FixStatus::PartiallyFixed,
            message: message.into(),
        }
    }

    fn failed(message: impl Into<String>) -> Self {
        Self {
            status: FixStatus::Failed,
            message: message.into(),
        }
    }

    fn unverified(message: impl Into<String>) -> Self {
        Self {
            status: FixStatus::Unverified,
            message: message.into(),
        }
    }
}

/// Preview of what an automated fix will change. Shown before the user
/// confirms and authenticates.
#[derive(Clone, Debug)]
pub struct FixPreview {
    pub label: String,
    pub summary: String,
    pub changes: Vec<String>,
    pub admin: bool,
    pub undo: String,
}

impl FixPreview {
    /// Concise, reviewable body for the confirmation dialog and CLI preview.
    pub fn body(&self) -> String {
        let mut text = self.summary.clone();
        if !self.changes.is_empty() {
            let changes: Vec<&str> = self.changes.iter().take(5).map(String::as_str).collect();
            text.push_str("\nPlanned changes: ");
            text.push_str(&truncate_chars(&changes.join(" · "), 320));
        }
        if !self.undo.is_empty() {
            text.push_str("\nUndo: ");
            text.push_str(&truncate_chars(&self.undo, 160));
        }
        text.push_str("\nRequires administrator authentication; nothing changes if cancelled.");
        text
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

const SYSCTL_FILE: &str = "/etc/sysctl.d/99-yata-hardening.conf";

/// Named predicate wrappers usable in static tables (no closure captures).
fn is_zero(v: i64) -> bool {
    v == 0
}
fn is_one(v: i64) -> bool {
    v == 1
}
fn is_two(v: i64) -> bool {
    v == 2
}
fn at_least_one(v: i64) -> bool {
    v >= 1
}
fn at_least_two(v: i64) -> bool {
    v >= 2
}
fn at_least_mmap_min(v: i64) -> bool {
    v >= 65536
}

struct SysctlSpec {
    key: &'static str,
    desired: &'static str,
    relaxed: &'static str,
    good: fn(i64) -> bool,
    requirement: &'static str,
}

const EXP_1001_SPECS: &[SysctlSpec] = &[
    SysctlSpec {
        key: "vm.unprivileged_userfaultfd",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "kernel.io_uring_disabled",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1 or 2",
    },
];

const SYS_101_SPECS: &[SysctlSpec] = &[
    SysctlSpec {
        key: "kernel.randomize_va_space",
        desired: "2",
        relaxed: "0",
        good: is_two,
        requirement: "2",
    },
    SysctlSpec {
        key: "kernel.kptr_restrict",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1 or 2",
    },
    SysctlSpec {
        key: "kernel.dmesg_restrict",
        desired: "1",
        relaxed: "0",
        good: is_one,
        requirement: "1",
    },
    SysctlSpec {
        key: "kernel.yama.ptrace_scope",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1 or higher",
    },
    SysctlSpec {
        key: "fs.suid_dumpable",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "vm.mmap_min_addr",
        desired: "65536",
        relaxed: "0",
        good: at_least_mmap_min,
        requirement: "65536 or higher",
    },
    SysctlSpec {
        key: "kernel.unprivileged_bpf_disabled",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1 or 2",
    },
    SysctlSpec {
        key: "kernel.perf_event_paranoid",
        desired: "2",
        relaxed: "1",
        good: at_least_two,
        requirement: "2 or higher",
    },
    SysctlSpec {
        key: "dev.tty.ldisc_autoload",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
];

const SYS_102_SPECS: &[SysctlSpec] = &[
    SysctlSpec {
        key: "net.ipv4.conf.all.rp_filter",
        desired: "1",
        relaxed: "0",
        good: is_one,
        requirement: "1",
    },
    SysctlSpec {
        key: "net.ipv4.tcp_syncookies",
        desired: "1",
        relaxed: "0",
        good: is_one,
        requirement: "1",
    },
    SysctlSpec {
        key: "net.ipv4.conf.all.accept_redirects",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "net.ipv6.conf.all.accept_redirects",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "net.ipv4.conf.all.secure_redirects",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "net.ipv4.conf.all.accept_source_route",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "net.ipv6.conf.all.accept_source_route",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "net.ipv4.conf.all.send_redirects",
        desired: "0",
        relaxed: "1",
        good: is_zero,
        requirement: "0",
    },
    SysctlSpec {
        key: "net.ipv4.icmp_echo_ignore_broadcasts",
        desired: "1",
        relaxed: "0",
        good: is_one,
        requirement: "1",
    },
    SysctlSpec {
        key: "net.ipv4.conf.all.log_martians",
        desired: "1",
        relaxed: "0",
        good: is_one,
        requirement: "1",
    },
];

const SYS_103_SPECS: &[SysctlSpec] = &[
    SysctlSpec {
        key: "fs.protected_symlinks",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1",
    },
    SysctlSpec {
        key: "fs.protected_hardlinks",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1",
    },
    SysctlSpec {
        key: "fs.protected_fifos",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1 or 2",
    },
    SysctlSpec {
        key: "fs.protected_regular",
        desired: "1",
        relaxed: "0",
        good: at_least_one,
        requirement: "1 or 2",
    },
];

/// The effective sysctl specs for EXP-1001: prefer the Ubuntu AppArmor
/// restriction when the kernel exposes it, otherwise the Debian toggle.
fn exp_1001_specs() -> Vec<&'static SysctlSpec> {
    let mut specs: Vec<&'static SysctlSpec> = EXP_1001_SPECS.iter().collect();
    // The two optional userns switches are represented by the static entries
    // below; only append the one that exists on this kernel.
    if util::sysctl_int("kernel.apparmor_restrict_unprivileged_userns").is_some() {
        specs.push(&EXP_APPARMOR_SPEC);
    } else if util::sysctl_int("kernel.unprivileged_userns_clone").is_some() {
        specs.push(&EXP_USERNS_CLONE_SPEC);
    }
    specs
}

static EXP_APPARMOR_SPEC: SysctlSpec = SysctlSpec {
    key: "kernel.apparmor_restrict_unprivileged_userns",
    desired: "1",
    relaxed: "0",
    good: at_least_one,
    requirement: "1",
};

static EXP_USERNS_CLONE_SPEC: SysctlSpec = SysctlSpec {
    key: "kernel.unprivileged_userns_clone",
    desired: "0",
    relaxed: "1",
    good: is_zero,
    requirement: "0",
};

fn sysctl_specs_for(id: &str) -> Option<Vec<&'static SysctlSpec>> {
    match id.to_ascii_uppercase().as_str() {
        "EXP-1001" => Some(exp_1001_specs()),
        "SYS-101" => Some(SYS_101_SPECS.iter().collect()),
        "SYS-102" => Some(SYS_102_SPECS.iter().collect()),
        "SYS-103" => Some(SYS_103_SPECS.iter().collect()),
        _ => None,
    }
}

/// True when this check has a real automated fix available on this machine.
pub fn fix_supported(id: &str) -> bool {
    match id.to_ascii_uppercase().as_str() {
        "EXP-1001" | "SYS-101" | "SYS-102" => true,
        "SYS-103" => {
            SYS_103_SPECS.iter().any(needs_change)
                || mount_option_issue("/tmp").is_some()
                || mount_option_issue("/dev/shm").is_some()
        }
        "UPD-301" => Path::new("/usr/bin/unattended-upgrade").exists(),
        "UPD-306" => {
            Path::new("/run/systemd/system").exists()
                && util::have("timedatectl")
                && ntp_service_active() != Some(true)
        }
        _ => false,
    }
}

/// True when this check has an automated way to disable or revert its
/// protection on this machine.
pub fn disable_supported(id: &str) -> bool {
    match id.to_ascii_uppercase().as_str() {
        "EXP-1001" | "SYS-101" | "SYS-102" | "SYS-103" => true,
        "UPD-301" => Path::new("/usr/bin/unattended-upgrade").exists(),
        _ => false,
    }
}

fn needs_change(spec: &SysctlSpec) -> bool {
    match util::sysctl_int(spec.key) {
        Some(value) => !(spec.good)(value),
        None => false,
    }
}

/// Build a preview for a supported fix, or `None` when no automated fix is
/// available for the check.
pub fn fix_preview(id: &str) -> Option<FixPreview> {
    let upper = id.to_ascii_uppercase();
    if !fix_supported(&upper) {
        return None;
    }
    let sysctl_preview = |label: &str,
                          summary: &str,
                          specs: &[&SysctlSpec],
                          undo_note: &str|
     -> FixPreview {
        let mut changes = Vec::new();
        for spec in specs {
            if let Some(current) = util::sysctl_int(spec.key) {
                if !(spec.good)(current) {
                    changes.push(format!(
                        "{} = {} (currently {current}; expected {})",
                        spec.key, spec.desired, spec.requirement
                    ));
                }
            }
        }
        if changes.is_empty() {
            changes.push("No sysctl change is currently needed; values will be verified.".into());
        }
        changes.push(format!("File: {SYSCTL_FILE} (other entries preserved)"));
        changes.push("Command: sysctl --system".into());
        FixPreview {
            label: label.into(),
            summary: summary.into(),
            changes,
            admin: true,
            undo: format!(
                "Remove the added or updated Yata lines from {SYSCTL_FILE} and run `sudo sysctl --system`. {undo_note}"
            ),
        }
    };
    match upper.as_str() {
        "EXP-1001" => {
            let specs = exp_1001_specs();
            Some(sysctl_preview(
                "Apply attack-surface fix",
                "Restricts unprivileged user namespaces (via the kernel's available switch), userfaultfd and io_uring. Sandboxed apps may need user namespaces; the AppArmor toggle is preferred when available.",
                &specs,
                "Some Flatpak or browser sandboxes may require user namespaces; revert this specific line if needed.",
            ))
        }
        "SYS-101" => {
            let specs: Vec<&SysctlSpec> = SYS_101_SPECS.iter().collect();
            Some(sysctl_preview(
                "Apply kernel hardening",
                "Tightens kernel address, pointer, dmesg, ptrace, BPF, perf and mmap hardening switches, and disables legacy tty line-discipline autoloading.",
                &specs,
                "These are standard hardening defaults; review them before applying on unusual kernels.",
            ))
        }
        "SYS-102" => {
            let specs: Vec<&SysctlSpec> = SYS_102_SPECS.iter().collect();
            Some(sysctl_preview(
                "Apply network hardening",
                "Enables reverse-path filtering, SYN cookies and martian logging, and disables ICMP redirects, secure redirects and source routing.",
                &specs,
                "If this machine is a router or uses asymmetric routing, review rp_filter before keeping the change.",
            ))
        }
        "SYS-103" => {
            let specs: Vec<&SysctlSpec> = SYS_103_SPECS.iter().collect();
            let mut preview = sysctl_preview(
                "Apply filesystem hardening",
                "Enables protected symlink, hardlink, FIFO and regular-file sysctls. Mount options for /tmp and /dev/shm are verified and reported but not rewritten automatically.",
                &specs,
                "Mount option changes are left manual so running applications are not disrupted.",
            );
            if mount_option_issue("/tmp").is_some() || mount_option_issue("/dev/shm").is_some() {
                preview
                    .changes
                    .push("Remaining manual step: remount /tmp and/or /dev/shm with nosuid,nodev".into());
            }
            Some(preview)
        }
        "UPD-301" => Some(FixPreview {
            label: "Enable automatic security updates".into(),
            summary: "Configures APT's daily update timers and unattended security upgrades using the installed unattended-upgrades package.".into(),
            changes: vec![
                "Edit /etc/apt/apt.conf.d/20auto-upgrades: enable package-list refresh, download and unattended upgrades".into(),
                "Ensure /etc/apt/apt.conf.d/50unattended-upgrades enables the security origin".into(),
                "Enable apt-daily.timer and apt-daily-upgrade.timer when systemd is available".into(),
            ],
            admin: true,
            undo: "Set APT::Periodic::Unattended-Upgrade \"0\"; in /etc/apt/apt.conf.d/20auto-upgrades (or remove the file) and reload apt-daily.timer.".into(),
        }),
        "UPD-306" => Some(FixPreview {
            label: "Enable clock synchronization".into(),
            summary: "Enables systemd's NTP synchronization through timedatectl so TLS, sudo and logs use an accurate clock.".into(),
            changes: vec![
                "Run: timedatectl set-ntp true".into(),
                "Verify the NTP service is enabled and report whether the clock has synchronized yet".into(),
            ],
            admin: true,
            undo: "Run `sudo timedatectl set-ntp false` to disable automatic time synchronization.".into(),
        }),
        _ => None,
    }
}

/// Build a preview for disabling or reverting a supported protection control,
/// or `None` when no automated disable is available for the check.
pub fn disable_preview(id: &str) -> Option<FixPreview> {
    let upper = id.to_ascii_uppercase();
    if !disable_supported(&upper) {
        return None;
    }
    if let Some(specs) = sysctl_specs_for(&upper) {
        let (label, summary) = match upper.as_str() {
            "EXP-1001" => (
                "Disable attack-surface protection",
                "Writes deliberately permissive sysctl values to /etc/sysctl.d/99-yata-hardening.conf, relaxing unprivileged user namespace, userfaultfd and io_uring restrictions. Protection coverage is reduced and sandbox isolation is weaker.",
            ),
            "SYS-101" => (
                "Disable kernel hardening",
                "Writes weaker sysctl values to /etc/sysctl.d/99-yata-hardening.conf, reducing address-space, kernel pointer, dmesg, ptrace, BPF, perf, mmap and tty protections. Protection coverage is reduced.",
            ),
            "SYS-102" => (
                "Disable network hardening",
                "Writes permissive sysctl values to /etc/sysctl.d/99-yata-hardening.conf, relaxing reverse-path filtering, SYN cookies, martian logging and redirect/source-route protections. Protection coverage is reduced.",
            ),
            _ => (
                "Disable filesystem hardening",
                "Writes weaker sysctl values to /etc/sysctl.d/99-yata-hardening.conf, relaxing symlink, hardlink, FIFO and regular-file link protections. Protection coverage is reduced.",
            ),
        };
        let mut changes = Vec::new();
        for spec in &specs {
            if util::sysctl_int(spec.key).is_some() {
                changes.push(format!(
                    "{} = {} (relaxes requirement {})",
                    spec.key, spec.relaxed, spec.requirement
                ));
            }
        }
        if changes.is_empty() {
            changes.push(
                "No adjustable sysctl settings were detected; available settings will be verified."
                    .into(),
            );
        }
        changes.push(format!("File: {SYSCTL_FILE} (other entries preserved)"));
        changes.push("Command: sysctl --system".into());
        return Some(FixPreview {
            label: label.into(),
            summary: summary.into(),
            changes,
            admin: true,
            undo: format!(
                "Re-enable the control to restore hardening, or remove the relaxed Yata lines from {SYSCTL_FILE} and run `sudo sysctl --system`."
            ),
        });
    }
    Some(FixPreview {
        label: "Disable automatic security updates".into(),
        summary: "Turns off APT's periodic package-list refresh and unattended security upgrades by writing disabled values to the APT periodic configuration. Protection coverage is reduced and updates must be applied manually.".into(),
        changes: vec![
            "Edit /etc/apt/apt.conf.d/20auto-upgrades: set APT::Periodic::Unattended-Upgrade \"0\"".into(),
            "Edit /etc/apt/apt.conf.d/20auto-upgrades: set APT::Periodic::Update-Package-Lists \"0\"".into(),
            "Other APT periodic settings are preserved".into(),
        ],
        admin: true,
        undo: "Re-enable the control to restore automatic security updates, or set both keys back to \"1\" in /etc/apt/apt.conf.d/20auto-upgrades.".into(),
    })
}

/// Apply remediation for a specific check ID, returning a preview-able
/// detailed outcome. Never called from a scan.
pub fn remediate_detailed(id: &str) -> FixOutcome {
    match id.to_ascii_uppercase().as_str() {
        "EXP-1001" => fix_sysctl_group(
            "Attack-surface",
            "EXP-1001",
            &exp_1001_specs(),
            None,
        ),
        "SYS-101" => fix_sysctl_group(
            "Kernel hardening",
            "SYS-101",
            &SYS_101_SPECS.iter().collect::<Vec<_>>(),
            None,
        ),
        "SYS-102" => fix_sysctl_group(
            "Network hardening",
            "SYS-102",
            &SYS_102_SPECS.iter().collect::<Vec<_>>(),
            None,
        ),
        "SYS-103" => fix_sysctl_group(
            "Filesystem hardening",
            "SYS-103",
            &SYS_103_SPECS.iter().collect::<Vec<_>>(),
            None,
        ),
        "UPD-301" => fix_upd_301(),
        "UPD-306" => fix_upd_306(),
        other => FixOutcome::failed(format!(
            "Automated remediation is not supported for check {other}. Follow the manual remediation guide in the findings detail view."
        )),
    }
}

/// Disable or revert a protection control, returning a detailed outcome.
/// Requires administrator privileges and is never called from a scan.
pub fn disable_detailed(id: &str) -> FixOutcome {
    if let Some(err) = require_root() {
        return err;
    }
    match id.to_ascii_uppercase().as_str() {
        "EXP-1001" => disable_sysctl_group("Attack-surface", "EXP-1001", &exp_1001_specs()),
        "SYS-101" => disable_sysctl_group(
            "Kernel hardening",
            "SYS-101",
            &SYS_101_SPECS.iter().collect::<Vec<_>>(),
        ),
        "SYS-102" => disable_sysctl_group(
            "Network hardening",
            "SYS-102",
            &SYS_102_SPECS.iter().collect::<Vec<_>>(),
        ),
        "SYS-103" => disable_sysctl_group(
            "Filesystem hardening",
            "SYS-103",
            &SYS_103_SPECS.iter().collect::<Vec<_>>(),
        ),
        "UPD-301" => disable_upd_301(),
        other => FixOutcome::failed(format!(
            "Automated disable is not supported for check {other}. Follow the manual remediation guide in the findings detail view."
        )),
    }
}

/// Backwards-compatible wrapper returning `Ok` for fixed/partially-fixed
/// results and `Err` for failures.
pub fn remediate(id: &str) -> Result<String, String> {
    let outcome = remediate_detailed(id);
    match outcome.status {
        FixStatus::Fixed | FixStatus::PartiallyFixed => Ok(outcome.message),
        FixStatus::Failed | FixStatus::Unverified => Err(outcome.message),
    }
}

fn require_root() -> Option<FixOutcome> {
    if util::is_root() {
        None
    } else {
        Some(FixOutcome::failed(
            "Applying this fix requires administrator privileges. Run via `yata-cli fix` with pkexec/sudo or confirm the authentication prompt in the GUI.",
        ))
    }
}

fn value_of(line: &str) -> &str {
    line.split_once('=').map(|(_, v)| v.trim()).unwrap_or("")
}

/// Extract the key from a `key = value` config line.
fn key_of(line: &str) -> &str {
    line.split('=').next().unwrap_or("").trim()
}

/// Merge wanted `key = value` lines into existing conf content.
///
/// Settings already equal to the wanted value are left untouched. Missing
/// keys are appended and the last existing assignment for a key with a
/// different value is replaced in place. Unrelated lines are preserved.
fn merge_lines(existing: &str, wanted: &[&str]) -> (String, Vec<String>) {
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    let mut added = Vec::new();
    for wanted_line in wanted {
        let key = key_of(wanted_line);
        let wanted_value = value_of(wanted_line);
        let last_index = lines.iter().rposition(|line| key_of(line) == key);
        match last_index {
            Some(index) => {
                if value_of(&lines[index]) == wanted_value {
                    continue;
                }
                lines[index] = (*wanted_line).to_string();
                added.push((*wanted_line).to_string());
            }
            None => {
                lines.push((*wanted_line).to_string());
                added.push((*wanted_line).to_string());
            }
        }
    }
    let mut content = lines.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    (content, added)
}

fn fix_sysctl_group(
    label: &str,
    id: &str,
    specs: &[&SysctlSpec],
    extra_manual: Option<&str>,
) -> FixOutcome {
    if let Some(err) = require_root() {
        return err;
    }
    let mut wanted = Vec::new();
    let mut unavailable = Vec::new();
    for spec in specs {
        match util::sysctl_int(spec.key) {
            Some(current) if (spec.good)(current) => {}
            Some(_) => wanted.push(format!("{} = {}", spec.key, spec.desired)),
            None => unavailable.push(spec.key),
        }
    }

    let path = Path::new(SYSCTL_FILE);
    let existing = util::read_text(path).unwrap_or_default();
    let wanted_refs: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let (content, added) = if existing.is_empty() {
        let mut fresh = format!("# Yata Guard hardening configuration ({id})\n");
        for line in &wanted {
            fresh.push_str(line);
            fresh.push('\n');
        }
        (fresh, wanted.clone())
    } else {
        merge_lines(&existing, &wanted_refs)
    };

    if !added.is_empty() {
        if let Err(e) = util::write_atomic(path, &content) {
            return FixOutcome::failed(format!(
                "Failed to write hardening config to {}: {e}",
                path.display()
            ));
        }
        let _ = util::run_ok("sysctl", &["--system"], Duration::from_secs(30));
        // `sysctl --system` may fail on an unrelated key or a container; make
        // sure each changed key is applied directly as a fallback.
        for line in &added {
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                let value = value.trim();
                let spec = specs.iter().find(|s| s.key == key);
                let already_good = spec.is_some_and(|s| {
                    util::sysctl_int(key).is_some_and(|current| (s.good)(current))
                });
                if !already_good {
                    let assignment = format!("{key}={value}");
                    let _ = util::run_ok("sysctl", &["-w", &assignment], Duration::from_secs(10));
                }
            }
        }
    } else {
        let _ = util::run_ok("sysctl", &["--system"], Duration::from_secs(30));
    }

    let mut bad = Vec::new();
    for spec in specs {
        if let Some(current) = util::sysctl_int(spec.key) {
            if !(spec.good)(current) {
                bad.push(format!(
                    "{}={} (expected {})",
                    spec.key, current, spec.requirement
                ));
            }
        }
    }
    if !bad.is_empty() {
        let prefix = if added.is_empty() {
            "No configuration file change was needed, but the running kernel still reports non-compliant values"
        } else {
            "Wrote the hardening configuration, but the running kernel still reports non-compliant values"
        };
        return FixOutcome::unverified(format!(
            "{prefix}: {}. Check other sysctl files or kernel restrictions.",
            bad.join(", ")
        ));
    }

    let manual_remaining = extra_manual.map(str::to_string).or_else(|| {
        if id == "SYS-103" {
            let mut issues = Vec::new();
            for mountpoint in ["/tmp", "/dev/shm"] {
                if let Some(opts) = mount_option_issue(mountpoint) {
                    issues.push(format!(
                        "{mountpoint} is mounted without {opts}; remount with `sudo mount -o remount,nosuid,nodev {mountpoint}` and persist it in /etc/fstab"
                    ));
                }
            }
            if issues.is_empty() {
                None
            } else {
                Some(issues.join(" "))
            }
        } else {
            None
        }
    });

    let unavailable_note = if unavailable.is_empty() {
        String::new()
    } else {
        format!(
            " Skipped unavailable kernel setting(s): {}.",
            unavailable.join(", ")
        )
    };
    let change_summary = if added.is_empty() {
        "No sysctl change was needed; all available settings are already compliant and verified."
            .to_string()
    } else {
        format!(
            "Applied and verified {} sysctl setting(s): {}.",
            added.len(),
            added.join(", ")
        )
    };
    if let Some(remaining) = manual_remaining {
        FixOutcome::partial(format!(
            "{label}: {change_summary}{unavailable_note} Partially fixed: {remaining}."
        ))
    } else {
        FixOutcome::fixed(format!("{label}: {change_summary}{unavailable_note}"))
    }
}

fn disable_sysctl_group(label: &str, id: &str, specs: &[&SysctlSpec]) -> FixOutcome {
    let mut wanted = Vec::new();
    let mut unavailable = Vec::new();
    for spec in specs {
        match util::sysctl_int(spec.key) {
            Some(_) => wanted.push(format!("{} = {}", spec.key, spec.relaxed)),
            None => unavailable.push(spec.key),
        }
    }
    if wanted.is_empty() {
        return FixOutcome::failed(format!(
            "{label}: none of the managed sysctl settings are available on this kernel, so there is nothing to relax."
        ));
    }

    let path = Path::new(SYSCTL_FILE);
    let existing = util::read_text(path).unwrap_or_default();
    let wanted_refs: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let (content, added) = if existing.is_empty() {
        let mut fresh = format!("# Yata Guard protection settings ({id})\n");
        for line in &wanted {
            fresh.push_str(line);
            fresh.push('\n');
        }
        (fresh, wanted.clone())
    } else {
        merge_lines(&existing, &wanted_refs)
    };

    if !added.is_empty() {
        if let Err(e) = util::write_atomic(path, &content) {
            return FixOutcome::failed(format!(
                "Failed to write protection config to {}: {e}",
                path.display()
            ));
        }
    }
    let _ = util::run_ok("sysctl", &["--system"], Duration::from_secs(30));
    // `sysctl --system` may fail on an unrelated key or in a container; make
    // sure each changed key is applied directly as a fallback.
    for line in &added {
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            let relaxed = specs
                .iter()
                .find(|s| s.key == key)
                .and_then(|s| util::sysctl_int(key).map(|current| !(s.good)(current)))
                .unwrap_or(false);
            if !relaxed {
                let assignment = format!("{key}={value}");
                let _ = util::run_ok("sysctl", &["-w", &assignment], Duration::from_secs(10));
            }
        }
    }

    let mut still_good = Vec::new();
    let mut unverified = Vec::new();
    for spec in specs {
        if unavailable.contains(&spec.key) {
            continue;
        }
        match util::sysctl_int(spec.key) {
            Some(current) if (spec.good)(current) => still_good.push(format!(
                "{}={} (still meets {})",
                spec.key, current, spec.requirement
            )),
            Some(_) => {}
            None => unverified.push(spec.key),
        }
    }
    if !still_good.is_empty() || !unverified.is_empty() {
        let mut parts = Vec::new();
        if !still_good.is_empty() {
            parts.push(format!("still hardened: {}", still_good.join(", ")));
        }
        if !unverified.is_empty() {
            parts.push(format!("could not re-read: {}", unverified.join(", ")));
        }
        let prefix = if added.is_empty() {
            "No configuration file change was needed, but"
        } else {
            "Wrote the relaxed configuration, but"
        };
        return FixOutcome::unverified(format!(
            "{prefix} verification was incomplete ({}). Check other sysctl files or kernel restrictions.",
            parts.join("; ")
        ));
    }

    let unavailable_note = if unavailable.is_empty() {
        String::new()
    } else {
        format!(
            " Skipped unavailable kernel setting(s): {}.",
            unavailable.join(", ")
        )
    };
    let change_summary = if added.is_empty() {
        "No sysctl change was needed; all available settings are already relaxed and verified."
            .to_string()
    } else {
        format!(
            "Relaxed and verified {} sysctl setting(s): {}.",
            added.len(),
            added.join(", ")
        )
    };
    FixOutcome::fixed(format!(
        "{label}: {change_summary}{unavailable_note} Protection coverage is reduced."
    ))
}

/// Return the missing mount options if a mountpoint is present without
/// nosuid and/or nodev. `None` means compliant or not a separate mount.
fn mount_option_issue(mountpoint: &str) -> Option<String> {
    let mounts = util::read_text("/proc/mounts")?;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _device = fields.next()?;
        let point = fields.next()?;
        let _fstype = fields.next()?;
        if point != mountpoint {
            continue;
        }
        let opts = fields.next().unwrap_or("");
        let has = |name: &str| opts.split(',').any(|o| o == name);
        let mut missing = Vec::new();
        if !has("nosuid") {
            missing.push("nosuid");
        }
        if !has("nodev") {
            missing.push("nodev");
        }
        if missing.is_empty() {
            return None;
        }
        return Some(missing.join(" and "));
    }
    None
}

fn fix_upd_301() -> FixOutcome {
    if let Some(err) = require_root() {
        return err;
    }
    if !Path::new("/usr/bin/unattended-upgrade").exists() {
        return FixOutcome::failed(
            "unattended-upgrades is not installed. Install it from your distribution's package manager first, then re-run this fix.",
        );
    }

    const AUTO: &str = "/etc/apt/apt.conf.d/20auto-upgrades";
    let wanted = [
        "APT::Periodic::Update-Package-Lists \"1\";",
        "APT::Periodic::Download-Upgradeable-Packages \"1\";",
        "APT::Periodic::AutocleanInterval \"7\";",
        "APT::Periodic::Unattended-Upgrade \"1\";",
    ];
    let existing = util::read_text(AUTO).unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    let mut changed = false;
    for wanted_line in wanted {
        let key = wanted_line.split_whitespace().next().unwrap_or("");
        let found = lines
            .iter_mut()
            .find(|line| line.trim_start().starts_with(key));
        match found {
            Some(line) => {
                if line.trim() != wanted_line {
                    *line = wanted_line.to_string();
                    changed = true;
                }
            }
            None => {
                lines.push(wanted_line.to_string());
                changed = true;
            }
        }
    }
    if changed {
        let content = format!("{}\n", lines.join("\n"));
        if let Err(e) = util::write_atomic(Path::new(AUTO), &content) {
            return FixOutcome::failed(format!("Failed to write {AUTO}: {e}"));
        }
    }

    const ORIGINS: &str = "/etc/apt/apt.conf.d/50unattended-upgrades";
    let origins_text = util::read_text(ORIGINS).unwrap_or_default();
    let origins_has_security = origins_text.to_ascii_lowercase().contains("security");
    if !origins_has_security {
        let mut content = origins_text;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(
            "// Yata Guard (UPD-301): keep security updates enabled\nUnattended-Upgrade::Allowed-Origins {\n        \"${distro_id}:${distro_codename}-security\";\n        \"${distro_id}ESMApps:${distro_codename}-apps-security\";\n        \"${distro_id}ESM:${distro_codename}-infra-security\";\n};\n",
        );
        if let Err(e) = util::write_atomic(Path::new(ORIGINS), &content) {
            return FixOutcome::failed(format!("Failed to write {ORIGINS}: {e}"));
        }
    }

    let timer_ok = if Path::new("/run/systemd/system").exists() && util::have("systemctl") {
        util::run_ok(
            "systemctl",
            &[
                "enable",
                "--now",
                "apt-daily.timer",
                "apt-daily-upgrade.timer",
            ],
            Duration::from_secs(15),
        )
        .is_some()
    } else {
        false
    };

    // Verify the saved configuration matches what the check reads.
    let written = util::read_text(AUTO).unwrap_or_default();
    let config_ok = written.contains("APT::Periodic::Update-Package-Lists \"1\";")
        && written.contains("APT::Periodic::Unattended-Upgrade \"1\";");
    let origins_ok = util::read_text(ORIGINS)
        .map(|t| t.to_ascii_lowercase().contains("security"))
        .unwrap_or(false);
    if !config_ok || !origins_ok {
        return FixOutcome::unverified(
            "Wrote the automatic update configuration, but could not verify it afterwards. Inspect /etc/apt/apt.conf.d/20auto-upgrades and 50unattended-upgrades.",
        );
    }
    let timer_note = if timer_ok {
        " Enabled apt-daily.timer and apt-daily-upgrade.timer."
    } else {
        " Timer activation could not be confirmed; the periodic config is in place and will run from the distribution's schedule."
    };
    FixOutcome::fixed(format!(
        "Enabled automatic security updates in /etc/apt/apt.conf.d/20auto-upgrades and verified the security origin in 50unattended-upgrades.{timer_note}"
    ))
}

fn disable_upd_301() -> FixOutcome {
    if !Path::new("/usr/bin/unattended-upgrade").exists() {
        return FixOutcome::failed(
            "unattended-upgrades is not installed; there is no automatic update configuration to disable.",
        );
    }

    const AUTO: &str = "/etc/apt/apt.conf.d/20auto-upgrades";
    let wanted = [
        "APT::Periodic::Update-Package-Lists \"0\";",
        "APT::Periodic::Unattended-Upgrade \"0\";",
    ];
    let existing = util::read_text(AUTO).unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    for wanted_line in wanted {
        let key = wanted_line.split_whitespace().next().unwrap_or("");
        let mut found = false;
        for line in &mut lines {
            if line.trim_start().starts_with(key) {
                if line.trim() != wanted_line {
                    *line = wanted_line.to_string();
                }
                found = true;
            }
        }
        if !found {
            lines.push(wanted_line.to_string());
        }
    }
    let mut content = lines.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    if let Err(e) = util::write_atomic(Path::new(AUTO), &content) {
        return FixOutcome::failed(format!("Failed to write {AUTO}: {e}"));
    }

    let written = util::read_text(AUTO).unwrap_or_default();
    let has_line = |wanted: &str| written.lines().any(|line| line.trim() == wanted);
    if has_line("APT::Periodic::Update-Package-Lists \"0\";")
        && has_line("APT::Periodic::Unattended-Upgrade \"0\";")
    {
        FixOutcome::fixed(
            "Disabled automatic security updates in /etc/apt/apt.conf.d/20auto-upgrades and verified both periodic settings are off. Protection coverage is reduced; apply updates manually.",
        )
    } else {
        FixOutcome::unverified(
            "Wrote the disabled automatic update configuration, but could not verify it afterwards. Inspect /etc/apt/apt.conf.d/20auto-upgrades.",
        )
    }
}

fn ntp_service_active() -> Option<bool> {
    let out = util::run_ok(
        "timedatectl",
        &["show", "-p", "NTP", "--value"],
        Duration::from_secs(2),
    )?;
    match out.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn ntp_synchronized() -> Option<bool> {
    if let Some(out) = util::run_ok(
        "timedatectl",
        &["show", "-p", "NTPSynchronized", "--value"],
        Duration::from_secs(2),
    ) {
        match out.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" => return Some(true),
            "no" | "false" | "0" => return Some(false),
            _ => {}
        }
    }
    if Path::new("/run/systemd/timesync/synchronized").exists() {
        Some(true)
    } else {
        None
    }
}

fn fix_upd_306() -> FixOutcome {
    if let Some(err) = require_root() {
        return err;
    }
    if !Path::new("/run/systemd/system").exists() || !util::have("timedatectl") {
        return FixOutcome::failed(
            "timedatectl/systemd is not available on this machine. Configure chrony or ntp manually for clock synchronization.",
        );
    }
    if util::run_ok("timedatectl", &["set-ntp", "true"], Duration::from_secs(15)).is_none() {
        return FixOutcome::failed(
            "`timedatectl set-ntp true` failed. Check that systemd-timesyncd (or chrony) is installed and the system bus is available.",
        );
    }
    let service_on = ntp_service_active();
    let synchronized = ntp_synchronized();
    match (service_on, synchronized) {
        (Some(true), Some(true)) => FixOutcome::fixed(
            "Enabled NTP synchronization and verified that the clock is synchronized.",
        ),
        (Some(true), _) => FixOutcome::partial(
            "Enabled NTP synchronization and verified the NTP service is on. The clock has not completed its first sync yet; re-run the scan after the network is reachable.",
        ),
        _ => FixOutcome::unverified(
            "Ran `timedatectl set-ntp true`, but could not confirm the NTP service state. Run `timedatectl show` to verify.",
        ),
    }
}

// ---------------------------------------------------------------------------
// System package updates
// ---------------------------------------------------------------------------

impl UpdatePreview {
    /// Concise, reviewable body for the confirmation dialog.
    pub fn body(&self) -> String {
        format!(
            "{}\nCommands: {}\n{}\nRequires administrator authentication; nothing is installed if cancelled.",
            self.manager,
            self.commands.join(" ; "),
            truncate_chars(&self.note, 220)
        )
    }
}

/// Describes the distribution-native safe update path shown before applying.
#[derive(Clone, Debug)]
pub struct UpdatePreview {
    pub manager: String,
    pub commands: Vec<String>,
    pub note: String,
}

enum UpdateManager {
    AptGet,
    Dnf,
    Pacman,
}

fn detection_update_manager() -> Option<UpdateManager> {
    if util::have("apt-get") {
        Some(UpdateManager::AptGet)
    } else if util::have("dnf") {
        Some(UpdateManager::Dnf)
    } else if util::have("pacman") {
        Some(UpdateManager::Pacman)
    } else {
        None
    }
}

/// Return the safe package-manager update plan for this machine.
pub fn system_update_preview() -> Option<UpdatePreview> {
    match detection_update_manager()? {
        UpdateManager::AptGet => Some(UpdatePreview {
            manager: "APT (Debian/Ubuntu family)".into(),
            commands: vec![
                "apt-get update".into(),
                "apt-get -y --with-new-pkgs upgrade".into(),
            ],
            note: "Refreshes the package index, then upgrades installed packages without removing packages or replacing local configuration files. A reboot may be required after a kernel update.".into(),
        }),
        UpdateManager::Dnf => Some(UpdatePreview {
            manager: "DNF (RPM family)".into(),
            commands: vec!["dnf -y upgrade".into()],
            note: "Upgrades installed packages using signed distribution repositories. A reboot may be required after a kernel update.".into(),
        }),
        UpdateManager::Pacman => Some(UpdatePreview {
            manager: "pacman (Arch family)".into(),
            commands: vec!["pacman -Syu --noconfirm".into()],
            note: "Performs a full system upgrade. Review the distribution news and reboot if the kernel was updated.".into(),
        }),
    }
}

fn run_update_command(program: &str, args: &[&str], timeout_secs: u64) -> util::CmdOutput {
    util::run(
        program,
        args,
        Duration::from_secs(timeout_secs),
        &std::sync::atomic::AtomicBool::new(false),
    )
}

fn summarize_command_output(out: &util::CmdOutput) -> String {
    let text = if !out.stderr.trim().is_empty() && !out.stdout.trim().is_empty() {
        format!("{}\n{}", out.stdout, out.stderr)
    } else if !out.stderr.trim().is_empty() {
        out.stderr.clone()
    } else {
        out.stdout.clone()
    };
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return out.describe();
    }
    let take = lines.len().saturating_sub(6);
    lines[take..].join(" · ").chars().take(500).collect()
}

/// Apply pending system package updates through the distribution's native
/// package manager. Caller must have explicit user confirmation; this never
/// runs during a scan.
pub fn apply_system_updates() -> FixOutcome {
    if let Some(err) = require_root() {
        return err;
    }
    let Some(manager) = detection_update_manager() else {
        return FixOutcome::failed(
            "No supported package manager was found (apt-get, dnf or pacman).",
        );
    };
    match manager {
        UpdateManager::AptGet => {
            let refresh = run_update_command("apt-get", &["update"], 600);
            if !refresh.ok() {
                return FixOutcome::failed(format!(
                    "Package index refresh failed: {}",
                    summarize_command_output(&refresh)
                ));
            }
            let upgrade = run_update_command(
                "apt-get",
                &[
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "--with-new-pkgs",
                    "upgrade",
                ],
                1800,
            );
            if upgrade.ok() {
                let reboot = Path::new("/var/run/reboot-required").exists();
                return FixOutcome::fixed(format!(
                    "Package updates installed successfully with APT.{}",
                    if reboot {
                        " A reboot is required to finish applying kernel or core library updates."
                    } else {
                        " No reboot flag is present; restart affected services if needed."
                    }
                ));
            }
            FixOutcome::failed(format!(
                "APT upgrade did not complete: {}",
                summarize_command_output(&upgrade)
            ))
        }
        UpdateManager::Dnf => {
            let out = run_update_command("dnf", &["-y", "upgrade"], 1800);
            if out.ok() {
                FixOutcome::fixed("System packages upgraded successfully with DNF.")
            } else {
                FixOutcome::failed(format!(
                    "DNF upgrade did not complete: {}",
                    summarize_command_output(&out)
                ))
            }
        }
        UpdateManager::Pacman => {
            let out = run_update_command("pacman", &["-Syu", "--noconfirm"], 1800);
            if out.ok() {
                FixOutcome::fixed("System upgraded successfully with pacman.")
            } else {
                FixOutcome::failed(format!(
                    "pacman upgrade did not complete: {}",
                    summarize_command_output(&out)
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_appends_missing_keys_only() {
        let existing = "vm.unprivileged_userfaultfd = 0\n";
        let wanted = [
            "vm.unprivileged_userfaultfd = 0",
            "kernel.io_uring_disabled = 1",
        ];
        let (content, added) = merge_lines(existing, &wanted);
        assert_eq!(added, vec!["kernel.io_uring_disabled = 1".to_string()]);
        assert!(content.contains("kernel.io_uring_disabled = 1"));
        assert_eq!(content.matches("vm.unprivileged_userfaultfd").count(), 1);
    }

    #[test]
    fn merge_matches_keys_ignoring_whitespace() {
        let existing = "  kernel.io_uring_disabled   =  1\n";
        let wanted = ["kernel.io_uring_disabled = 1"];
        let (_, added) = merge_lines(existing, &wanted);
        assert!(added.is_empty());
    }

    #[test]
    fn merge_appends_to_unterminated_file() {
        let existing = "# note";
        let wanted = ["vm.unprivileged_userfaultfd = 0"];
        let (content, _) = merge_lines(existing, &wanted);
        assert!(content.starts_with("# note\n"));
        assert!(content.ends_with("vm.unprivileged_userfaultfd = 0\n"));
    }

    #[test]
    fn merge_replaces_wrong_value_without_touching_other_lines() {
        let existing = "# custom\nkernel.io_uring_disabled = 0\nnet.x = 1\n";
        let wanted = ["kernel.io_uring_disabled = 1"];
        let (content, added) = merge_lines(existing, &wanted);
        assert_eq!(added, vec!["kernel.io_uring_disabled = 1".to_string()]);
        assert!(content.contains("kernel.io_uring_disabled = 1"));
        assert!(!content.contains("kernel.io_uring_disabled = 0"));
        assert!(content.contains("# custom\n"));
        assert_eq!(content.matches("kernel.io_uring_disabled").count(), 1);
    }

    #[test]
    fn preview_exposes_contextual_labels_and_admin_flag() {
        // SYS-101 always has an automated preview on Linux.
        let preview = fix_preview("SYS-101").expect("SYS-101 preview");
        assert_eq!(preview.label, "Apply kernel hardening");
        assert!(preview.admin);
        assert!(!preview.changes.is_empty());
        let body = preview.body();
        assert!(body.contains("Planned changes:"));
        assert!(body.contains("administrator authentication"));
        assert!(fix_preview("MAL-801").is_none());
    }

    #[test]
    fn every_spec_relaxed_value_is_non_compliant() {
        let specs = EXP_1001_SPECS
            .iter()
            .chain(SYS_101_SPECS.iter())
            .chain(SYS_102_SPECS.iter())
            .chain(SYS_103_SPECS.iter())
            .chain(std::iter::once(&EXP_APPARMOR_SPEC))
            .chain(std::iter::once(&EXP_USERNS_CLONE_SPEC));
        for spec in specs {
            let relaxed: i64 = spec
                .relaxed
                .parse()
                .unwrap_or_else(|_| panic!("{} relaxed value must parse as i64", spec.key));
            assert!(
                !(spec.good)(relaxed),
                "{} relaxed value {} must not satisfy good",
                spec.key,
                spec.relaxed
            );
            let desired: i64 = spec
                .desired
                .parse()
                .unwrap_or_else(|_| panic!("{} desired value must parse as i64", spec.key));
            assert!(
                (spec.good)(desired),
                "{} desired value {} should satisfy good",
                spec.key,
                spec.desired
            );
        }
    }

    #[test]
    fn disable_preview_describes_relaxed_changes() {
        let preview = disable_preview("SYS-101").expect("SYS-101 disable preview");
        assert!(!preview.label.is_empty());
        assert!(preview.summary.contains(SYSCTL_FILE));
        assert!(preview.summary.to_lowercase().contains("reduced"));
        assert!(preview.admin);
        assert!(preview
            .changes
            .iter()
            .any(|change| change.contains("sysctl --system")));
        assert!(disable_preview("MAL-801").is_none());

        if disable_supported("UPD-301") {
            let preview = disable_preview("UPD-301").expect("UPD-301 disable preview");
            assert!(!preview.label.is_empty());
            assert!(preview.summary.to_lowercase().contains("reduced"));
            assert!(preview.admin);
            assert!(preview
                .changes
                .iter()
                .any(|change| change.contains("20auto-upgrades")));
        }
    }

    #[test]
    fn disable_supported_covers_hardening_groups_only() {
        for id in ["EXP-1001", "SYS-101", "SYS-102", "SYS-103"] {
            assert!(disable_supported(id), "{id} should support disable");
        }
        assert!(disable_supported("sys-101"));
        assert!(!disable_supported("MAL-801"));
        assert!(!disable_supported("UPD-306"));
        assert_eq!(
            disable_supported("UPD-301"),
            Path::new("/usr/bin/unattended-upgrade").exists()
        );
    }

    #[test]
    fn update_preview_body_lists_native_commands() {
        let preview = UpdatePreview {
            manager: "APT".into(),
            commands: vec!["apt-get update".into(), "apt-get upgrade".into()],
            note: "Native package manager upgrade.".into(),
        };
        let body = preview.body();
        assert!(body.contains("Commands: apt-get update ; apt-get upgrade"));
        assert!(body.contains("administrator authentication"));
    }
}
