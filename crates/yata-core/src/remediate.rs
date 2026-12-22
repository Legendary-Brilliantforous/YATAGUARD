//! Automated remediation engine for Yata Guard.
//!
//! Scans are read-only; system changes happen only through explicit,
//! user-initiated fixes (`yata-cli fix <ID>` or the GUI Fix button). Fixes are
//! idempotent: they append missing settings instead of overwriting existing
//! configuration, and they require administrator privileges for system paths.

use crate::util;
use std::path::Path;
use std::time::Duration;

/// Apply remediation for a specific check ID.
pub fn remediate(id: &str) -> Result<String, String> {
    match id.to_ascii_uppercase().as_str() {
        "EXP-1001" => fix_exp_1001(),
        other => Err(format!(
            "Automated remediation is not yet supported for check {other}. Follow the manual remediation guide in the findings detail view."
        )),
    }
}

/// Extract the sysctl key from a `key = value` config line.
fn key_of(line: &str) -> &str {
    line.split('=').next().unwrap_or("").trim()
}

/// Merge wanted `key = value` lines into existing conf content.
///
/// Existing keys win (never duplicated or overwritten); missing ones are
/// appended. Returns the new content and the lines that were added.
fn merge_lines(existing: &str, wanted: &[&str]) -> (String, Vec<String>) {
    let mut content = existing.to_string();
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    let mut added = Vec::new();
    for wanted_line in wanted {
        let key = key_of(wanted_line);
        if !existing.lines().any(|line| key_of(line) == key) {
            content.push_str(wanted_line);
            content.push('\n');
            added.push((*wanted_line).to_string());
        }
    }
    (content, added)
}

fn fix_exp_1001() -> Result<String, String> {
    if !util::is_root() {
        return Err("Applying kernel sysctl hardening requires administrator privileges. Run via `yata-cli fix` with sudo/pkexec or run Yata Guard as administrator.".into());
    }

    // Prefer the Ubuntu AppArmor restriction when this kernel exposes it: it
    // blocks the same privilege-escalation class while still letting
    // sandboxed apps (Flatpak, browsers) use user namespaces. Fall back to
    // the Debian toggle otherwise.
    let mut wanted: Vec<&str> = vec![
        "vm.unprivileged_userfaultfd = 0",
        "kernel.io_uring_disabled = 1",
    ];
    if util::sysctl_int("kernel.apparmor_restrict_unprivileged_userns").is_some() {
        wanted.push("kernel.apparmor_restrict_unprivileged_userns = 1");
    } else if util::sysctl_int("kernel.unprivileged_userns_clone").is_some() {
        wanted.push("kernel.unprivileged_userns_clone = 0");
    }

    let path = Path::new("/etc/sysctl.d/99-yata-hardening.conf");
    let existing = util::read_text(path).unwrap_or_default();
    let (content, added) = if existing.is_empty() {
        let mut fresh = String::from("# Yata Guard hardening configuration (EXP-1001)\n");
        for line in &wanted {
            fresh.push_str(line);
            fresh.push('\n');
        }
        let added = wanted.iter().map(|line| (*line).to_string()).collect();
        (fresh, added)
    } else {
        merge_lines(&existing, &wanted)
    };

    if !added.is_empty() {
        util::write_atomic(path, &content).map_err(|e| {
            format!(
                "Failed to write hardening config to {}: {e}",
                path.display()
            )
        })?;
    }

    let applied = util::run_ok("sysctl", &["--system"], Duration::from_secs(30));
    match applied {
        Some(_) => {
            if added.is_empty() {
                Ok("Kernel hardening sysctls were already configured; reapplied with `sysctl --system`.".into())
            } else {
                Ok(format!(
                    "Applied kernel hardening: added `{}` to /etc/sysctl.d/99-yata-hardening.conf and ran `sysctl --system`.",
                    added.join("`, `")
                ))
            }
        }
        None => Err("Wrote /etc/sysctl.d/99-yata-hardening.conf, but `sysctl --system` failed or timed out. Run it manually to apply the settings.".into()),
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
}
