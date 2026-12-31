//! Offline CIS-style compliance mapping and posture summaries.
//!
//! Controls are mapped to existing Yata Guard check IDs and evaluated from a
//! completed [`ScanReport`]. Status is derived only from checks that actually
//! ran; controls with no matching check are reported as `not-assessed` instead
//! of assuming a pass.

use crate::model::{CheckReport, ScanReport, Status};
use crate::util::{self, write_atomic};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const PROFILE: &str = "Yata Guard Linux Baseline";

/// One mapped compliance control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceControl {
    pub id: String,
    pub title: String,
    pub description: String,
    pub check_ids: Vec<String>,
    /// `pass`, `fail`, `review` or `not-assessed`.
    pub status: String,
    pub evidence: String,
}

/// Overall posture summary for one scan report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub generated_at: String,
    pub host: String,
    pub profile: String,
    pub score: u8,
    pub passed: usize,
    pub failed: usize,
    pub review: usize,
    pub not_assessed: usize,
    pub controls: Vec<ComplianceControl>,
}

struct ControlDef {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    check_ids: &'static [&'static str],
}

const CONTROLS: &[ControlDef] = &[
    ControlDef {
        id: "CIS-1.1",
        title: "Filesystem hardening",
        description: "Unsafe filesystem features and world-writable system paths are restricted.",
        check_ids: &["SYS-103", "INT-602"],
    },
    ControlDef {
        id: "CIS-1.2",
        title: "SUID and SGID binaries",
        description: "Privilege-escalation binaries are inventoried and reviewed.",
        check_ids: &["INT-601"],
    },
    ControlDef {
        id: "CIS-1.3",
        title: "Mandatory access control",
        description: "AppArmor or SELinux confinement is available and enforcing.",
        check_ids: &["SYS-104"],
    },
    ControlDef {
        id: "CIS-1.4",
        title: "Secure Boot and firmware trust",
        description: "Boot chain integrity and firmware trust signals are checked.",
        check_ids: &["SYS-105"],
    },
    ControlDef {
        id: "CIS-2.1",
        title: "Host firewall",
        description: "A host firewall is enabled with an inbound default-deny policy.",
        check_ids: &["ACC-201"],
    },
    ControlDef {
        id: "CIS-2.2",
        title: "Listening network services",
        description: "Only expected network services are listening on local interfaces.",
        check_ids: &["NET-501"],
    },
    ControlDef {
        id: "CIS-2.3",
        title: "Hosts and DNS integrity",
        description: "Hosts file, proxy settings and DNS resolver configuration are trustworthy.",
        check_ids: &["NET-502", "NET-503"],
    },
    ControlDef {
        id: "CIS-2.4",
        title: "Remote desktop services",
        description: "Remote desktop listeners are absent or hardened.",
        check_ids: &["NET-505"],
    },
    ControlDef {
        id: "CIS-2.5",
        title: "Container runtime exposure",
        description: "Container runtimes are not exposed through unsafe network or socket paths.",
        check_ids: &["NET-504"],
    },
    ControlDef {
        id: "CIS-3.1",
        title: "Kernel memory protections",
        description: "Address-space, pointer and kernel memory protections are active.",
        check_ids: &["SYS-101"],
    },
    ControlDef {
        id: "CIS-3.2",
        title: "Network stack hardening",
        description: "Kernel network stack hardening sysctls are set.",
        check_ids: &["SYS-102"],
    },
    ControlDef {
        id: "CIS-3.3",
        title: "Kernel module trust",
        description: "Kernel taint and module loading trust signals are reviewed.",
        check_ids: &["SYS-106"],
    },
    ControlDef {
        id: "CIS-4.1",
        title: "SSH server configuration",
        description: "SSH root login, password authentication and daemon settings are hardened.",
        check_ids: &["ACC-202"],
    },
    ControlDef {
        id: "CIS-4.2",
        title: "Authentication file permissions",
        description: "Account databases and SSH key material have safe permissions.",
        check_ids: &["ACC-204", "INT-603"],
    },
    ControlDef {
        id: "CIS-4.3",
        title: "Account integrity",
        description: "Accounts with empty passwords, duplicate UIDs or odd shells are reviewed.",
        check_ids: &["ACC-203"],
    },
    ControlDef {
        id: "CIS-4.4",
        title: "Sudo policy",
        description: "Sudoers rules avoid broad passwordless privilege escalation.",
        check_ids: &["ACC-205"],
    },
    ControlDef {
        id: "CIS-4.5",
        title: "Password and login defaults",
        description: "Password aging, lockout and login defaults are set.",
        check_ids: &["ACC-206"],
    },
    ControlDef {
        id: "CIS-5.1",
        title: "Automatic security updates",
        description: "Automatic security update installation is configured.",
        check_ids: &["UPD-301"],
    },
    ControlDef {
        id: "CIS-5.2",
        title: "Pending security updates",
        description: "No pending package updates or reboot-required state remain.",
        check_ids: &["UPD-302"],
    },
    ControlDef {
        id: "CIS-5.3",
        title: "Operating system support window",
        description: "The installed OS release is still within vendor support.",
        check_ids: &["UPD-303"],
    },
    ControlDef {
        id: "CIS-5.4",
        title: "Package source trust",
        description: "Configured package repositories and signing keys are trusted.",
        check_ids: &["UPD-305"],
    },
    ControlDef {
        id: "CIS-5.5",
        title: "Clock synchronization",
        description: "System time is synchronized for accurate logs and certificates.",
        check_ids: &["UPD-306"],
    },
    ControlDef {
        id: "CIS-6.1",
        title: "Desktop autostart persistence",
        description: "Desktop autostart entries are expected and reviewed.",
        check_ids: &["PST-401"],
    },
    ControlDef {
        id: "CIS-6.2",
        title: "Cron and systemd timer persistence",
        description: "Scheduled jobs and timers contain no suspicious entries.",
        check_ids: &["PST-402"],
    },
    ControlDef {
        id: "CIS-6.3",
        title: "Shell startup tampering",
        description: "Shell startup files are free of tampering indicators.",
        check_ids: &["PST-403"],
    },
    ControlDef {
        id: "CIS-6.4",
        title: "System service integrity",
        description: "System service units and drop-ins are not suspiciously modified.",
        check_ids: &["PST-406"],
    },
    ControlDef {
        id: "CIS-6.5",
        title: "Dynamic linker hijack protection",
        description: "Dynamic linker preload and path overrides are clean.",
        check_ids: &["PST-405"],
    },
    ControlDef {
        id: "CIS-7.1",
        title: "System logging health",
        description: "Local logging services are active and healthy.",
        check_ids: &["DIA-705"],
    },
    ControlDef {
        id: "CIS-7.2",
        title: "Failed authentication monitoring",
        description: "Failed authentication attempts are visible to the operator.",
        check_ids: &["DIA-704"],
    },
    ControlDef {
        id: "CIS-7.3",
        title: "Remote log forwarding",
        description: "Audit logs are forwarded to a remote protected log host.",
        check_ids: &[],
    },
    ControlDef {
        id: "CIS-8.1",
        title: "Malware process indicators",
        description: "Processes are free of miner, trojan and backdoor indicators.",
        check_ids: &["MAL-802", "MAL-803"],
    },
    ControlDef {
        id: "CIS-8.2",
        title: "Threat signature and behavior scan",
        description: "Files and behavior match no known threat signatures.",
        check_ids: &["MAL-807"],
    },
    ControlDef {
        id: "CIS-8.3",
        title: "Hidden executables and scripts",
        description: "Hidden executables and suspicious scripts are absent or reviewed.",
        check_ids: &["MAL-801"],
    },
    ControlDef {
        id: "CIS-8.4",
        title: "Ransomware artifacts",
        description: "No ransomware notes or mass-encryption artifacts are present.",
        check_ids: &["MAL-805"],
    },
    ControlDef {
        id: "CIS-8.5",
        title: "Browser security and hardening",
        description: "Browser configuration and extensions are hardened.",
        check_ids: &["MAL-804"],
    },
    ControlDef {
        id: "CIS-8.6",
        title: "Rootkit artifact locations",
        description: "Common rootkit artifact paths are clean.",
        check_ids: &["INT-604"],
    },
    ControlDef {
        id: "CIS-9.1",
        title: "USB device inspection",
        description: "Connected USB devices do not exhibit suspicious descriptors.",
        check_ids: &["USB-902"],
    },
    ControlDef {
        id: "CIS-9.2",
        title: "Removable storage and mount options",
        description: "Removable media mount options reduce code-execution risk.",
        check_ids: &["USB-903"],
    },
    ControlDef {
        id: "CIS-9.3",
        title: "udev rule integrity",
        description: "udev rules contain no suspicious command execution.",
        check_ids: &["USB-904"],
    },
    ControlDef {
        id: "CIS-10.1",
        title: "Kernel attack-surface switches",
        description: "Exploit-prone kernel interfaces are disabled or restricted.",
        check_ids: &["EXP-1001"],
    },
    ControlDef {
        id: "CIS-10.2",
        title: "Polkit authorization rules",
        description: "Polkit rules do not grant unsafe unauthenticated privileges.",
        check_ids: &["EXP-1002"],
    },
    ControlDef {
        id: "CIS-10.3",
        title: "Sensitive configuration permissions",
        description: "Sensitive system configuration files are not writable by unprivileged users.",
        check_ids: &["EXP-1003"],
    },
    ControlDef {
        id: "CIS-11.1",
        title: "File execution and drive health",
        description: "Temporary-directory executables and filesystem error signals are reviewed.",
        check_ids: &["INT-605", "INT-607"],
    },
    ControlDef {
        id: "CIS-11.2",
        title: "Failed system services",
        description: "No system services are in a failed state.",
        check_ids: &["DIA-703"],
    },
    ControlDef {
        id: "CIS-12.1",
        title: "Endpoint encryption at rest",
        description: "System and user data volumes are protected with full-disk encryption.",
        check_ids: &[],
    },
];

/// Evaluate mapped controls from an existing scan report.
pub fn evaluate(report: &ScanReport) -> ComplianceReport {
    let by_id: BTreeMap<&str, &CheckReport> = report
        .checks
        .iter()
        .map(|check| (check.meta.id, check))
        .collect();

    let mut controls = Vec::with_capacity(CONTROLS.len());
    for def in CONTROLS {
        let present: Vec<&CheckReport> = def
            .check_ids
            .iter()
            .filter_map(|id| by_id.get(*id).copied())
            .collect();

        let (status, evidence) = if present.is_empty() {
            (
                "not-assessed".to_string(),
                "No local check mapped".to_string(),
            )
        } else {
            let has_fail = present
                .iter()
                .any(|check| check.outcome.status == Status::Fail);
            let has_review = present
                .iter()
                .any(|check| matches!(check.outcome.status, Status::Warning | Status::Error));
            let has_skipped = present
                .iter()
                .any(|check| check.outcome.status == Status::Skipped);
            let all_pass_or_info = present
                .iter()
                .all(|check| matches!(check.outcome.status, Status::Pass | Status::Info));

            let status = if has_fail {
                "fail"
            } else if has_review {
                "review"
            } else if has_skipped {
                "not-assessed"
            } else if all_pass_or_info {
                "pass"
            } else {
                "not-assessed"
            };

            let evidence = present
                .iter()
                .map(|check| {
                    format!(
                        "{}: {} — {}",
                        check.meta.id,
                        status_key(check.outcome.status),
                        shorten(&check.outcome.summary, 120)
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");

            (status.to_string(), evidence)
        };

        controls.push(ComplianceControl {
            id: def.id.to_string(),
            title: def.title.to_string(),
            description: def.description.to_string(),
            check_ids: def.check_ids.iter().map(|id| (*id).to_string()).collect(),
            status,
            evidence,
        });
    }

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut review = 0usize;
    let mut not_assessed = 0usize;
    for control in &controls {
        match control.status.as_str() {
            "pass" => passed += 1,
            "fail" => failed += 1,
            "review" => review += 1,
            _ => not_assessed += 1,
        }
    }

    let assessed = passed + failed + review;
    let score = if assessed == 0 {
        0
    } else {
        (((passed as f64 / assessed as f64) * 100.0).round() as u8).min(100)
    };

    ComplianceReport {
        generated_at: util::now_iso(),
        host: report.host.hostname.clone(),
        profile: PROFILE.to_string(),
        score,
        passed,
        failed,
        review,
        not_assessed,
        controls,
    }
}

fn status_key(status: Status) -> &'static str {
    match status {
        Status::Pass => "pass",
        Status::Info => "info",
        Status::Warning => "warning",
        Status::Fail => "fail",
        Status::Skipped => "skipped",
        Status::Error => "error",
    }
}

fn shorten(text: &str, max_chars: usize) -> String {
    let cleaned: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    let take = max_chars.saturating_sub(3);
    let mut out: String = cleaned.chars().take(take).collect();
    out.push_str("...");
    out
}

impl ComplianceReport {
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    }

    /// Printable plain-text summary and control table (no ANSI escapes).
    pub fn to_text(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "Yata Guard Compliance Report");
        let _ = writeln!(out, "Profile: {}", self.profile);
        let _ = writeln!(out, "Host: {}", self.host);
        let _ = writeln!(out, "Generated: {}", self.generated_at);
        let _ = writeln!(
            out,
            "Score: {}% (pass {}, fail {}, review {}, not-assessed {})",
            self.score, self.passed, self.failed, self.review, self.not_assessed
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "Control            Status              Title");
        let _ = writeln!(out, "{:-<10} {:-<13} {:-<30}", "", "", "");
        for control in &self.controls {
            let _ = writeln!(
                out,
                "{:<10} {:<13} {}",
                control.id, control.status, control.title
            );
            let _ = writeln!(out, "  Evidence: {}", control.evidence);
        }
        out
    }

    /// Write the report as JSON or plain text using an atomic replace.
    pub fn export_to_file(&self, path: &Path, json: bool) -> Result<(), String> {
        let mut contents = if json {
            self.to_json_pretty()
        } else {
            self.to_text()
        };
        if !contents.ends_with('\n') {
            contents.push('\n');
        }
        write_atomic(path, &contents).map_err(|e| {
            format!(
                "could not write compliance report to {}: {e}",
                path.display()
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::HostInfo;
    use crate::model::{
        Category, CheckMeta, CheckOutcome, Counts, Grade, Privilege, Severity, Summary,
    };
    use std::fs;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("yata-compliance-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn host() -> HostInfo {
        HostInfo {
            hostname: "test-host".to_string(),
            os_name: "Test Linux".to_string(),
            os_id: "test".to_string(),
            os_version: "1".to_string(),
            os_like: "debian".to_string(),
            family: "debian".to_string(),
            kernel: "test".to_string(),
            arch: "x86_64".to_string(),
            desktop: "none".to_string(),
            init: "systemd".to_string(),
            package_manager: "apt".to_string(),
            uptime_secs: 0,
            is_wsl: false,
            cpu_model: "test".to_string(),
            cpu_threads: 1,
            mem_total_kb: 1024,
        }
    }

    fn check(id: &'static str, status: Status, summary: &str) -> CheckReport {
        let meta: &'static CheckMeta = Box::leak(Box::new(CheckMeta {
            id,
            title: "Test check",
            category: Category::System,
            severity: Severity::High,
            privilege: Privilege::User,
            why: "test",
            remediation: "test",
            references: &[],
            tags: &[],
        }));
        CheckReport {
            meta,
            outcome: CheckOutcome {
                status,
                summary: summary.to_string(),
                details: Vec::new(),
                remediation: None,
            },
            duration_ms: 0,
        }
    }

    fn report(checks: Vec<CheckReport>) -> ScanReport {
        ScanReport {
            tool: "yata-guard",
            version: "test",
            generated_at: "1970-01-01T00:00:00Z".to_string(),
            host: host(),
            summary: Summary {
                score: 0,
                grade: Grade::None,
                verdict: "test",
                counts: Counts::default(),
                categories: Vec::new(),
                scored_checks: 0,
                duration_ms: 0,
                elevated: false,
            },
            checks,
        }
    }

    fn find<'a>(result: &'a ComplianceReport, id: &str) -> &'a ComplianceControl {
        result
            .controls
            .iter()
            .find(|control| control.id == id)
            .unwrap()
    }

    #[test]
    fn aggregates_statuses_and_score() {
        let report = report(vec![
            check("NET-501", Status::Pass, "only expected listeners"),
            check("ACC-201", Status::Warning, "firewall is disabled"),
            check("SYS-103", Status::Fail, "world-writable path found"),
            check("INT-602", Status::Pass, "no world-writable files"),
            check("MAL-804", Status::Skipped, "no browser profiles found"),
            check("MAL-802", Status::Pass, "no miner processes"),
            check("MAL-803", Status::Skipped, "permission denied"),
        ]);

        let result = evaluate(&report);
        assert_eq!(result.host, "test-host");
        assert_eq!(result.profile, PROFILE);

        assert_eq!(find(&result, "CIS-2.1").status, "review");
        assert_eq!(find(&result, "CIS-2.2").status, "pass");
        assert!(find(&result, "CIS-2.2").evidence.contains("NET-501: pass"));
        assert_eq!(find(&result, "CIS-1.1").status, "fail");
        assert!(find(&result, "CIS-1.1").evidence.contains("SYS-103: fail"));
        assert!(find(&result, "CIS-1.1").evidence.contains("INT-602: pass"));
        assert_eq!(find(&result, "CIS-8.5").status, "not-assessed");
        assert_eq!(find(&result, "CIS-8.1").status, "not-assessed");
        assert_eq!(find(&result, "CIS-7.3").status, "not-assessed");
        assert_eq!(find(&result, "CIS-7.3").evidence, "No local check mapped");

        let expected_passed = result
            .controls
            .iter()
            .filter(|control| control.status == "pass")
            .count();
        let expected_failed = result
            .controls
            .iter()
            .filter(|control| control.status == "fail")
            .count();
        let expected_review = result
            .controls
            .iter()
            .filter(|control| control.status == "review")
            .count();
        let expected_not_assessed = result
            .controls
            .iter()
            .filter(|control| control.status == "not-assessed")
            .count();
        assert_eq!(result.passed, expected_passed);
        assert_eq!(result.failed, expected_failed);
        assert_eq!(result.review, expected_review);
        assert_eq!(result.not_assessed, expected_not_assessed);
        assert_eq!(
            result.passed + result.failed + result.review + result.not_assessed,
            result.controls.len()
        );
        let assessed = result.passed + result.failed + result.review;
        let expected_score = ((result.passed as f64 / assessed as f64) * 100.0).round() as u8;
        assert_eq!(result.score, expected_score);
    }

    #[test]
    fn fail_and_review_precedence() {
        let report = report(vec![
            check("SYS-103", Status::Warning, "one warning"),
            check("INT-602", Status::Fail, "one failure"),
            check("NET-502", Status::Pass, "hosts file clean"),
            check("NET-503", Status::Error, "resolver check errored"),
            check("ACC-205", Status::Info, "informational only"),
        ]);
        let result = evaluate(&report);
        assert_eq!(find(&result, "CIS-1.1").status, "fail");
        assert_eq!(find(&result, "CIS-2.3").status, "review");
        assert_eq!(find(&result, "CIS-4.4").status, "pass");
    }

    #[test]
    fn empty_report_is_honestly_not_assessed() {
        let result = evaluate(&report(Vec::new()));
        assert_eq!(result.score, 0);
        assert_eq!(result.passed, 0);
        assert_eq!(result.failed, 0);
        assert_eq!(result.review, 0);
        assert_eq!(result.not_assessed, result.controls.len());
        assert!(!result.controls.is_empty());
        assert!(result
            .controls
            .iter()
            .all(|control| control.status == "not-assessed"));
        assert!(result
            .controls
            .iter()
            .all(|control| control.evidence == "No local check mapped"));
    }

    #[test]
    fn text_json_and_export() {
        let report = report(vec![
            check("NET-501", Status::Pass, "only expected listeners"),
            check("ACC-201", Status::Fail, "firewall is disabled"),
        ]);
        let result = evaluate(&report);

        let text = result.to_text();
        assert!(text.contains("Yata Guard Compliance Report"));
        assert!(text.contains("CIS-2.1"));
        assert!(text.contains("not-assessed"));
        assert!(!text.contains('\u{1b}'));

        let json = result.to_json_pretty();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["profile"], PROFILE);
        assert_eq!(
            parsed["controls"].as_array().unwrap().len(),
            result.controls.len()
        );

        let tmp = TempDir::new("export");
        let json_path = tmp.path().join("compliance.json");
        let text_path = tmp.path().join("compliance.txt");
        result.export_to_file(&json_path, true).unwrap();
        result.export_to_file(&text_path, false).unwrap();
        let written_json = fs::read_to_string(&json_path).unwrap();
        let written_text = fs::read_to_string(&text_path).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&written_json).is_ok());
        assert!(written_text.contains("Yata Guard Compliance Report"));
        assert!(written_text.contains("CIS-2.2"));
    }
}
