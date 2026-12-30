//! Plain data types shared by the scan engine, CLI and GUI.

use serde::{Deserialize, Serialize};

/// Outcome of a single check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Info,
    Warning,
    Fail,
    Skipped,
    Error,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "Pass",
            Status::Info => "Info",
            Status::Warning => "Review",
            Status::Fail => "Risk",
            Status::Skipped => "Skipped",
            Status::Error => "Error",
        }
    }

    /// Higher is worse; used to aggregate sub-findings.
    pub fn rank(self) -> u8 {
        match self {
            Status::Pass => 0,
            Status::Info => 1,
            Status::Skipped => 2,
            Status::Warning => 3,
            Status::Error => 4,
            Status::Fail => 5,
        }
    }

    pub fn worst(self, other: Status) -> Status {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    pub fn counts_toward_score(self) -> bool {
        matches!(self, Status::Pass | Status::Warning | Status::Fail)
    }
}

/// How much a finding matters if it goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Info => "Info",
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Severity::Critical => 10,
            Severity::High => 6,
            Severity::Medium => 3,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
}

/// Security domains shown in the sidebar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    System,
    Access,
    Updates,
    Persistence,
    Network,
    Integrity,
    Diagnostics,
    Malware,
    Devices,
    Exposure,
}

impl Category {
    /// Display order used by the CLI, GUI sidebar and generated docs. The new
    /// threat-focused domains come first so they are visible on launch.
    pub const ALL: [Category; 10] = [
        Category::Malware,
        Category::Exposure,
        Category::System,
        Category::Access,
        Category::Updates,
        Category::Persistence,
        Category::Network,
        Category::Devices,
        Category::Integrity,
        Category::Diagnostics,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::System => "System",
            Category::Access => "Access",
            Category::Updates => "Updates",
            Category::Persistence => "Persistence",
            Category::Network => "Network",
            Category::Integrity => "Integrity",
            Category::Diagnostics => "Diagnostics",
            Category::Malware => "Malware",
            Category::Devices => "Devices",
            Category::Exposure => "Exposure",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Category::System => "Kernel, boot and low-level protections",
            Category::Access => "Accounts, firewall and authentication",
            Category::Updates => "Patching, signatures and time",
            Category::Persistence => "Autostart, cron and suspicious processes",
            Category::Network => "Listening services and name resolution",
            Category::Integrity => "File permissions, corruption and tamper indicators",
            Category::Diagnostics => "Health, storage and failed services",
            Category::Malware => "Malware, bloatware and active threat indicators",
            Category::Devices => "USB devices, removable media and udev rules",
            Category::Exposure => "Exploit-prone settings and attack surface",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Category::System => "SYS",
            Category::Access => "ACC",
            Category::Updates => "UPD",
            Category::Persistence => "PST",
            Category::Network => "NET",
            Category::Integrity => "INT",
            Category::Diagnostics => "DIA",
            Category::Malware => "MAL",
            Category::Devices => "USB",
            Category::Exposure => "EXP",
        }
    }
}

/// Privilege level a check needs. Checks that need root are skipped gracefully.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privilege {
    User,
    Root,
}

/// Static description of a check. Kept separate from the implementation so the
/// UI can list checks before they run.
#[derive(Clone, Debug, Serialize)]
pub struct CheckMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub privilege: Privilege,
    /// Plain-language reason a home user should care.
    pub why: &'static str,
    /// What to do about it, in the imperative.
    pub remediation: &'static str,
    pub references: &'static [&'static str],
    pub tags: &'static [&'static str],
}

/// One piece of evidence inside a check.
#[derive(Clone, Debug, Serialize)]
pub struct Detail {
    pub label: String,
    pub value: String,
    pub status: Status,
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl Detail {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            status: Status::Info,
            note: None,
            path: None,
        }
    }

    pub fn with_status(mut self, status: Status) -> Self {
        self.status = status;
        self
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }
}

/// Result of running a check.
#[derive(Clone, Debug, Serialize)]
pub struct CheckOutcome {
    pub status: Status,
    pub summary: String,
    pub details: Vec<Detail>,
    pub remediation: Option<String>,
}

impl CheckOutcome {
    fn base(status: Status, summary: impl Into<String>) -> Self {
        Self {
            status,
            summary: summary.into(),
            details: Vec::new(),
            remediation: None,
        }
    }

    pub fn pass(summary: impl Into<String>) -> Self {
        Self::base(Status::Pass, summary)
    }
    pub fn info(summary: impl Into<String>) -> Self {
        Self::base(Status::Info, summary)
    }
    pub fn warning(summary: impl Into<String>) -> Self {
        Self::base(Status::Warning, summary)
    }
    pub fn fail(summary: impl Into<String>) -> Self {
        Self::base(Status::Fail, summary)
    }
    pub fn skipped(summary: impl Into<String>) -> Self {
        Self::base(Status::Skipped, summary)
    }
    pub fn error(summary: impl Into<String>) -> Self {
        Self::base(Status::Error, summary)
    }

    pub fn with(mut self, detail: Detail) -> Self {
        self.details.push(detail);
        self
    }

    pub fn with_details(mut self, details: impl IntoIterator<Item = Detail>) -> Self {
        self.details.extend(details);
        self
    }

    pub fn with_remediation(mut self, text: impl Into<String>) -> Self {
        self.remediation = Some(text.into());
        self
    }
}

/// A check that has been run.
#[derive(Clone, Debug, Serialize)]
pub struct CheckReport {
    pub meta: &'static CheckMeta,
    pub outcome: CheckOutcome,
    pub duration_ms: u64,
}

/// Letter grade for a score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
    None,
}

impl Grade {
    pub fn from_score(score: u8, scored_checks: usize) -> Self {
        if scored_checks == 0 {
            return Grade::None;
        }
        match score {
            90..=100 => Grade::A,
            80..=89 => Grade::B,
            70..=79 => Grade::C,
            60..=69 => Grade::D,
            _ => Grade::F,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::F => "F",
            Grade::None => "-",
        }
    }

    pub fn verdict(self) -> &'static str {
        match self {
            Grade::A => "Strong",
            Grade::B => "Good",
            Grade::C => "Fair",
            Grade::D => "Weak",
            Grade::F => "At risk",
            Grade::None => "No data",
        }
    }
}

/// Counts used by the summary cards.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Counts {
    pub pass: usize,
    pub info: usize,
    pub warning: usize,
    pub fail: usize,
    pub skipped: usize,
    pub error: usize,
    pub critical_failures: usize,
}

impl Counts {
    pub fn total(&self) -> usize {
        self.pass + self.info + self.warning + self.fail + self.skipped + self.error
    }
}

/// Score for one category.
#[derive(Clone, Debug, Serialize)]
pub struct CategoryScore {
    pub category: Category,
    pub score: u8,
    pub grade: Grade,
    pub counts: Counts,
}

/// Roll-up of a whole scan.
#[derive(Clone, Debug, Serialize)]
pub struct Summary {
    pub score: u8,
    pub grade: Grade,
    pub verdict: &'static str,
    pub counts: Counts,
    pub categories: Vec<CategoryScore>,
    pub scored_checks: usize,
    pub duration_ms: u64,
    pub elevated: bool,
}

impl Summary {
    pub fn compute(checks: &[CheckReport], duration_ms: u64, elevated: bool) -> Self {
        let mut counts = Counts::default();
        let mut total_weight = 0u32;
        let mut earned = 0u32;

        for report in checks {
            let status = report.outcome.status;
            match status {
                Status::Pass => counts.pass += 1,
                Status::Info => counts.info += 1,
                Status::Warning => counts.warning += 1,
                Status::Fail => {
                    counts.fail += 1;
                    if report.meta.severity == Severity::Critical {
                        counts.critical_failures += 1;
                    }
                }
                Status::Skipped => counts.skipped += 1,
                Status::Error => counts.error += 1,
            }
            if !status.counts_toward_score() {
                continue;
            }
            let weight = report.meta.severity.weight();
            if weight == 0 {
                continue;
            }
            total_weight += weight;
            earned += match status {
                Status::Pass => weight,
                Status::Warning => (weight as f32 * 0.45).round() as u32,
                _ => 0,
            };
        }

        let scored_checks = checks
            .iter()
            .filter(|r| r.outcome.status.counts_toward_score() && r.meta.severity.weight() > 0)
            .count();
        let score = if total_weight == 0 {
            100
        } else {
            ((earned as f32 / total_weight as f32) * 100.0).round() as u8
        };
        let grade = Grade::from_score(score, scored_checks);

        let mut categories = Vec::with_capacity(Category::ALL.len());
        for category in Category::ALL {
            let in_category: Vec<&CheckReport> = checks
                .iter()
                .filter(|r| r.meta.category == category)
                .collect();
            if in_category.is_empty() {
                continue;
            }
            let mut cat_counts = Counts::default();
            let mut cat_total = 0u32;
            let mut cat_earned = 0u32;
            for report in &in_category {
                let status = report.outcome.status;
                match status {
                    Status::Pass => cat_counts.pass += 1,
                    Status::Info => cat_counts.info += 1,
                    Status::Warning => cat_counts.warning += 1,
                    Status::Fail => cat_counts.fail += 1,
                    Status::Skipped => cat_counts.skipped += 1,
                    Status::Error => cat_counts.error += 1,
                }
                if !status.counts_toward_score() {
                    continue;
                }
                let weight = report.meta.severity.weight();
                if weight == 0 {
                    continue;
                }
                cat_total += weight;
                cat_earned += match status {
                    Status::Pass => weight,
                    Status::Warning => (weight as f32 * 0.45).round() as u32,
                    _ => 0,
                };
            }
            let cat_scored = in_category
                .iter()
                .filter(|r| r.outcome.status.counts_toward_score() && r.meta.severity.weight() > 0)
                .count();
            let cat_score = if cat_total == 0 {
                100
            } else {
                ((cat_earned as f32 / cat_total as f32) * 100.0).round() as u8
            };
            categories.push(CategoryScore {
                category,
                score: cat_score,
                grade: Grade::from_score(cat_score, cat_scored),
                counts: cat_counts,
            });
        }

        Self {
            score,
            grade,
            verdict: grade.verdict(),
            counts,
            categories,
            scored_checks,
            duration_ms,
            elevated,
        }
    }
}

/// Complete scan output; also the JSON report schema.
#[derive(Clone, Debug, Serialize)]
pub struct ScanReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub generated_at: String,
    pub host: crate::context::HostInfo,
    pub summary: Summary,
    pub checks: Vec<CheckReport>,
}

impl ScanReport {
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    }

    pub fn critical_findings(&self) -> impl Iterator<Item = &CheckReport> {
        self.checks
            .iter()
            .filter(|r| r.outcome.status == Status::Fail && r.meta.severity == Severity::Critical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grade_thresholds() {
        assert_eq!(Grade::from_score(95, 3), Grade::A);
        assert_eq!(Grade::from_score(80, 3), Grade::B);
        assert_eq!(Grade::from_score(70, 3), Grade::C);
        assert_eq!(Grade::from_score(60, 3), Grade::D);
        assert_eq!(Grade::from_score(59, 3), Grade::F);
        assert_eq!(Grade::from_score(100, 0), Grade::None);
    }

    #[test]
    fn worst_status() {
        assert_eq!(Status::Pass.worst(Status::Fail), Status::Fail);
        assert_eq!(Status::Error.worst(Status::Warning), Status::Error);
        assert_eq!(Status::Warning.worst(Status::Pass), Status::Warning);
    }
}
