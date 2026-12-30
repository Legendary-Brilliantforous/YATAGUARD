//! Local CVE/advisory database.
//!
//! The dataset is generated at build time from Canonical's Ubuntu OVAL CVE
//! feed by `scripts/build-cve-dataset.py` and embedded in the binary. A
//! user-supplied local file at
//! `$XDG_DATA_HOME/yata-guard/cve/dataset.json` (falling back to
//! `$HOME/.local/share/yata-guard/cve/dataset.json`) overrides the embedded
//! snapshot. The application never fetches CVE data at runtime and only
//! lists advisories that apply to installed packages on this machine.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

/// Snapshot generated from the Ubuntu OVAL CVE feed, embedded at build time.
pub const EMBEDDED_DATASET: &str = include_str!("../../../data/cve-dataset.json");

/// One generated advisory dataset.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CveDataset {
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub oval_timestamp: String,
    #[serde(default)]
    pub generated_at: String,
    #[serde(default)]
    pub advisories: Vec<CveAdvisory>,
}

/// A single CVE record from the advisory feed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CveAdvisory {
    pub id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub public_date: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub usns: Vec<String>,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub packages: Vec<CvePackage>,
}

/// One package affected by an advisory, with its version condition.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CvePackage {
    pub name: String,
    /// `fixed` (a fixed version exists) or `needs_fix` (Ubuntu triage pending).
    #[serde(default)]
    pub status: String,
    /// Version comparison operation, e.g. `less than`.
    #[serde(default)]
    pub op: String,
    /// Fixed/boundary version for `op`; empty when no fixed version exists.
    #[serde(default)]
    pub version: String,
}

impl CvePackage {
    /// Whether the advisory applies to `installed_version`.
    ///
    /// Entries with a version condition apply while the installed version
    /// satisfies it; entries without one apply by presence for untriaged
    /// (`needs_fix` / `affected`) advisories.
    pub fn applies_to(&self, installed_version: &str) -> bool {
        if self.op.is_empty() || self.version.is_empty() {
            return self.status == "needs_fix" || self.status == "affected";
        }
        let cmp = compare_versions(installed_version, &self.version);
        match self.op.as_str() {
            "less than" => cmp == Ordering::Less,
            "less than or equal" => cmp != Ordering::Greater,
            "equals" => cmp == Ordering::Equal,
            "greater than or equal" => cmp != Ordering::Less,
            "greater than" => cmp == Ordering::Greater,
            _ => false,
        }
    }

    /// Whether a fixed version is published for this entry.
    pub fn has_fixed_version(&self) -> bool {
        !self.version.is_empty()
    }
}

/// A CVE applicable to an installed package on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CveFinding {
    pub id: String,
    pub severity: String,
    pub public_date: String,
    pub description: String,
    pub url: String,
    pub usns: Vec<String>,
    pub package: String,
    pub installed_version: String,
    /// Published fixed version; empty when Ubuntu has not published one.
    pub fixed_version: String,
    /// `fixed` (update available) or `needs_fix` (no fixed version yet).
    pub status: String,
}

impl CveFinding {
    pub fn has_fixed_version(&self) -> bool {
        !self.fixed_version.is_empty()
    }

    pub fn severity_rank(&self) -> u8 {
        severity_rank(&self.severity)
    }
}

pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "Critical" => 0,
        "High" => 1,
        "Medium" => 2,
        "Low" => 3,
        "Negligible" => 4,
        _ => 5,
    }
}

/// Detect OS codename and version ID from `/etc/os-release`.
pub fn detect_os_release() -> (String, String) {
    let text = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut codename = String::new();
    let mut version_id = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("UBUNTU_CODENAME=") {
            codename = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_CODENAME=") {
            if codename.is_empty() {
                codename = v.trim_matches('"').to_string();
            }
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version_id = v.trim_matches('"').to_string();
        }
    }
    (codename, version_id)
}

/// Potential override paths per device/release in `$XDG_DATA_HOME/yata-guard/cve/`:
/// checks release-specific dataset files first (e.g. `dataset-noble.json`, `dataset-25.04.json`),
/// falling back to `dataset.json`.
pub fn override_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let Some(base) = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
        })
    else {
        return paths;
    };
    let cve_dir = base.join("yata-guard").join("cve");
    let (codename, version_id) = detect_os_release();
    if !codename.is_empty() {
        paths.push(cve_dir.join(format!("dataset-{codename}.json")));
    }
    if !version_id.is_empty() {
        paths.push(cve_dir.join(format!("dataset-{version_id}.json")));
    }
    paths.push(cve_dir.join("dataset.json"));
    paths
}

pub fn parse_dataset(text: &str) -> Result<CveDataset, String> {
    serde_json::from_str(text).map_err(|e| format!("invalid CVE dataset JSON: {e}"))
}

/// Parse the dataset embedded at build time.
pub fn embedded_dataset() -> Result<CveDataset, String> {
    parse_dataset(EMBEDDED_DATASET)
}

/// Load the local CVE dataset: checks release-specific user overrides per device first,
/// falling back to the default override and the embedded snapshot. Never touches network.
pub fn load_dataset() -> Result<CveDataset, String> {
    for path in override_paths() {
        if path.is_file() {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("could not read {}: {e}", path.display()))?;
            return parse_dataset(&text);
        }
    }
    embedded_dataset()
}

/// Read installed packages and versions from `/var/lib/dpkg/status`.
/// Entries are included only when their status is `install ok installed`.
pub fn installed_packages() -> HashMap<String, String> {
    installed_packages_from("/var/lib/dpkg/status")
}

fn installed_packages_from(path: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return map;
    };
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut status: Option<String> = None;
    let mut flush =
        |name: &mut Option<String>, version: &mut Option<String>, status: &mut Option<String>| {
            if let (Some(n), Some(v), Some(s)) = (name.take(), version.take(), status.take()) {
                if s == "install ok installed" {
                    map.insert(n, v);
                }
            } else {
                name.take();
                version.take();
                status.take();
            }
        };
    for line in text.lines() {
        if line.is_empty() {
            flush(&mut name, &mut version, &mut status);
            continue;
        }
        if let Some(rest) = line.strip_prefix("Package:") {
            flush(&mut name, &mut version, &mut status);
            name = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Version:") {
            version = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Status:") {
            status = Some(rest.trim().to_string());
        }
    }
    flush(&mut name, &mut version, &mut status);
    map
}

/// All advisories that apply to the installed packages, sorted by severity,
/// CVE id and package name.
pub fn applicable_findings(
    dataset: &CveDataset,
    installed: &HashMap<String, String>,
) -> Vec<CveFinding> {
    let mut findings = Vec::new();
    for advisory in &dataset.advisories {
        for package in &advisory.packages {
            let Some(installed_version) = installed.get(&package.name) else {
                continue;
            };
            if !package.applies_to(installed_version) {
                continue;
            }
            findings.push(CveFinding {
                id: advisory.id.clone(),
                severity: if advisory.severity.is_empty() {
                    "Untriaged".to_string()
                } else {
                    advisory.severity.clone()
                },
                public_date: advisory.public_date.clone(),
                description: advisory.description.clone(),
                url: advisory.url.clone(),
                usns: advisory.usns.clone(),
                package: package.name.clone(),
                installed_version: installed_version.clone(),
                fixed_version: if package.has_fixed_version() {
                    package.version.clone()
                } else {
                    String::new()
                },
                status: package.status.clone(),
            });
        }
    }
    findings.sort_by(|a, b| {
        a.severity_rank()
            .cmp(&b.severity_rank())
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.package.cmp(&b.package))
    });
    findings
}

// ---------------------------------------------------------------------------
// Debian package version comparison (Debian Policy 5.6.12)
// ---------------------------------------------------------------------------

fn order(c: u8) -> i32 {
    match c {
        b'~' => -1,
        b'0'..=b'9' => 0,
        b'A'..=b'Z' | b'a'..=b'z' => c as i32,
        _ => c as i32 + 256,
    }
}

fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0i32;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = if i < a.len() && !a[i].is_ascii_digit() {
                order(a[i])
            } else {
                0
            };
            let bc = if j < b.len() && !b[j].is_ascii_digit() {
                order(b[j])
            } else {
                0
            };
            if ac != bc {
                return if ac < bc {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            i += 1;
            j += 1;
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return if first_diff < 0 {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
    }
    Ordering::Equal
}

fn split_version(v: &str) -> (u64, &str, &str) {
    let (epoch, rest) = match v.find(':') {
        Some(i) if i > 0 && v[..i].chars().all(|c| c.is_ascii_digit()) => {
            (v[..i].parse::<u64>().unwrap_or(0), &v[i + 1..])
        }
        _ => (0, v),
    };
    let (version, revision) = match rest.rfind('-') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    (epoch, version, revision)
}

/// Compare two Debian package versions using the dpkg algorithm.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (ea, va, ra) = split_version(a);
    let (eb, vb, rb) = split_version(b);
    ea.cmp(&eb)
        .then_with(|| verrevcmp(va.as_bytes(), vb.as_bytes()))
        .then_with(|| verrevcmp(ra.as_bytes(), rb.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_version_order_matches_dpkg() {
        assert_eq!(compare_versions("1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0", "1.0-1"), Ordering::Less);
        assert_eq!(
            compare_versions("2.47-1", "2.47-1ubuntu0.24.04.1"),
            Ordering::Less
        );
        assert_eq!(compare_versions("1:1.0", "2.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0+dfsg", "1.0.1"), Ordering::Less);
        assert_eq!(
            compare_versions(
                "8u512-b09~us1-0ubuntu1~24.04.1",
                "8u512-b09~us1-0ubuntu1~24.04.2"
            ),
            Ordering::Less
        );
        assert_eq!(
            compare_versions(
                "10.0.113-10.0.13-0ubuntu1~24.04.1",
                "10.0.113-10.0.13-0ubuntu1~24.04.2"
            ),
            Ordering::Less
        );
    }

    #[test]
    fn package_condition_is_evaluated() {
        let fixed = CvePackage {
            name: "foo".into(),
            status: "fixed".into(),
            op: "less than".into(),
            version: "2.0-1".into(),
        };
        assert!(fixed.applies_to("1.0-1"));
        assert!(!fixed.applies_to("2.0-1"));
        assert!(!fixed.applies_to("2.1-1"));
        let triage = CvePackage {
            name: "bar".into(),
            status: "needs_fix".into(),
            op: String::new(),
            version: String::new(),
        };
        assert!(triage.applies_to("1.0"));
        assert!(!triage.has_fixed_version());
    }

    #[test]
    fn embedded_dataset_parses_and_has_provenance() {
        let db = embedded_dataset().expect("embedded CVE dataset must parse");
        assert_eq!(db.schema, 1);
        assert!(!db.source.is_empty());
        assert!(!db.release.is_empty());
        assert!(!db.generated_at.is_empty());
        assert!(!db.advisories.is_empty());
        for adv in db.advisories.iter().take(50) {
            assert!(
                adv.id.starts_with("CVE-"),
                "unexpected advisory id: {}",
                adv.id
            );
            assert!(!adv.packages.is_empty());
        }
    }

    #[test]
    fn applicable_findings_filters_by_installed_version() {
        let db = CveDataset {
            schema: 1,
            source: "test".into(),
            release: "test".into(),
            oval_timestamp: String::new(),
            generated_at: String::new(),
            advisories: vec![
                CveAdvisory {
                    id: "CVE-2099-0001".into(),
                    severity: "High".into(),
                    public_date: "2099-01-01T00:00:00Z".into(),
                    description: "fixed update available".into(),
                    usns: vec!["USN-1-1".into()],
                    url: "https://example.invalid/CVE-2099-0001".into(),
                    packages: vec![CvePackage {
                        name: "libfoo".into(),
                        status: "fixed".into(),
                        op: "less than".into(),
                        version: "2.0-1".into(),
                    }],
                },
                CveAdvisory {
                    id: "CVE-2099-0002".into(),
                    severity: "Medium".into(),
                    public_date: String::new(),
                    description: String::new(),
                    usns: vec![],
                    url: String::new(),
                    packages: vec![CvePackage {
                        name: "libbar".into(),
                        status: "needs_fix".into(),
                        op: String::new(),
                        version: String::new(),
                    }],
                },
            ],
        };
        let mut installed = HashMap::new();
        installed.insert("libfoo".to_string(), "1.5-1".to_string());
        installed.insert("libbar".to_string(), "1.0".to_string());
        let findings = applicable_findings(&db, &installed);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "CVE-2099-0001");
        assert!(findings[0].has_fixed_version());
        assert_eq!(findings[0].fixed_version, "2.0-1");
        assert_eq!(findings[1].id, "CVE-2099-0002");
        assert!(!findings[1].has_fixed_version());
        // Upgrading libfoo past the fixed version removes the first finding.
        installed.insert("libfoo".to_string(), "2.0-1".to_string());
        let findings = applicable_findings(&db, &installed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "CVE-2099-0002");
    }
}
