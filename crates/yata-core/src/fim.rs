//! Persistent file-integrity monitoring (FIM) baselines.
//!
//! A baseline records size, mode, mtime and SHA-256 for regular files under
//! selected roots. Comparing a fresh capture against the saved baseline reports
//! added, modified and removed files. All operations are read-only with respect
//! to the monitored roots; only the FIM store directory is written.

use crate::threat::signatures::sha256_hex;
use crate::util::{self, write_atomic};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const BASELINE_FILE: &str = "baseline.json";
const AUDIT_FILE: &str = "audit.jsonl";
const DEFAULT_MAX_FILES: usize = 20_000;
const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Configuration for a baseline capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimConfig {
    pub roots: Vec<String>,
    pub exclude_dirs: Vec<String>,
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub follow_symlinks: bool,
}

impl Default for FimConfig {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            exclude_dirs: vec![
                ".git".to_string(),
                "node_modules".to_string(),
                "target".to_string(),
                ".cache".to_string(),
            ],
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            follow_symlinks: false,
        }
    }
}

impl FimConfig {
    /// Load configuration from `path`. A missing file yields the defaults so a
    /// first run works without pre-creating the config.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)
            .map_err(|e| format!("could not read FIM config {}: {e}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid FIM config JSON in {}: {e}", path.display()))
    }

    /// Persist configuration atomically.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let path = path.as_ref();
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| format!("could not serialize FIM config: {e}"))?;
        write_atomic(path, &text)
            .map_err(|e| format!("could not write FIM config {}: {e}", path.display()))
    }
}

/// One monitored regular file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimEntry {
    pub path: String,
    pub size: u64,
    pub mtime: i64,
    pub mode: u32,
    pub sha256: String,
}

/// A captured snapshot of all monitored files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimBaseline {
    pub created_at: String,
    pub roots: Vec<String>,
    pub entries: Vec<FimEntry>,
    #[serde(default)]
    pub truncated: bool,
}

/// Kind of drift detected between two captures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimChangeKind {
    Added,
    Modified,
    Removed,
}

impl FimChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FimChangeKind::Added => "added",
            FimChangeKind::Modified => "modified",
            FimChangeKind::Removed => "removed",
        }
    }
}

/// One difference between a saved baseline and a current capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimChange {
    pub kind: FimChangeKind,
    pub path: String,
    pub detail: String,
}

/// Added, modified and removed files, each sorted by path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimDiff {
    pub added: Vec<FimChange>,
    pub modified: Vec<FimChange>,
    pub removed: Vec<FimChange>,
}

impl FimDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.removed.is_empty()
    }

    pub fn total(&self) -> usize {
        self.added.len() + self.modified.len() + self.removed.len()
    }
}

/// Persistent FIM store rooted at `dir`.
#[derive(Clone, Debug)]
pub struct FimStore {
    dir: PathBuf,
}

impl FimStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn ensure_dir(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        Ok(())
    }

    pub fn baseline_path(&self) -> PathBuf {
        self.dir.join(BASELINE_FILE)
    }

    pub fn audit_path(&self) -> PathBuf {
        self.dir.join(AUDIT_FILE)
    }

    /// Associated form of [`capture`] for callers that already have a store.
    pub fn capture(config: &FimConfig) -> Result<FimBaseline, String> {
        build_baseline(config)
    }

    /// Write the baseline atomically and record the action in the audit log.
    pub fn save_baseline(&self, baseline: &FimBaseline) -> Result<String, String> {
        self.ensure_dir()
            .map_err(|e| format!("could not create FIM store {}: {e}", self.dir.display()))?;
        let path = self.baseline_path();
        let text = serde_json::to_string_pretty(baseline)
            .map_err(|e| format!("could not serialize FIM baseline: {e}"))?;
        write_atomic(&path, &text)
            .map_err(|e| format!("could not write FIM baseline {}: {e}", path.display()))?;
        let message = format!(
            "saved baseline: {} files, truncated={}",
            baseline.entries.len(),
            baseline.truncated
        );
        self.record_audit(&message)?;
        Ok(path.to_string_lossy().into_owned())
    }

    /// Load the saved baseline; a clear error is returned when none exists.
    pub fn load_baseline(&self) -> Result<FimBaseline, String> {
        let path = self.baseline_path();
        if !path.exists() {
            return Err(format!(
                "no FIM baseline found at {}; capture and save one first",
                path.display()
            ));
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("could not read FIM baseline {}: {e}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid FIM baseline JSON in {}: {e}", path.display()))
    }

    /// Compare a saved baseline against a current capture.
    pub fn compare(&self, baseline: &FimBaseline, current: &FimBaseline) -> FimDiff {
        let old: BTreeMap<&str, &FimEntry> = baseline
            .entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect();
        let new: BTreeMap<&str, &FimEntry> = current
            .entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect();

        let mut diff = FimDiff::default();

        for (path, cur) in &new {
            match old.get(path) {
                None => diff.added.push(FimChange {
                    kind: FimChangeKind::Added,
                    path: (*path).to_string(),
                    detail: format!("new file ({} bytes)", cur.size),
                }),
                Some(prev) => {
                    let detail = describe_changes(prev, cur);
                    if !detail.is_empty() {
                        diff.modified.push(FimChange {
                            kind: FimChangeKind::Modified,
                            path: (*path).to_string(),
                            detail,
                        });
                    }
                }
            }
        }

        for (path, prev) in &old {
            if !new.contains_key(path) {
                diff.removed.push(FimChange {
                    kind: FimChangeKind::Removed,
                    path: (*path).to_string(),
                    detail: format!("removed file ({} bytes)", prev.size),
                });
            }
        }

        diff
    }

    /// Capture the current state, compare with the saved baseline and audit the
    /// result. If `config.roots` is empty, the roots recorded in the baseline
    /// are used.
    pub fn scan(&self, config: &FimConfig) -> Result<FimDiff, String> {
        let baseline = self.load_baseline()?;
        let mut effective = config.clone();
        if effective.roots.is_empty() && !baseline.roots.is_empty() {
            effective.roots = baseline.roots.clone();
        }
        let current = capture(&effective)?;
        let diff = self.compare(&baseline, &current);
        let summary = format!(
            "detected {} changes: {} added, {} modified, {} removed{}",
            diff.total(),
            diff.added.len(),
            diff.modified.len(),
            diff.removed.len(),
            if current.truncated {
                " (capture truncated)"
            } else {
                ""
            }
        );
        self.record_audit(&summary)?;
        Ok(diff)
    }

    pub fn has_baseline(&self) -> bool {
        self.baseline_path().exists()
    }

    /// Append a timestamped line to `audit.jsonl`.
    pub fn record_audit(&self, message: &str) -> Result<(), String> {
        self.ensure_dir()
            .map_err(|e| format!("could not create FIM store {}: {e}", self.dir.display()))?;
        let path = self.audit_path();
        let line = format!(
            "{} {}\n",
            util::now_iso(),
            message.replace(['\n', '\r'], " ")
        );
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("could not open FIM audit log {}: {e}", path.display()))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("could not write FIM audit log {}: {e}", path.display()))?;
        file.flush()
            .map_err(|e| format!("could not flush FIM audit log {}: {e}", path.display()))?;
        Ok(())
    }
}

/// Capture all eligible regular files under `config.roots`.
pub fn capture(config: &FimConfig) -> Result<FimBaseline, String> {
    build_baseline(config)
}

fn build_baseline(config: &FimConfig) -> Result<FimBaseline, String> {
    let mut entries: Vec<FimEntry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut truncated = false;

    for root in &config.roots {
        let walker = WalkDir::new(root)
            .follow_links(config.follow_symlinks)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if is_excluded(entry.path(), &config.exclude_dirs) && entry.path().is_dir() {
                    return false;
                }
                true
            });

        for entry_result in walker {
            let Ok(entry) = entry_result else {
                continue;
            };
            let path = entry.path();
            if !config.follow_symlinks {
                let is_symlink = fs::symlink_metadata(path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                if is_symlink {
                    continue;
                }
            }
            let Ok(meta) = fs::metadata(path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > config.max_file_bytes {
                continue;
            }
            if entries.len() >= config.max_files {
                truncated = true;
                break;
            }
            let Some(sha256) = hash_file_bounded(path, config.max_file_bytes) else {
                continue;
            };
            let path_string = path.to_string_lossy().into_owned();
            if !seen.insert(path_string.clone()) {
                continue;
            }
            entries.push(FimEntry {
                path: path_string,
                size: meta.len(),
                mtime: meta.mtime(),
                mode: meta.mode(),
                sha256,
            });
        }
        if truncated {
            break;
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(FimBaseline {
        created_at: util::now_iso(),
        roots: config.roots.clone(),
        entries,
        truncated,
    })
}

fn is_excluded(path: &Path, excludes: &[String]) -> bool {
    excludes.iter().any(|raw| {
        let item = raw.trim();
        if item.is_empty() {
            return false;
        }
        let excluded = Path::new(item);
        if item.contains('/') || excluded.is_absolute() {
            path == excluded || path.starts_with(excluded) || path.ends_with(excluded)
        } else {
            path.file_name().and_then(|name| name.to_str()) == Some(item)
        }
    })
}

fn hash_file_bounded(path: &Path, max_file_bytes: u64) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let capacity = max_file_bytes.min(64 * 1024) as usize;
    let mut buf = Vec::with_capacity(capacity);
    file.take(max_file_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_file_bytes {
        return None;
    }
    Some(sha256_hex(&buf))
}

fn describe_changes(prev: &FimEntry, cur: &FimEntry) -> String {
    let mut parts: Vec<String> = Vec::new();
    if prev.size != cur.size {
        parts.push(format!("size {} -> {}", prev.size, cur.size));
    }
    if prev.mode != cur.mode {
        parts.push(format!(
            "mode {:04o} -> {:04o}",
            prev.mode & 0o7777,
            cur.mode & 0o7777
        ));
    }
    if prev.sha256 != cur.sha256 {
        parts.push(format!(
            "sha256 {} -> {}",
            short_hash(&prev.sha256),
            short_hash(&cur.sha256)
        ));
    }
    parts.join(", ")
}

fn short_hash(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("yata-fim-{label}-{}", std::process::id()));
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

    fn config_for(root: &Path) -> FimConfig {
        FimConfig {
            roots: vec![root.to_string_lossy().into_owned()],
            ..FimConfig::default()
        }
    }

    #[test]
    fn capture_and_compare_detects_add_modify_remove() {
        let tmp = TempDir::new("compare");
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let a = root.join("a.txt");
        let b = root.join("b.txt");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"beta").unwrap();

        let config = config_for(&root);
        let baseline = capture(&config).unwrap();
        assert_eq!(baseline.entries.len(), 2);
        assert!(!baseline.truncated);
        assert!(baseline.entries[0].path.ends_with("a.txt"));
        assert!(baseline.entries[1].path.ends_with("b.txt"));

        fs::write(&a, b"alpha-changed").unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(root.join("c.txt"), b"gamma").unwrap();
        fs::remove_file(&b).unwrap();

        let current = capture(&config).unwrap();
        let store = FimStore::new(tmp.path().join("store"));
        let diff = store.compare(&baseline, &current);

        assert_eq!(diff.added.len(), 1);
        assert!(diff.added[0].path.ends_with("c.txt"));
        assert_eq!(diff.added[0].kind.as_str(), "added");

        assert_eq!(diff.modified.len(), 1);
        assert!(diff.modified[0].path.ends_with("a.txt"));
        assert_eq!(diff.modified[0].kind, FimChangeKind::Modified);
        assert!(diff.modified[0].detail.contains("sha256"));
        assert!(diff.modified[0].detail.contains("mode"));
        assert!(diff.modified[0].detail.contains("size"));

        assert_eq!(diff.removed.len(), 1);
        assert!(diff.removed[0].path.ends_with("b.txt"));
        assert_eq!(diff.removed[0].kind, FimChangeKind::Removed);

        assert_eq!(diff.total(), 3);
        assert!(!diff.is_empty());
    }

    #[test]
    fn baseline_save_load_roundtrip() {
        let tmp = TempDir::new("roundtrip");
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("one.txt"), b"one").unwrap();

        let baseline = capture(&config_for(&root)).unwrap();
        let store = FimStore::new(tmp.path().join("store"));
        store.ensure_dir().unwrap();
        assert!(!store.has_baseline());

        let saved_path = store.save_baseline(&baseline).unwrap();
        assert!(saved_path.ends_with("baseline.json"));
        assert!(store.has_baseline());

        let loaded = store.load_baseline().unwrap();
        assert_eq!(loaded, baseline);

        let audit = fs::read_to_string(store.audit_path()).unwrap();
        assert!(audit.contains("saved baseline"));
    }

    #[test]
    fn missing_baseline_returns_clear_error() {
        let tmp = TempDir::new("missing");
        let store = FimStore::new(tmp.path().join("store"));
        let err = store.load_baseline().unwrap_err();
        assert!(err.contains("no FIM baseline"));
    }

    #[test]
    fn exclude_dirs_names_and_paths_are_respected() {
        let tmp = TempDir::new("exclude");
        let root = tmp.path().join("root");
        fs::create_dir_all(root.join("node_modules")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("custom_skip")).unwrap();
        fs::create_dir_all(root.join("keep_dir")).unwrap();
        fs::write(root.join("keep.txt"), b"keep").unwrap();
        fs::write(root.join("keep_dir").join("nested.txt"), b"nested").unwrap();
        fs::write(root.join("node_modules").join("drop.js"), b"drop").unwrap();
        fs::write(root.join(".git").join("config"), b"drop").unwrap();
        fs::write(root.join("custom_skip").join("secret.txt"), b"drop").unwrap();

        let custom = root.join("custom_skip").to_string_lossy().into_owned();
        let config = FimConfig {
            roots: vec![root.to_string_lossy().into_owned()],
            exclude_dirs: vec!["node_modules".to_string(), ".git".to_string(), custom],
            ..FimConfig::default()
        };

        let baseline = capture(&config).unwrap();
        let paths: Vec<&str> = baseline.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().any(|p| p.ends_with("keep.txt")));
        assert!(paths.iter().any(|p| p.ends_with("nested.txt")));
        assert!(!paths.iter().any(|p| p.contains("node_modules")));
        assert!(!paths.iter().any(|p| p.contains(".git")));
        assert!(!paths.iter().any(|p| p.contains("custom_skip")));
    }

    #[test]
    fn size_limit_and_file_cap_are_enforced() {
        let tmp = TempDir::new("limits");
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("small.txt"), b"1234").unwrap();
        fs::write(root.join("large.txt"), b"12345").unwrap();

        let size_config = FimConfig {
            roots: vec![root.to_string_lossy().into_owned()],
            max_file_bytes: 4,
            ..FimConfig::default()
        };
        let baseline = capture(&size_config).unwrap();
        assert_eq!(baseline.entries.len(), 1);
        assert!(baseline.entries[0].path.ends_with("small.txt"));

        fs::write(root.join("second.txt"), b"12").unwrap();
        let cap_config = FimConfig {
            roots: vec![root.to_string_lossy().into_owned()],
            max_file_bytes: 4,
            max_files: 1,
            ..FimConfig::default()
        };
        let capped = capture(&cap_config).unwrap();
        assert_eq!(capped.entries.len(), 1);
        assert!(capped.truncated);
    }

    #[test]
    fn scan_records_audit_summary() {
        let tmp = TempDir::new("scan");
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("monitored.conf");
        fs::write(&file, b"v1").unwrap();

        let config = config_for(&root);
        let store = FimStore::new(tmp.path().join("store"));
        store
            .save_baseline(&FimStore::capture(&config).unwrap())
            .unwrap();

        fs::write(&file, b"v2").unwrap();
        let diff = store.scan(&config).unwrap();
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.total(), 1);

        let audit = fs::read_to_string(store.audit_path()).unwrap();
        assert!(audit.contains("detected 1 changes: 0 added, 1 modified, 0 removed"));
    }

    #[test]
    fn config_save_load_defaults_and_roundtrip() {
        let tmp = TempDir::new("config");
        let path = tmp.path().join("fim.json");
        let missing = FimConfig::load(&path).unwrap();
        assert_eq!(missing, FimConfig::default());
        assert_eq!(FimConfig::default().max_files, 20_000);
        assert_eq!(FimConfig::default().max_file_bytes, 4 * 1024 * 1024);
        assert!(!FimConfig::default().follow_symlinks);

        let config = FimConfig {
            roots: vec!["/etc".to_string()],
            exclude_dirs: vec!["cache".to_string()],
            max_files: 10,
            max_file_bytes: 1024,
            follow_symlinks: true,
        };
        config.save(&path).unwrap();
        let loaded = FimConfig::load(&path).unwrap();
        assert_eq!(loaded, config);
    }
}
