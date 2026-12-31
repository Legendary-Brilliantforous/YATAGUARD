//! Real-time protection helpers shared by the privileged service and front ends.
//!
//! Single-file scanning reuses the native malware content engine and returns a
//! simple decision verdict. A small bounded cache keyed by path, size, mtime and
//! inode keeps repeated fanotify/process checks cheap.

use crate::model::Severity;
use crate::threat::{self, ThreatHit};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Maximum cached file scan results before the cache is cleared.
pub const SCAN_CACHE_MAX: usize = 2048;

/// Result of scanning a single file for real-time protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionScan {
    pub hits: Vec<ThreatHit>,
    pub verdict: ScanVerdict,
}

/// Action suggested by a single-file protection scan.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    Allow,
    Prompt,
    Block,
}

impl ScanVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanVerdict::Allow => "allow",
            ScanVerdict::Prompt => "prompt",
            ScanVerdict::Block => "block",
        }
    }
}

/// Scan one file and derive an allow/prompt/block verdict.
///
/// Critical and High findings block execution automatically; lower-severity
/// findings prompt the operator. Read errors or unreadable/non-regular files
/// produce no hits and therefore allow, so a transient error cannot brick the
/// system.
pub fn scan_single_file(path: &Path) -> ProtectionScan {
    let hits = threat::scan_file_for_protection(path);
    let verdict = if hits.is_empty() {
        ScanVerdict::Allow
    } else if hits
        .iter()
        .any(|h| matches!(h.severity, Severity::Critical | Severity::High))
    {
        ScanVerdict::Block
    } else {
        ScanVerdict::Prompt
    };
    ProtectionScan { hits, verdict }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    path: PathBuf,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    inode: u64,
}

/// Bounded metadata-keyed cache of protection scans.
#[derive(Clone, Debug, Default)]
pub struct ScanCache {
    entries: HashMap<CacheKey, ProtectionScan>,
}

impl ScanCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Scan `path`, reusing a cached result when size, mtime and inode match.
    pub fn scan_cached(&mut self, path: &Path) -> ProtectionScan {
        let Ok(meta) = fs::metadata(path) else {
            return scan_single_file(path);
        };
        let key = CacheKey {
            path: path.to_path_buf(),
            size: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            inode: meta.ino(),
        };
        if let Some(scan) = self.entries.get(&key) {
            return scan.clone();
        }
        let scan = scan_single_file(path);
        if self.entries.len() >= SCAN_CACHE_MAX {
            self.entries.clear();
        }
        self.entries.insert(key, scan.clone());
        scan
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "yata-realtime-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn eicar_file_is_blocked() {
        let dir = temp_dir("eicar");
        let path = dir.join("eicar.txt");
        fs::write(&path, threat::signatures::EICAR_SIG).unwrap();
        let scan = scan_single_file(&path);
        assert_eq!(scan.verdict, ScanVerdict::Block);
        assert!(scan.hits.iter().any(|h| h.rule == "eicar-test"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn benign_text_file_is_allowed() {
        let dir = temp_dir("benign");
        let path = dir.join("notes.txt");
        fs::write(&path, b"hello from a harmless text file\n").unwrap();
        let scan = scan_single_file(&path);
        assert_eq!(scan.verdict, ScanVerdict::Allow);
        assert!(scan.hits.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_cache_reuses_entry_and_invalidates_on_change() {
        let dir = temp_dir("cache");
        let path = dir.join("notes.txt");
        fs::write(&path, b"benign text\n").unwrap();
        let mut cache = ScanCache::new();
        let first = cache.scan_cached(&path);
        assert_eq!(first.verdict, ScanVerdict::Allow);
        assert_eq!(cache.len(), 1);
        let second = cache.scan_cached(&path);
        assert_eq!(first, second);
        assert_eq!(cache.len(), 1);

        fs::write(&path, threat::signatures::EICAR_SIG).unwrap();
        let third = cache.scan_cached(&path);
        assert_eq!(third.verdict, ScanVerdict::Block);
        assert_eq!(cache.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
