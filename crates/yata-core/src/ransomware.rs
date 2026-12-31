//! Ransomware protection and recovery helpers.
//!
//! This module provides canary files in common user directories, a bounded
//! write-burst detector, and an append-only backup store with checksum
//! verification and explicit restore semantics. Nothing here deletes user
//! originals; backups are kept alongside the originals until pruned.

use crate::threat::signatures::sha256_hex;
use crate::util::{now_iso, write_atomic};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

/// Harmless baseline content for every canary file.
pub const CANARY_CONTENT: &str = "Yata Guard ransomware canary file.\n\
This file is intentionally harmless. Do not modify or delete it.\n";

/// Maximum number of distinct paths included in a burst status sample.
const MAX_SAMPLE_PATHS: usize = 5;

/// User-configurable ransomware protection settings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RansomwarePolicy {
    /// Directories watched for canaries and periodic snapshots. Leading `~`
    /// entries are expanded by [`RansomwarePolicy::expand_dirs`].
    pub protected_dirs: Vec<String>,
    /// Filenames used for canary files inside each protected directory.
    pub canary_names: Vec<String>,
    /// Maximum size of a single file copied into the backup store.
    pub max_backup_bytes_per_file: u64,
    /// Maximum number of backup entries retained; oldest are pruned first.
    pub max_backup_files: usize,
    /// Number of writes within the window that trips the burst detector.
    pub write_burst_threshold: usize,
    /// Sliding window length for the write-burst detector.
    pub write_burst_window_secs: u64,
}

impl Default for RansomwarePolicy {
    fn default() -> Self {
        // Only derive default protected directories when HOME is set. If it is
        // unset we leave the list empty rather than guessing a home path.
        let protected_dirs = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(|home| {
                let home = PathBuf::from(home);
                ["Documents", "Pictures", "Desktop", "Downloads"]
                    .iter()
                    .map(|name| home.join(name).to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            protected_dirs,
            canary_names: vec![
                ".yata-canary-document.txt".to_string(),
                ".yata-canary-photo.jpg".to_string(),
                ".yata-canary-sheet.csv".to_string(),
            ],
            max_backup_bytes_per_file: 8 * 1024 * 1024,
            max_backup_files: 2000,
            write_burst_threshold: 25,
            write_burst_window_secs: 10,
        }
    }
}

impl RansomwarePolicy {
    /// Resolve protected directories, expanding `~` and `~/...` using `$HOME`.
    /// Duplicates are removed while preserving order. Tilde entries cannot be
    /// expanded without HOME and are skipped.
    pub fn expand_dirs(&self) -> Vec<PathBuf> {
        let home = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for raw in &self.protected_dirs {
            if raw.is_empty() {
                continue;
            }
            let expanded = if raw == "~" {
                home.clone()
            } else if let Some(rest) = raw.strip_prefix("~/") {
                home.as_ref().map(|home| home.join(rest))
            } else {
                Some(PathBuf::from(raw))
            };
            if let Some(path) = expanded {
                if !path.as_os_str().is_empty() && seen.insert(path.clone()) {
                    out.push(path);
                }
            }
        }
        out
    }

    /// Load a policy from JSON. A missing file returns the default policy.
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)
            .map_err(|e| format!("could not read ransomware policy {}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("invalid ransomware policy JSON: {e}"))
    }

    /// Save the policy atomically.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| format!("could not serialize ransomware policy: {e}"))?;
        write_atomic(path, &text)
            .map_err(|e| format!("could not write ransomware policy {}: {e}", path.display()))
    }
}

/// One recorded canary file and its baseline checksum.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanaryFile {
    pub path: String,
    pub created_at: String,
    pub checksum: String,
}

/// Result of checking canaries against the recorded manifest and baseline.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanaryStatus {
    pub ok: bool,
    pub missing: Vec<String>,
    pub modified: Vec<String>,
    pub checked: usize,
}

/// One backup copy recorded in `backups.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupEntry {
    pub id: String,
    pub original_path: String,
    pub backup_path: String,
    pub size: u64,
    pub checksum: String,
    pub created_at: String,
    pub reason: String,
}

/// Snapshot returned by [`BurstTracker::record`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BurstStatus {
    pub count: usize,
    pub window_secs: u64,
    pub triggered: bool,
    pub sample_paths: Vec<String>,
}

/// Sliding-window write burst tracker. Thread safety is the caller's concern.
#[derive(Clone, Debug)]
pub struct BurstTracker {
    threshold: usize,
    window_secs: u64,
    events: VecDeque<(i64, String)>,
}

impl BurstTracker {
    pub fn new(threshold: usize, window_secs: u64) -> Self {
        Self {
            threshold: threshold.max(1),
            window_secs,
            events: VecDeque::new(),
        }
    }

    /// Record a write at `now_epoch` and evaluate the window. Events at or
    /// before `now_epoch - window_secs` are expired before counting.
    pub fn record(&mut self, now_epoch: i64, path: &str) -> BurstStatus {
        let window = self.window_secs.min(i64::MAX as u64) as i64;
        let cutoff = now_epoch.saturating_sub(window);
        while let Some((ts, _)) = self.events.front() {
            if *ts <= cutoff {
                self.events.pop_front();
            } else {
                break;
            }
        }
        self.events.push_back((now_epoch, path.to_string()));
        let count = self.events.len();
        let mut sample_paths = Vec::new();
        for (_, event_path) in &self.events {
            if !sample_paths.contains(event_path) {
                sample_paths.push(event_path.clone());
                if sample_paths.len() >= MAX_SAMPLE_PATHS {
                    break;
                }
            }
        }
        BurstStatus {
            count,
            window_secs: self.window_secs,
            triggered: count >= self.threshold,
            sample_paths,
        }
    }

    /// Clear all tracked events.
    pub fn reset(&mut self) {
        self.events.clear();
    }
}

/// Returns true when `contents` equals the harmless baseline canary content.
pub fn verify_canary_content(contents: &[u8]) -> bool {
    contents == CANARY_CONTENT.as_bytes()
}

/// Filesystem-backed canary and backup store rooted at `dir`.
#[derive(Debug)]
pub struct RansomwareStore {
    dir: PathBuf,
}

impl RansomwareStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Create the store directory if needed.
    pub fn ensure_dir(&self) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|e| {
            format!(
                "could not create ransomware store directory {}: {e}",
                self.dir.display()
            )
        })
    }

    fn canaries_path(&self) -> PathBuf {
        self.dir.join("canaries.json")
    }

    fn backups_path(&self) -> PathBuf {
        self.dir.join("backups.json")
    }

    fn files_dir(&self) -> PathBuf {
        self.dir.join("files")
    }

    fn load_canaries(&self) -> Result<Vec<CanaryFile>, String> {
        let path = self.canaries_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("could not read canary manifest: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("invalid canary manifest JSON: {e}"))
    }

    fn save_canaries(&self, canaries: &[CanaryFile]) -> Result<(), String> {
        let text = serde_json::to_string_pretty(canaries)
            .map_err(|e| format!("could not serialize canary manifest: {e}"))?;
        write_atomic(&self.canaries_path(), &text)
            .map_err(|e| format!("could not write canary manifest: {e}"))
    }

    fn load_backups(&self) -> Result<Vec<BackupEntry>, String> {
        let path = self.backups_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("could not read backup manifest: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("invalid backup manifest JSON: {e}"))
    }

    fn save_backups(&self, entries: &[BackupEntry]) -> Result<(), String> {
        let text = serde_json::to_string_pretty(entries)
            .map_err(|e| format!("could not serialize backup manifest: {e}"))?;
        write_atomic(&self.backups_path(), &text)
            .map_err(|e| format!("could not write backup manifest: {e}"))
    }

    /// Create canary files in existing protected directories and record them
    /// in `canaries.json`. Existing canary files are never overwritten; their
    /// current checksum is recorded if they were not already in the manifest.
    /// Non-existent protected directories are skipped; if none exist this
    /// returns an empty list without error.
    pub fn create_canaries(&self, policy: &RansomwarePolicy) -> Result<Vec<CanaryFile>, String> {
        self.ensure_dir()?;
        let mut manifest = self.load_canaries()?;
        let mut changed = false;
        let mut result = Vec::new();

        for dir in policy.expand_dirs() {
            let meta = match fs::symlink_metadata(&dir) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !meta.is_dir() {
                continue;
            }
            for name in &policy.canary_names {
                if name.is_empty() || name.contains('/') {
                    continue;
                }
                let path = dir.join(name);
                let path_string = path.to_string_lossy().into_owned();
                let existing_index = manifest.iter().position(|entry| entry.path == path_string);

                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.file_type().is_file() => {
                        if let Some(index) = existing_index {
                            result.push(manifest[index].clone());
                        } else {
                            let bytes = fs::read(&path).map_err(|e| {
                                format!("could not read existing canary {}: {e}", path.display())
                            })?;
                            let entry = CanaryFile {
                                path: path_string,
                                created_at: now_iso(),
                                checksum: sha256_hex(&bytes),
                            };
                            manifest.push(entry.clone());
                            result.push(entry);
                            changed = true;
                        }
                    }
                    Ok(_) => {
                        // Never overwrite a directory, symlink or other non-regular
                        // path that happens to use a canary name.
                        if let Some(index) = existing_index {
                            result.push(manifest[index].clone());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let created = create_canary_new(&path)?;
                        if created {
                            let entry = if let Some(index) = existing_index {
                                manifest[index].clone()
                            } else {
                                let entry = CanaryFile {
                                    path: path_string,
                                    created_at: now_iso(),
                                    checksum: sha256_hex(CANARY_CONTENT.as_bytes()),
                                };
                                manifest.push(entry.clone());
                                changed = true;
                                entry
                            };
                            result.push(entry);
                        } else if let Some(index) = existing_index {
                            result.push(manifest[index].clone());
                        }
                    }
                    Err(e) => {
                        return Err(format!(
                            "could not inspect canary path {}: {e}",
                            path.display()
                        ));
                    }
                }
            }
        }

        if changed || !self.canaries_path().exists() {
            self.save_canaries(&manifest)?;
        }
        Ok(result)
    }

    /// Check recorded canaries and any canary-named files in protected
    /// directories. An empty protected-directory list or a state with no
    /// canaries ever created reports `ok = true` and `checked = 0`.
    pub fn check_canaries(&self, policy: &RansomwarePolicy) -> CanaryStatus {
        let dirs = policy.expand_dirs();
        if dirs.is_empty() {
            return CanaryStatus {
                ok: true,
                missing: Vec::new(),
                modified: Vec::new(),
                checked: 0,
            };
        }

        let manifest = self.load_canaries().unwrap_or_default();
        let mut missing = Vec::new();
        let mut modified = Vec::new();
        let mut checked = 0usize;
        let mut seen = HashSet::new();

        for entry in &manifest {
            if !seen.insert(entry.path.clone()) {
                continue;
            }
            checked += 1;
            match fs::symlink_metadata(&entry.path) {
                Ok(meta) if meta.file_type().is_file() => match fs::read(&entry.path) {
                    Ok(bytes) => {
                        if sha256_hex(&bytes) != entry.checksum {
                            modified.push(entry.path.clone());
                        }
                    }
                    Err(_) => modified.push(entry.path.clone()),
                },
                Ok(_) => modified.push(entry.path.clone()),
                Err(_) => missing.push(entry.path.clone()),
            }
        }

        for dir in &dirs {
            let meta = match fs::symlink_metadata(dir) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !meta.is_dir() {
                continue;
            }
            for name in &policy.canary_names {
                if name.is_empty() || name.contains('/') {
                    continue;
                }
                let path = dir.join(name);
                let path_string = path.to_string_lossy().into_owned();
                if seen.contains(&path_string) {
                    continue;
                }
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.file_type().is_file() => {
                        seen.insert(path_string.clone());
                        checked += 1;
                        match fs::read(&path) {
                            Ok(bytes) => {
                                if !verify_canary_content(&bytes) {
                                    modified.push(path_string);
                                }
                            }
                            Err(_) => modified.push(path_string),
                        }
                    }
                    Ok(_) => {
                        seen.insert(path_string.clone());
                        checked += 1;
                        modified.push(path_string);
                    }
                    Err(_) => {
                        if !manifest.is_empty() {
                            seen.insert(path_string.clone());
                            checked += 1;
                            missing.push(path_string);
                        }
                    }
                }
            }
        }

        let ok = missing.is_empty() && modified.is_empty();
        CanaryStatus {
            ok,
            missing,
            modified,
            checked,
        }
    }

    /// Back up one regular file into the store. Originals are never modified.
    pub fn backup_file(
        &self,
        path: &Path,
        reason: &str,
        max_bytes: u64,
        max_files: usize,
    ) -> Result<BackupEntry, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("not a regular file: {}", path.display()));
        }
        if meta.len() > max_bytes {
            return Err(format!(
                "file exceeds backup size limit ({} > {max_bytes} bytes): {}",
                meta.len(),
                path.display()
            ));
        }
        let bytes = read_bounded(path, max_bytes)?.ok_or_else(|| {
            format!(
                "file exceeds backup size limit ({max_bytes} bytes): {}",
                path.display()
            )
        })?;
        let checksum = sha256_hex(&bytes);
        self.ensure_dir()?;
        let mut entries = self.load_backups()?;
        let entry = self.store_bytes(path, &bytes, checksum, reason, &mut entries)?;
        self.prune_entries(&mut entries, max_files);
        self.save_backups(&entries)?;
        Ok(entry)
    }

    /// Walk the given directories and back up eligible regular files, bounded
    /// by the policy limits. Symlinks and oversized files are skipped. Files
    /// already present in the manifest with the same original path and
    /// checksum are skipped for incremental snapshots.
    pub fn backup_tree(
        &self,
        dirs: &[PathBuf],
        policy: &RansomwarePolicy,
        reason: &str,
    ) -> Result<Vec<BackupEntry>, String> {
        self.ensure_dir()?;
        let mut entries = self.load_backups()?;
        let max_bytes = policy.max_backup_bytes_per_file;
        let max_files = policy.max_backup_files;
        if max_files == 0 {
            return Ok(Vec::new());
        }
        let walk_cap = max_files.saturating_mul(20).clamp(1, 200_000);
        let mut walked = 0usize;
        let mut created = Vec::new();

        'outer: for dir in dirs {
            let meta = match fs::symlink_metadata(dir) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !meta.is_dir() {
                continue;
            }
            for entry_result in WalkDir::new(dir).follow_links(false).into_iter() {
                if walked >= walk_cap || created.len() >= max_files {
                    break 'outer;
                }
                let entry = match entry_result {
                    Ok(entry) => entry,
                    Err(_) => continue,
                };
                walked += 1;
                let file_type = entry.file_type();
                if file_type.is_symlink() || !file_type.is_file() {
                    continue;
                }
                let path = entry.path();
                if path.starts_with(&self.dir) {
                    continue;
                }
                let size = match entry.metadata() {
                    Ok(meta) => meta.len(),
                    Err(_) => continue,
                };
                if size > max_bytes {
                    continue;
                }
                let bytes = match read_bounded(path, max_bytes) {
                    Ok(Some(bytes)) => bytes,
                    _ => continue,
                };
                let checksum = sha256_hex(&bytes);
                let path_string = path.to_string_lossy().into_owned();
                let already_backed_up = entries.iter().any(|item| {
                    item.original_path == path_string
                        && item.checksum == checksum
                        && Path::new(&item.backup_path).is_file()
                });
                if already_backed_up {
                    continue;
                }
                let entry = self.store_bytes(path, &bytes, checksum, reason, &mut entries)?;
                created.push(entry);
                if created.len() >= max_files {
                    break 'outer;
                }
            }
        }

        if !created.is_empty() {
            self.prune_entries(&mut entries, max_files);
            self.save_backups(&entries)?;
        }
        Ok(created)
    }

    /// List all retained backup entries, oldest first.
    pub fn list_backups(&self) -> Result<Vec<BackupEntry>, String> {
        self.load_backups()
    }

    /// Remove the oldest backup entries and their stored files until at most
    /// `max_files` remain. Returns the number of entries removed.
    pub fn prune(&self, max_files: usize) -> Result<usize, String> {
        let mut entries = self.load_backups()?;
        let removed = self.prune_entries(&mut entries, max_files);
        if removed > 0 {
            self.save_backups(&entries)?;
        }
        Ok(removed)
    }

    fn prune_entries(&self, entries: &mut Vec<BackupEntry>, max_files: usize) -> usize {
        let mut removed = 0;
        while entries.len() > max_files {
            let old = entries.remove(0);
            let _ = fs::remove_file(&old.backup_path);
            removed += 1;
        }
        removed
    }

    fn unique_backup_id(
        &self,
        original: &Path,
        checksum: &str,
        extension: &str,
        entries: &[BackupEntry],
    ) -> String {
        let base = format!(
            "{}:{}:{}",
            original.to_string_lossy(),
            checksum,
            unique_nonce()
        );
        let mut salt = 0u32;
        loop {
            let material = if salt == 0 {
                base.clone()
            } else {
                format!("{base}:{salt}")
            };
            let digest = sha256_hex(material.as_bytes());
            let id = format!("b-{}", &digest[..16]);
            let candidate = self.files_dir().join(format!("{id}{extension}"));
            if !entries.iter().any(|entry| entry.id == id) && !candidate.exists() {
                return id;
            }
            salt = salt.wrapping_add(1);
        }
    }

    fn write_backup_bytes(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        let parent = path
            .parent()
            .ok_or_else(|| format!("backup path has no parent: {}", path.display()))?;
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "could not create backup files directory {}: {e}",
                parent.display()
            )
        })?;
        let tmp = parent.join(format!(
            ".backup-{}-{}.tmp",
            std::process::id(),
            unique_nonce()
        ));
        if let Err(e) = fs::write(&tmp, bytes) {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "could not write backup copy {}: {e}",
                path.display()
            ));
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "could not finalize backup copy {}: {e}",
                path.display()
            ));
        }
        Ok(())
    }

    fn store_bytes(
        &self,
        original: &Path,
        bytes: &[u8],
        checksum: String,
        reason: &str,
        entries: &mut Vec<BackupEntry>,
    ) -> Result<BackupEntry, String> {
        fs::create_dir_all(self.files_dir()).map_err(|e| {
            format!(
                "could not create backup files directory {}: {e}",
                self.files_dir().display()
            )
        })?;
        let extension = extension_suffix(original);
        let id = self.unique_backup_id(original, &checksum, &extension, entries);
        let backup_path = self.files_dir().join(format!("{id}{extension}"));
        self.write_backup_bytes(&backup_path, bytes)?;
        let entry = BackupEntry {
            id,
            original_path: original.to_string_lossy().into_owned(),
            backup_path: backup_path.to_string_lossy().into_owned(),
            size: bytes.len() as u64,
            checksum,
            created_at: now_iso(),
            reason: reason.to_string(),
        };
        entries.push(entry.clone());
        Ok(entry)
    }

    /// Restore a backup to its original path. Refuses when the original exists
    /// with different content; if it already matches, returns its path without
    /// rewriting. The stored backup copy is verified and retained.
    pub fn restore_backup(&self, id: &str) -> Result<String, String> {
        let entries = self.load_backups()?;
        let entry = entries
            .iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| format!("unknown backup id: {id}"))?;
        self.restore_entry(entry)
    }

    fn restore_entry(&self, entry: &BackupEntry) -> Result<String, String> {
        let backup = Path::new(&entry.backup_path);
        let meta = fs::symlink_metadata(backup).map_err(|e| {
            format!(
                "backup copy missing for {} ({}): {e}",
                entry.id,
                backup.display()
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "backup copy is not a regular file: {}",
                backup.display()
            ));
        }
        let bytes = fs::read(backup)
            .map_err(|e| format!("could not read backup copy {}: {e}", backup.display()))?;
        let actual = sha256_hex(&bytes);
        if actual != entry.checksum {
            return Err(format!(
                "backup checksum mismatch for {}: expected {}, got {actual}",
                entry.id, entry.checksum
            ));
        }

        let original = Path::new(&entry.original_path);
        match fs::symlink_metadata(original) {
            Ok(meta) => {
                if meta.file_type().is_file() {
                    let existing = fs::read(original).map_err(|e| {
                        format!("could not read existing {}: {e}", original.display())
                    })?;
                    if sha256_hex(&existing) == entry.checksum {
                        self.record_audit(&format!(
                            "restore skipped (already present) {} ({})",
                            entry.original_path, entry.id
                        ));
                        return Ok(entry.original_path.clone());
                    }
                }
                return Err(format!(
                    "refusing to overwrite existing path {}; explicit conflict handling required",
                    entry.original_path
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("could not inspect {}: {e}", entry.original_path));
            }
        }

        if let Some(parent) = original.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "could not create restore directory {}: {e}",
                        parent.display()
                    )
                })?;
            }
        }
        let file_name = original
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("restored");
        let tmp = original.with_file_name(format!(
            ".{file_name}.yata-restore-{}-{}.tmp",
            std::process::id(),
            unique_nonce()
        ));
        if let Err(e) = fs::write(&tmp, &bytes) {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "could not write restore temp file {}: {e}",
                tmp.display()
            ));
        }
        if let Err(e) = fs::rename(&tmp, original) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("could not restore {}: {e}", original.display()));
        }
        self.record_audit(&format!(
            "restored {} from backup {} ({})",
            entry.original_path, entry.id, entry.reason
        ));
        Ok(entry.original_path.clone())
    }

    /// Restore the latest backup for each original path that is currently
    /// missing. Existing paths are left untouched. Returns the number restored.
    pub fn restore_all_missing(&self) -> Result<usize, String> {
        let entries = self.load_backups()?;
        let mut seen = HashSet::new();
        let mut restored = 0usize;
        for entry in entries.iter().rev() {
            if !seen.insert(entry.original_path.clone()) {
                continue;
            }
            if fs::symlink_metadata(&entry.original_path).is_ok() {
                continue;
            }
            self.restore_entry(entry)?;
            restored += 1;
        }
        Ok(restored)
    }

    /// Append a timestamped audit line to `audit.jsonl` in the store
    /// directory. Logging is best-effort and does not fail callers.
    pub fn record_audit(&self, message: &str) {
        if fs::create_dir_all(&self.dir).is_err() {
            return;
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("audit.jsonl"))
        {
            let clean = message.lines().collect::<Vec<_>>().join(" ");
            let _ = writeln!(file, "{} {}", now_iso(), clean);
            let _ = file.flush();
        }
    }
}

fn create_canary_new(path: &Path) -> Result<bool, String> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            file.write_all(CANARY_CONTENT.as_bytes())
                .map_err(|e| format!("could not write canary {}: {e}", path.display()))?;
            let _ = file.sync_all();
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(format!("could not create canary {}: {e}", path.display())),
    }
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("could not open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

fn extension_suffix(path: &Path) -> String {
    path.extension()
        .and_then(|ext| ext.to_str())
        .filter(|ext| !ext.is_empty())
        .map(|ext| format!(".{ext}"))
        .unwrap_or_default()
}

fn unique_nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yata-ransomware-{label}-{}-{}",
            std::process::id(),
            unique_nonce()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn burst_tracker_triggers_and_expires() {
        let mut tracker = BurstTracker::new(3, 10);
        let first = tracker.record(100, "/docs/a.txt");
        assert_eq!(first.count, 1);
        assert!(!first.triggered);
        assert_eq!(first.window_secs, 10);

        let second = tracker.record(101, "/docs/b.txt");
        assert_eq!(second.count, 2);
        assert!(!second.triggered);

        let third = tracker.record(105, "/docs/c.txt");
        assert_eq!(third.count, 3);
        assert!(third.triggered);
        assert_eq!(
            third.sample_paths,
            vec![
                "/docs/a.txt".to_string(),
                "/docs/b.txt".to_string(),
                "/docs/c.txt".to_string()
            ]
        );

        // At t=116 the cutoff is 106, so all events at <=105 have expired.
        let expired = tracker.record(116, "/docs/d.txt");
        assert_eq!(expired.count, 1);
        assert!(!expired.triggered);
        assert_eq!(expired.sample_paths, vec!["/docs/d.txt".to_string()]);
    }

    #[test]
    fn burst_tracker_samples_unique_paths() {
        let mut tracker = BurstTracker::new(2, 5);
        tracker.record(1, "/a");
        let status = tracker.record(2, "/a");
        assert_eq!(status.count, 2);
        assert!(status.triggered);
        assert_eq!(status.sample_paths, vec!["/a".to_string()]);

        tracker.reset();
        let after_reset = tracker.record(3, "/b");
        assert_eq!(after_reset.count, 1);
        assert!(!after_reset.triggered);
    }

    #[test]
    fn policy_roundtrip_and_expand_dirs() {
        let base = temp_dir("policy");
        let path = base.join("policy.json");
        let policy = RansomwarePolicy {
            protected_dirs: vec![
                "/tmp/yata-protected-a".to_string(),
                "/tmp/yata-protected-b".to_string(),
                "/tmp/yata-protected-a".to_string(),
            ],
            canary_names: vec![".canary".to_string()],
            max_backup_bytes_per_file: 4096,
            max_backup_files: 7,
            write_burst_threshold: 4,
            write_burst_window_secs: 3,
        };
        policy.save(&path).unwrap();
        let loaded = RansomwarePolicy::load(&path).unwrap();
        assert_eq!(loaded, policy);
        let dirs = loaded.expand_dirs();
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/tmp/yata-protected-a"),
                PathBuf::from("/tmp/yata-protected-b")
            ]
        );
        let missing = RansomwarePolicy::load(&base.join("missing.json")).unwrap();
        assert_eq!(
            missing.canary_names,
            RansomwarePolicy::default().canary_names
        );
        assert_eq!(missing.max_backup_bytes_per_file, 8 * 1024 * 1024);
        assert_eq!(missing.max_backup_files, 2000);
        assert_eq!(missing.write_burst_threshold, 25);
        assert_eq!(missing.write_burst_window_secs, 10);
        cleanup(&base);
    }

    #[test]
    fn canaries_created_checked_modified_and_missing() {
        let base = temp_dir("canaries");
        let work = base.join("protected");
        fs::create_dir_all(&work).unwrap();
        let missing_dir = base.join("does-not-exist");
        let store = RansomwareStore::new(base.join("store"));
        let policy = RansomwarePolicy {
            protected_dirs: vec![
                work.to_string_lossy().into_owned(),
                missing_dir.to_string_lossy().into_owned(),
            ],
            canary_names: vec![
                ".yata-canary-document.txt".to_string(),
                ".yata-canary-photo.jpg".to_string(),
            ],
            ..RansomwarePolicy::default()
        };

        let created = store.create_canaries(&policy).unwrap();
        assert_eq!(created.len(), 2);
        assert!(!missing_dir.exists());
        let doc = work.join(".yata-canary-document.txt");
        let photo = work.join(".yata-canary-photo.jpg");
        assert!(doc.is_file());
        assert!(photo.is_file());
        assert!(store.canaries_path().is_file());

        let clean = store.check_canaries(&policy);
        assert!(clean.ok);
        assert_eq!(clean.checked, 2);
        assert!(clean.missing.is_empty());
        assert!(clean.modified.is_empty());

        fs::write(&doc, b"changed by malware").unwrap();
        let modified = store.check_canaries(&policy);
        assert!(!modified.ok);
        assert_eq!(modified.modified, vec![doc.to_string_lossy().into_owned()]);
        assert!(modified.missing.is_empty());

        fs::remove_file(&photo).unwrap();
        let both = store.check_canaries(&policy);
        assert!(!both.ok);
        assert_eq!(both.modified, vec![doc.to_string_lossy().into_owned()]);
        assert_eq!(both.missing, vec![photo.to_string_lossy().into_owned()]);
        cleanup(&base);
    }

    #[test]
    fn existing_canary_is_not_overwritten() {
        let base = temp_dir("canary-existing");
        let work = base.join("protected");
        fs::create_dir_all(&work).unwrap();
        let canary = work.join(".custom-canary.txt");
        fs::write(&canary, b"user owned content").unwrap();
        let store = RansomwareStore::new(base.join("store"));
        let policy = RansomwarePolicy {
            protected_dirs: vec![work.to_string_lossy().into_owned()],
            canary_names: vec![".custom-canary.txt".to_string()],
            ..RansomwarePolicy::default()
        };

        let created = store.create_canaries(&policy).unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].checksum, sha256_hex(b"user owned content"));
        assert_eq!(fs::read(&canary).unwrap(), b"user owned content");
        assert!(store.check_canaries(&policy).ok);

        // Second create call must not rewrite the file either.
        let again = store.create_canaries(&policy).unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].checksum, created[0].checksum);
        assert_eq!(fs::read(&canary).unwrap(), b"user owned content");
        cleanup(&base);
    }

    #[test]
    fn canary_check_without_manifest_uses_baseline() {
        let base = temp_dir("canary-no-manifest");
        let work = base.join("protected");
        fs::create_dir_all(&work).unwrap();
        let store = RansomwareStore::new(base.join("store"));
        let policy = RansomwarePolicy {
            protected_dirs: vec![work.to_string_lossy().into_owned()],
            canary_names: vec![".yata-canary-document.txt".to_string()],
            ..RansomwarePolicy::default()
        };
        let created = store.create_canaries(&policy).unwrap();
        assert_eq!(created.len(), 1);
        fs::remove_file(store.canaries_path()).unwrap();

        let clean = store.check_canaries(&policy);
        assert!(clean.ok);
        assert_eq!(clean.checked, 1);

        fs::write(work.join(".yata-canary-document.txt"), b"tampered").unwrap();
        let modified = store.check_canaries(&policy);
        assert!(!modified.ok);
        assert_eq!(modified.checked, 1);
        assert_eq!(modified.modified.len(), 1);
        assert!(modified.missing.is_empty());
        cleanup(&base);
    }

    #[test]
    fn canaries_with_no_existing_dirs_are_ok() {
        let base = temp_dir("canary-empty");
        let work = base.join("protected");
        fs::create_dir_all(&work).unwrap();
        let store = RansomwareStore::new(base.join("store"));
        let policy = RansomwarePolicy {
            protected_dirs: vec![
                base.join("missing").to_string_lossy().into_owned(),
                String::new(),
            ],
            canary_names: vec![".canary".to_string()],
            ..RansomwarePolicy::default()
        };
        assert!(store.create_canaries(&policy).unwrap().is_empty());

        let status = store.check_canaries(&policy);
        assert!(status.ok);
        assert_eq!(status.checked, 0);
        assert!(status.missing.is_empty());
        assert!(status.modified.is_empty());

        let empty_dirs = RansomwarePolicy {
            protected_dirs: Vec::new(),
            ..policy
        };
        let status = store.check_canaries(&empty_dirs);
        assert!(status.ok);
        assert_eq!(status.checked, 0);
        cleanup(&base);
    }

    #[test]
    fn backup_and_restore_roundtrip() {
        let base = temp_dir("backup-roundtrip");
        let store = RansomwareStore::new(base.join("store"));
        let original = base.join("notes.txt");
        fs::write(&original, b"important notes").unwrap();

        let entry = store
            .backup_file(&original, "manual test", 1024, 10)
            .unwrap();
        assert_eq!(entry.original_path, original.to_string_lossy());
        assert_eq!(entry.size, 15);
        assert_eq!(entry.checksum, sha256_hex(b"important notes"));
        assert_eq!(entry.reason, "manual test");
        assert!(entry.backup_path.ends_with(".txt"));
        assert!(Path::new(&entry.backup_path).is_file());
        assert!(original.is_file());
        assert_eq!(store.list_backups().unwrap().len(), 1);

        fs::remove_file(&original).unwrap();
        let restored = store.restore_backup(&entry.id).unwrap();
        assert_eq!(restored, original.to_string_lossy());
        assert_eq!(fs::read(&original).unwrap(), b"important notes");

        // Identical existing content is treated as already restored.
        let again = store.restore_backup(&entry.id).unwrap();
        assert_eq!(again, original.to_string_lossy());
        let audit = fs::read_to_string(store.dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("restored"));
        assert!(audit.contains("notes.txt"));
        cleanup(&base);
    }

    #[test]
    fn restore_refuses_to_overwrite_different_content() {
        let base = temp_dir("backup-conflict");
        let store = RansomwareStore::new(base.join("store"));
        let original = base.join("doc.txt");
        fs::write(&original, b"original content").unwrap();
        let entry = store.backup_file(&original, "snapshot", 1024, 10).unwrap();

        fs::write(&original, b"different content").unwrap();
        let result = store.restore_backup(&entry.id);
        assert!(result.is_err());
        assert_eq!(fs::read(&original).unwrap(), b"different content");
        assert!(Path::new(&entry.backup_path).is_file());
        cleanup(&base);
    }

    #[test]
    fn restore_verifies_backup_checksum() {
        let base = temp_dir("backup-checksum");
        let store = RansomwareStore::new(base.join("store"));
        let original = base.join("doc.txt");
        fs::write(&original, b"good data").unwrap();
        let entry = store.backup_file(&original, "snapshot", 1024, 10).unwrap();
        fs::write(&entry.backup_path, b"corrupted backup").unwrap();
        fs::remove_file(&original).unwrap();

        let result = store.restore_backup(&entry.id);
        assert!(result.is_err());
        assert!(!original.exists());
        cleanup(&base);
    }

    #[test]
    fn backup_prunes_oldest_entries_and_files() {
        let base = temp_dir("backup-prune");
        let store = RansomwareStore::new(base.join("store"));
        let mut paths = Vec::new();
        for name in ["a.txt", "b.txt", "c.txt"] {
            let path = base.join(name);
            fs::write(&path, name.as_bytes()).unwrap();
            paths.push(path);
        }

        let first = store.backup_file(&paths[0], "first", 1024, 2).unwrap();
        fs::write(&paths[1], b"b.txt").unwrap();
        let second = store.backup_file(&paths[1], "second", 1024, 2).unwrap();
        let third = store.backup_file(&paths[2], "third", 1024, 2).unwrap();

        assert!(store
            .list_backups()
            .unwrap()
            .iter()
            .all(|e| e.id != first.id));
        assert!(!Path::new(&first.backup_path).exists());
        assert!(Path::new(&second.backup_path).is_file());
        assert!(Path::new(&third.backup_path).is_file());

        let removed = store.prune(1).unwrap();
        assert_eq!(removed, 1);
        assert!(!Path::new(&second.backup_path).exists());
        assert!(Path::new(&third.backup_path).is_file());
        assert_eq!(store.list_backups().unwrap().len(), 1);
        assert_eq!(store.prune(1).unwrap(), 0);
        cleanup(&base);
    }

    #[test]
    fn backup_file_rejects_symlink_directory_and_oversized_file() {
        let base = temp_dir("backup-reject");
        let store = RansomwareStore::new(base.join("store"));
        let target = base.join("target.txt");
        fs::write(&target, b"0123456789").unwrap();

        assert!(store.backup_file(&base, "dir", 1024, 10).is_err());
        assert!(store.backup_file(&target, "too big", 5, 10).is_err());
        assert!(store.list_backups().unwrap().is_empty());
        assert!(target.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = base.join("link.txt");
            symlink(&target, &link).unwrap();
            assert!(store.backup_file(&link, "link", 1024, 10).is_err());
            assert!(store.list_backups().unwrap().is_empty());
            assert!(target.is_file());
        }
        cleanup(&base);
    }

    #[test]
    fn backup_tree_is_incremental_and_bounded() {
        let base = temp_dir("backup-tree");
        let root = base.join("documents");
        let nested = root.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let alpha = root.join("alpha.txt");
        let beta = nested.join("beta.txt");
        let too_big = root.join("large.bin");
        fs::write(&alpha, b"alpha").unwrap();
        fs::write(&beta, b"beta").unwrap();
        fs::write(&too_big, b"this file is definitely too large").unwrap();

        let store = RansomwareStore::new(base.join("store"));
        let policy = RansomwarePolicy {
            protected_dirs: vec![root.to_string_lossy().into_owned()],
            canary_names: vec![".canary".to_string()],
            max_backup_bytes_per_file: 16,
            max_backup_files: 10,
            ..RansomwarePolicy::default()
        };

        let first = store
            .backup_tree(std::slice::from_ref(&root), &policy, "snapshot")
            .unwrap();
        assert_eq!(first.len(), 2);
        let names: Vec<String> = first
            .iter()
            .map(|entry| entry.original_path.clone())
            .collect();
        assert!(names.contains(&alpha.to_string_lossy().into_owned()));
        assert!(names.contains(&beta.to_string_lossy().into_owned()));
        assert!(!names.contains(&too_big.to_string_lossy().into_owned()));
        assert!(alpha.is_file());
        assert!(beta.is_file());

        let second = store
            .backup_tree(std::slice::from_ref(&root), &policy, "snapshot")
            .unwrap();
        assert!(second.is_empty());
        assert_eq!(store.list_backups().unwrap().len(), 2);

        fs::remove_file(&alpha).unwrap();
        fs::remove_file(&beta).unwrap();
        let restored = store.restore_all_missing().unwrap();
        assert_eq!(restored, 2);
        assert_eq!(fs::read(&alpha).unwrap(), b"alpha");
        assert_eq!(fs::read(&beta).unwrap(), b"beta");
        cleanup(&base);
    }

    #[cfg(unix)]
    #[test]
    fn backup_tree_skips_symlinks_and_respects_max_files() {
        use std::os::unix::fs::symlink;

        let base = temp_dir("backup-tree-links");
        let root = base.join("documents");
        fs::create_dir_all(&root).unwrap();
        for index in 0..4 {
            fs::write(
                root.join(format!("file{index}.txt")),
                format!("data{index}"),
            )
            .unwrap();
        }
        let target = root.join("file0.txt");
        let link = root.join("link.txt");
        symlink(&target, &link).unwrap();

        let store = RansomwareStore::new(base.join("store"));
        let policy = RansomwarePolicy {
            protected_dirs: vec![root.to_string_lossy().into_owned()],
            canary_names: vec![".canary".to_string()],
            max_backup_bytes_per_file: 1024,
            max_backup_files: 2,
            ..RansomwarePolicy::default()
        };

        let created = store
            .backup_tree(std::slice::from_ref(&root), &policy, "bounded")
            .unwrap();
        assert_eq!(created.len(), 2);
        let entries = store.list_backups().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .all(|entry| !entry.original_path.ends_with("link.txt")));
        assert!(link.symlink_metadata().is_ok());
        cleanup(&base);
    }

    #[test]
    fn restore_all_missing_prefers_latest_backup() {
        let base = temp_dir("backup-latest");
        let store = RansomwareStore::new(base.join("store"));
        let original = base.join("doc.txt");
        fs::write(&original, b"version one").unwrap();
        let first = store.backup_file(&original, "v1", 1024, 10).unwrap();
        fs::write(&original, b"version two").unwrap();
        let second = store.backup_file(&original, "v2", 1024, 10).unwrap();
        assert_ne!(first.id, second.id);

        fs::remove_file(&original).unwrap();
        assert_eq!(store.restore_all_missing().unwrap(), 1);
        assert_eq!(fs::read(&original).unwrap(), b"version two");

        // Existing path is left untouched even with only_missing semantics.
        fs::write(&original, b"new edit").unwrap();
        assert_eq!(store.restore_all_missing().unwrap(), 0);
        assert_eq!(fs::read(&original).unwrap(), b"new edit");
        cleanup(&base);
    }
}
