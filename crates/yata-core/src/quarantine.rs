//! Quarantine store for explicitly quarantined items.
//!
//! Quarantine is a user-initiated, explicit action. Items are copied into a
//! user-writable store and recorded; nothing is auto-quarantined. Restore is
//! refused while the original path still exists (re-evaluation), and
//! permanent deletion removes the stored copy and the record.

use crate::threat::signatures::sha256_hex;
use crate::util::{self, write_atomic};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const STORE_SUBDIR: &str = "yata-guard";
const QUARANTINE_SUBDIR: &str = "quarantine";

/// One quarantined item and its lifecycle state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineItem {
    /// Stable id, e.g. `q-1a2b3c4d`.
    pub id: String,
    /// Original path of the item.
    pub path: String,
    /// Path of the stored copy inside the quarantine store.
    pub stored_path: String,
    /// Why the item was quarantined (user-provided).
    pub reason: String,
    /// ISO-8601 timestamp of the quarantine action.
    pub quarantined_at: String,
    /// `active`, `restored` or `deleted`.
    pub status: QuarantineStatus,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum QuarantineStatus {
    Active,
    Restored,
    Deleted,
}

impl QuarantineStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            QuarantineStatus::Active => "active",
            QuarantineStatus::Restored => "restored",
            QuarantineStatus::Deleted => "deleted",
        }
    }
}

/// A quarantine store rooted at `dir` (the `.../yata-guard/quarantine`
/// directory). All operations are explicit and audited.
#[derive(Debug)]
pub struct QuarantineStore {
    dir: PathBuf,
}

impl QuarantineStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Create the store directory if needed.
    pub fn ensure_dir(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        Ok(())
    }

    fn load(&self) -> Result<Vec<QuarantineItem>, String> {
        let path = self.dir.join("items.json");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("could not read the quarantine store: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("invalid quarantine store JSON: {e}"))
    }

    fn save(&self, items: &[QuarantineItem]) -> Result<(), String> {
        let path = self.dir.join("items.json");
        let text = serde_json::to_string_pretty(items)
            .map_err(|e| format!("could not serialize the quarantine store: {e}"))?;
        write_atomic(&path, &text).map_err(|e| format!("could not write the quarantine store: {e}"))
    }

    /// Copy a file into the store and record it. The caller confirms.
    pub fn quarantine(&self, path: &str, reason: &str) -> Result<QuarantineItem, String> {
        let source = Path::new(path);
        if !source.is_file() {
            return Err(format!("not a file: {path}"));
        }
        let digest = sha256_hex(path.as_bytes());
        let id = format!("q-{}", &digest[..16]);
        let stored_path = self.dir.join(&id);
        fs::copy(source, &stored_path)
            .map_err(|e| format!("could not copy {path} to the quarantine store: {e}"))?;
        let item = QuarantineItem {
            id: id.clone(),
            path: path.to_string(),
            stored_path: stored_path.to_string_lossy().into_owned(),
            reason: reason.to_string(),
            quarantined_at: util::now_iso(),
            status: QuarantineStatus::Active,
        };
        let mut items = self.load()?;
        if items.iter().any(|i| i.id == id) {
            return Err(format!("already quarantined: {id}"));
        }
        items.push(item.clone());
        self.save(&items)?;
        self.log(&format!("quarantined {path} reason={reason:?}"));
        Ok(item)
    }

    /// List all recorded items.
    pub fn list(&self) -> Result<Vec<QuarantineItem>, String> {
        self.load()
    }

    /// Restore an item if its original path no longer exists (re-evaluation).
    pub fn restore(&self, id: &str) -> Result<bool, String> {
        let mut items = self.list()?;
        let index = items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| format!("unknown quarantine id: {id}"))?;
        if items[index].status != QuarantineStatus::Active {
            return Ok(false);
        }
        if Path::new(&items[index].path).exists() {
            return Err(format!(
                "refusing to restore {}: the original path still exists",
                items[index].path
            ));
        }
        let stored = PathBuf::from(&items[index].stored_path);
        if !stored.exists() {
            return Err(format!("stored copy is missing: {}", stored.display()));
        }
        if let Some(parent) = Path::new(&items[index].path).parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create the original directory: {e}"))?;
        }
        fs::rename(&stored, &items[index].path).map_err(|e| {
            format!(
                "could not restore {} to {}: {e}",
                stored.display(),
                items[index].path
            )
        })?;
        items[index].status = QuarantineStatus::Restored;
        self.save(&items)?;
        self.log(&format!("restored {} ({id})", items[index].path));
        Ok(true)
    }

    /// Permanently delete the stored copy and remove the record.
    pub fn delete(&self, id: &str) -> Result<bool, String> {
        let mut items = self.list()?;
        let index = items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| format!("unknown quarantine id: {id}"))?;
        if items[index].status != QuarantineStatus::Active {
            return Ok(false);
        }
        let stored = PathBuf::from(&items[index].stored_path);
        if stored.exists() {
            fs::remove_file(&stored)
                .map_err(|e| format!("could not delete the stored copy: {e}"))?;
        }
        let path = items[index].path.clone();
        items.remove(index);
        self.save(&items)?;
        self.log(&format!("deleted {path} ({id})"));
        Ok(true)
    }

    fn log(&self, message: &str) {
        let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("audit.jsonl"))
        else {
            return;
        };
        let _ = writeln!(file, "{} {}", util::now_iso(), message);
        let _ = file.flush();
    }
}

/// The default store: `$XDG_DATA_HOME/yata-guard/quarantine` or
/// `$HOME/.local/share/yata-guard/quarantine`.
pub fn default_store() -> QuarantineStore {
    QuarantineStore::new(default_store_dir())
}

/// The default store directory.
pub fn default_store_dir() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(|| PathBuf::from(".local").join("share"));
    base.join(STORE_SUBDIR).join(QUARANTINE_SUBDIR)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(label: &str) -> QuarantineStore {
        let dir =
            std::env::temp_dir().join(format!("yata-quarantine-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = QuarantineStore::new(dir);
        store.ensure_dir().unwrap();
        store
    }

    fn sample_file(dir: &Path) -> String {
        let path = dir.join("payload.sh");
        fs::write(&path, "#!/bin/sh\necho bad\n").unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn quarantine_copies_file_and_lists_it() {
        let dir = std::env::temp_dir().join(format!("yata-q-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = temp_store("copies");
        let path = sample_file(&dir);
        let item = store.quarantine(&path, "user confirmed").unwrap();
        assert_eq!(item.status, QuarantineStatus::Active);
        assert!(item.stored_path.ends_with(&item.id));
        assert!(Path::new(&item.stored_path).is_file());
        let items = store.list().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, item.id);
    }

    #[test]
    fn restore_is_refused_while_original_exists() {
        let dir = std::env::temp_dir().join(format!("yata-q2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = temp_store("restore");
        let path = sample_file(&dir);
        let item = store.quarantine(&path, "user confirmed").unwrap();
        // Original still exists: restore must be refused.
        assert!(store.restore(&item.id).is_err());
        // Simulate the original being removed.
        fs::remove_file(dir.join("payload.sh")).unwrap();
        assert!(store.restore(&item.id).unwrap());
        assert!(Path::new(&path).is_file());
        assert_eq!(store.list().unwrap()[0].status, QuarantineStatus::Restored);
    }

    #[test]
    fn delete_removes_the_record_and_stored_copy() {
        let dir = std::env::temp_dir().join(format!("yata-q3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = temp_store("delete");
        let path = sample_file(&dir);
        let item = store.quarantine(&path, "user confirmed").unwrap();
        assert!(store.delete(&item.id).unwrap());
        assert!(store.list().unwrap().is_empty());
        assert!(!Path::new(&item.stored_path).exists());
    }

    #[test]
    fn quarantine_of_missing_file_fails() {
        let store = temp_store("missing");
        assert!(store.quarantine("/nonexistent/file.sh", "r").is_err());
    }
}
