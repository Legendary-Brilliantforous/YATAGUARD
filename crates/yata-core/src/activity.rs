//! Persistent, local-only activity log stored as JSON Lines.
//!
//! Events are appended to `activity.jsonl` under the same user data directory
//! as the quarantine store (`$XDG_DATA_HOME/yata-guard/activity.jsonl`, falling
//! back to `$HOME/.local/share/yata-guard/activity.jsonl`). The log is strictly
//! local: no database, network access or external commands are involved.
//!
//! Event `kind` is one of `scan`, `threat`, `quarantine`, `fix`, `update`,
//! `startup` or `system`. Event `severity` is one of `info`, `success`,
//! `warning` or `critical`.

use crate::util;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const STORE_SUBDIR: &str = "yata-guard";
const LOG_FILE: &str = "activity.jsonl";

/// Maximum bytes read from the tail of the log for listing.
const READ_TAIL_BYTES: u64 = 2 * 1024 * 1024;
/// The log is pruned once it grows beyond this size.
const TRIM_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
/// Number of newest events kept when pruning.
const TRIM_KEEP_EVENTS: usize = 2000;

/// One recorded activity event.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityEvent {
    /// ISO-8601 UTC timestamp, e.g. `2026-12-30T12:00:00Z`.
    pub timestamp: String,
    /// Event kind: `scan`, `threat`, `quarantine`, `fix`, `update`, `startup`
    /// or `system`.
    pub kind: String,
    /// Severity: `info`, `success`, `warning` or `critical`.
    pub severity: String,
    /// Component that produced the event, e.g. `Yata Guard`.
    pub source: String,
    /// Short human-readable summary line.
    pub summary: String,
    /// Optional longer context; empty when not applicable.
    pub detail: String,
}

/// Append-only activity log backed by a JSON Lines file.
#[derive(Clone, Debug)]
pub struct ActivityLog {
    path: PathBuf,
}

impl ActivityLog {
    /// Create a log backed by `path` (useful for tests or custom locations).
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// The default log at `$XDG_DATA_HOME/yata-guard/activity.jsonl` or
    /// `$HOME/.local/share/yata-guard/activity.jsonl`.
    pub fn default_log() -> ActivityLog {
        Self::new(default_log_path())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one event. Creates parent directories as needed and flushes the
    /// file. Errors are returned for callers that care; recording is otherwise
    /// safe to treat as best-effort.
    pub fn record(
        &self,
        kind: &str,
        severity: &str,
        source: &str,
        summary: &str,
        detail: &str,
    ) -> Result<ActivityEvent, String> {
        let event = ActivityEvent {
            timestamp: util::now_iso(),
            kind: kind.to_string(),
            severity: severity.to_string(),
            source: source.to_string(),
            summary: summary.to_string(),
            detail: detail.to_string(),
        };
        let mut line = serde_json::to_string(&event)
            .map_err(|e| format!("could not serialize activity event: {e}"))?;
        line.push('\n');

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("could not create activity log directory: {e}"))?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("could not open activity log: {e}"))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("could not write activity log: {e}"))?;
        file.flush()
            .map_err(|e| format!("could not flush activity log: {e}"))?;

        // Bound the file size. Pruning is best-effort; ignoring failures keeps
        // recording from breaking callers if the rewrite cannot complete.
        let _ = self.prune_if_needed();
        Ok(event)
    }

    /// Prune the log to the newest [`TRIM_KEEP_EVENTS`] valid events once it
    /// exceeds [`TRIM_THRESHOLD_BYTES`]. Rewrites atomically via
    /// [`util::write_atomic`].
    fn prune_if_needed(&self) -> std::io::Result<()> {
        let len = fs::metadata(&self.path)?.len();
        if len <= TRIM_THRESHOLD_BYTES {
            return Ok(());
        }
        let text = fs::read_to_string(&self.path)?;
        let mut events: Vec<ActivityEvent> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<ActivityEvent>(line.trim()).ok())
            .collect();
        if events.len() > TRIM_KEEP_EVENTS {
            events.drain(..events.len() - TRIM_KEEP_EVENTS);
        }
        let mut out = String::new();
        for event in &events {
            if let Ok(mut line) = serde_json::to_string(event) {
                line.push('\n');
                out.push_str(&line);
            }
        }
        util::write_atomic(&self.path, &out)
    }

    /// List events newest-first, capped at `limit`. Reads only the tail of
    /// large files, skips malformed lines, and returns empty when the file is
    /// missing or unreadable.
    pub fn list(&self, limit: usize) -> Vec<ActivityEvent> {
        if limit == 0 {
            return Vec::new();
        }
        let Ok(mut file) = fs::File::open(&self.path) else {
            return Vec::new();
        };
        let Ok(meta) = file.metadata() else {
            return Vec::new();
        };
        let len = meta.len();
        let mut buf = Vec::new();
        if len > READ_TAIL_BYTES {
            let offset = len - READ_TAIL_BYTES;
            if file.seek(SeekFrom::Start(offset)).is_err() {
                return Vec::new();
            }
            if file.read_to_end(&mut buf).is_err() {
                return Vec::new();
            }
            // Drop the potentially truncated first line of the tail window.
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                buf.drain(..=pos);
            } else {
                return Vec::new();
            }
        } else if file.read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&buf);
        let mut events: Vec<ActivityEvent> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<ActivityEvent>(line.trim()).ok())
            .collect();
        events.reverse();
        if events.len() > limit {
            events.truncate(limit);
        }
        events
    }
}

fn default_log_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(|| PathBuf::from(".local").join("share"));
    base.join(STORE_SUBDIR).join(LOG_FILE)
}

fn is_unconstrained(filter: &str) -> bool {
    let trimmed = filter.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all")
}

/// Filter events in order. `query` is matched case-insensitively as a substring
/// against summary, detail, kind, source, severity and timestamp. `kind`,
/// `severity` and `source` are exact case-insensitive matches. An empty filter
/// (or `"all"`) imposes no constraint on that dimension.
pub fn filter_events(
    events: &[ActivityEvent],
    query: &str,
    kind: &str,
    severity: &str,
    source: &str,
) -> Vec<ActivityEvent> {
    let needle = query.trim().to_ascii_lowercase();
    events
        .iter()
        .filter(|event| {
            if !is_unconstrained(query) {
                let matched = [
                    &event.summary,
                    &event.detail,
                    &event.kind,
                    &event.source,
                    &event.severity,
                    &event.timestamp,
                ]
                .iter()
                .any(|field| field.to_ascii_lowercase().contains(&needle));
                if !matched {
                    return false;
                }
            }
            if !is_unconstrained(kind) && !event.kind.eq_ignore_ascii_case(kind.trim()) {
                return false;
            }
            if !is_unconstrained(severity) && !event.severity.eq_ignore_ascii_case(severity.trim())
            {
                return false;
            }
            if !is_unconstrained(source) && !event.source.eq_ignore_ascii_case(source.trim()) {
                return false;
            }
            true
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("yata-activity-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn record_and_list_newest_first_with_limit() {
        let dir = temp_dir("order");
        let log = ActivityLog::new(dir.join("activity.jsonl"));
        log.record("system", "info", "Yata Guard", "first", "")
            .unwrap();
        log.record("scan", "success", "Yata Guard", "second", "details")
            .unwrap();
        log.record("update", "warning", "Updates", "third", "")
            .unwrap();

        let all = log.list(10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].summary, "third");
        assert_eq!(all[1].summary, "second");
        assert_eq!(all[2].summary, "first");
        assert_eq!(all[1].detail, "details");
        assert_eq!(all[0].severity, "warning");

        let limited = log.list(2);
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].summary, "third");
        assert_eq!(limited[1].summary, "second");
        assert!(log.list(0).is_empty());

        cleanup(&dir);
    }

    #[test]
    fn filter_events_by_query_kind_severity_source_and_all() {
        let dir = temp_dir("filter");
        let log = ActivityLog::new(dir.join("activity.jsonl"));
        log.record("scan", "success", "Yata Guard", "Scan completed", "7 ok")
            .unwrap();
        log.record(
            "quarantine",
            "warning",
            "Quarantine",
            "Quarantined /tmp/x",
            "",
        )
        .unwrap();
        log.record("fix", "info", "Yata Guard", "Applied fix", "sysctl")
            .unwrap();
        let events = log.list(10);
        // Stored newest-first: fix, quarantine, scan.
        assert_eq!(events[0].kind, "fix");

        let by_query = filter_events(&events, "SYSCTL", "", "", "");
        assert_eq!(by_query.len(), 1);
        assert_eq!(by_query[0].kind, "fix");

        let by_kind = filter_events(&events, "", "QUARANTINE", "", "");
        assert_eq!(by_kind.len(), 1);
        assert_eq!(by_kind[0].summary, "Quarantined /tmp/x");

        let by_severity = filter_events(&events, "", "", "warning", "");
        assert_eq!(by_severity.len(), 1);

        let by_source = filter_events(&events, "", "", "", "yata guard");
        assert_eq!(by_source.len(), 2);

        let all = filter_events(&events, "", "all", "ALL", "all");
        assert_eq!(all.len(), 3);
        let empty = filter_events(&events, "", "", "", "");
        assert_eq!(empty.len(), 3);
        // Order is preserved.
        assert_eq!(all[0].kind, "fix");
        assert_eq!(all[2].kind, "scan");

        cleanup(&dir);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let dir = temp_dir("malformed");
        let path = dir.join("activity.jsonl");
        let log = ActivityLog::new(path.clone());
        log.record("scan", "info", "Yata Guard", "good one", "")
            .unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "not json at all").unwrap();
        writeln!(file, "{{\"timestamp\":\"x\"}}").unwrap();
        drop(file);
        log.record("scan", "info", "Yata Guard", "good two", "")
            .unwrap();

        let events = log.list(10);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].summary, "good two");
        assert_eq!(events[1].summary, "good one");
        cleanup(&dir);
    }

    #[test]
    fn missing_file_returns_empty() {
        let dir = temp_dir("missing");
        let log = ActivityLog::new(dir.join("nope.jsonl"));
        assert!(log.list(10).is_empty());
        assert!(log.path().ends_with("nope.jsonl"));
        cleanup(&dir);
    }

    #[test]
    fn reopening_same_file_appends_without_clobbering() {
        let dir = temp_dir("append");
        let path = dir.join("activity.jsonl");
        let first = ActivityLog::new(path.clone());
        first
            .record("startup", "info", "Startup", "launched", "")
            .unwrap();
        drop(first);
        let second = ActivityLog::new(path);
        second
            .record("scan", "success", "Yata Guard", "checked", "")
            .unwrap();
        let events = second.list(10);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].summary, "checked");
        assert_eq!(events[1].summary, "launched");
        cleanup(&dir);
    }
}
