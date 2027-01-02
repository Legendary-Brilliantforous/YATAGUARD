//! Persisted scheduled automation configuration and due-task state helpers.
//!
//! Scheduling is opt-in: [`ScheduleConfig::default`] ships with sensible
//! disabled defaults so no automated action runs until the user enables it.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::util::{iso8601, now_epoch, read_text, write_atomic};

/// Minimum allowed interval between automated runs (one minute).
pub const MIN_INTERVAL_SECS: u64 = 60;

/// The categories of automated tasks supported by the scheduler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleKind {
    Scan,
    Fim,
    RansomwareBackup,
    CanaryCheck,
    FeedRefresh,
}

impl ScheduleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScheduleKind::Scan => "scan",
            ScheduleKind::Fim => "fim",
            ScheduleKind::RansomwareBackup => "ransomware_backup",
            ScheduleKind::CanaryCheck => "canary_check",
            ScheduleKind::FeedRefresh => "feed_refresh",
        }
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        match input.trim() {
            "scan" => Ok(ScheduleKind::Scan),
            "fim" => Ok(ScheduleKind::Fim),
            "ransomware_backup" => Ok(ScheduleKind::RansomwareBackup),
            "canary_check" => Ok(ScheduleKind::CanaryCheck),
            "feed_refresh" => Ok(ScheduleKind::FeedRefresh),
            other => Err(format!("unknown schedule kind: {other}")),
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            ScheduleKind::Scan => "Full security scan",
            ScheduleKind::Fim => "File integrity monitoring snapshot",
            ScheduleKind::RansomwareBackup => "Ransomware-resistant backup",
            ScheduleKind::CanaryCheck => "Ransomware canary verification",
            ScheduleKind::FeedRefresh => "Signed feed pack refresh check",
        }
    }
}

impl fmt::Display for ScheduleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single scheduled task entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleTask {
    pub id: String,
    pub kind: ScheduleKind,
    pub interval_secs: u64,
    pub enabled: bool,
}

impl ScheduleTask {
    /// Validate the task id and interval.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty() {
            return Err("schedule task id must not be empty".to_string());
        }
        if !self
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!(
                "schedule task id {:?} may only contain letters, digits, '-' and '_'",
                self.id
            ));
        }
        if self.interval_secs < MIN_INTERVAL_SECS {
            return Err(format!(
                "schedule task {:?} interval {}s is too frequent (minimum {}s); \
                 feed refresh suggestions are 24h (86400s)",
                self.id, self.interval_secs, MIN_INTERVAL_SECS
            ));
        }
        Ok(())
    }
}

/// Top-level persisted schedule configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleConfig {
    pub enabled: bool,
    pub tasks: Vec<ScheduleTask>,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        ScheduleConfig {
            enabled: false,
            tasks: vec![
                ScheduleTask {
                    id: "scan-daily".to_string(),
                    kind: ScheduleKind::Scan,
                    interval_secs: 86_400,
                    enabled: true,
                },
                ScheduleTask {
                    id: "fim-hourly".to_string(),
                    kind: ScheduleKind::Fim,
                    interval_secs: 3_600,
                    enabled: true,
                },
                ScheduleTask {
                    id: "ransomware-backup-6h".to_string(),
                    kind: ScheduleKind::RansomwareBackup,
                    interval_secs: 21_600,
                    enabled: true,
                },
                ScheduleTask {
                    id: "canary-check-5m".to_string(),
                    kind: ScheduleKind::CanaryCheck,
                    interval_secs: 300,
                    enabled: true,
                },
                ScheduleTask {
                    id: "feed-refresh-daily".to_string(),
                    kind: ScheduleKind::FeedRefresh,
                    interval_secs: 86_400,
                    enabled: true,
                },
            ],
        }
    }
}

impl ScheduleConfig {
    /// Validate unique ids and each task's fields.
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = BTreeMap::new();
        for task in &self.tasks {
            task.validate()?;
            if seen.insert(task.id.as_str(), ()).is_some() {
                return Err(format!("duplicate schedule task id {:?}", task.id));
            }
        }
        Ok(())
    }
}

/// `YATA_GUARD_SCHEDULE_CONFIG` override, otherwise `/etc/yata-guard/schedule.json`.
pub fn default_schedule_path() -> PathBuf {
    match std::env::var("YATA_GUARD_SCHEDULE_CONFIG") {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => PathBuf::from("/etc/yata-guard/schedule.json"),
    }
}

/// Load a schedule config, returning defaults on missing or invalid content.
pub fn load_schedule(path: &Path) -> ScheduleConfig {
    let Some(text) = read_text(path) else {
        return ScheduleConfig::default();
    };
    match serde_json::from_str::<ScheduleConfig>(&text) {
        Ok(config) if config.validate().is_ok() => config,
        _ => ScheduleConfig::default(),
    }
}

/// Validate and atomically persist the schedule config.
pub fn save_schedule(path: &Path, config: &ScheduleConfig) -> Result<(), String> {
    config.validate()?;
    let mut json = serde_json::to_string_pretty(config)
        .map_err(|e| format!("failed to serialize schedule config: {e}"))?;
    json.push('\n');
    write_atomic(path, &json).map_err(|e| format!("failed to write schedule config: {e}"))
}

/// Persisted per-task last-run timestamps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScheduleState {
    pub last_runs: BTreeMap<String, u64>,
}

/// Path of the schedule state file inside a state directory.
pub fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("schedule-state.json")
}

/// Load schedule state, returning empty defaults on missing or invalid content.
pub fn load_schedule_state(state_dir: &Path) -> ScheduleState {
    let path = state_path(state_dir);
    let Some(text) = read_text(&path) else {
        return ScheduleState::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Atomically persist schedule state.
pub fn save_schedule_state(state_dir: &Path, state: &ScheduleState) -> Result<(), String> {
    let path = state_path(state_dir);
    let mut json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("failed to serialize schedule state: {e}"))?;
    json.push('\n');
    write_atomic(&path, &json).map_err(|e| format!("failed to write schedule state: {e}"))
}

/// Epoch at which the task is next due; 0 when it has never run.
pub fn next_due_epoch(task: &ScheduleTask, last_run: Option<u64>) -> u64 {
    match last_run {
        None => 0,
        Some(last) => last.saturating_add(task.interval_secs),
    }
}

/// Whether a task should run now.
pub fn is_due(task: &ScheduleTask, last_run: Option<u64>, now_epoch: u64) -> bool {
    if !task.enabled {
        return false;
    }
    match last_run {
        None => true,
        Some(last) => now_epoch >= last.saturating_add(task.interval_secs),
    }
}

/// All due tasks, sorted by kind order then id; empty when scheduling is disabled.
pub fn due_tasks(
    config: &ScheduleConfig,
    state: &ScheduleState,
    now_epoch: u64,
) -> Vec<ScheduleTask> {
    if !config.enabled {
        return Vec::new();
    }
    let mut due: Vec<ScheduleTask> = config
        .tasks
        .iter()
        .filter(|task| {
            let last_run = state.last_runs.get(&task.id).copied();
            is_due(task, last_run, now_epoch)
        })
        .cloned()
        .collect();
    due.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
    due
}

/// Record that a task ran at `now_epoch`.
pub fn mark_ran(state: &mut ScheduleState, task_id: &str, now_epoch: u64) {
    state.last_runs.insert(task_id.to_string(), now_epoch);
}

/// Concise human-readable status line for a task.
pub fn describe_task(task: &ScheduleTask, last_run: Option<u64>) -> String {
    let status = if !task.enabled {
        "disabled".to_string()
    } else if last_run.is_none() {
        "due now (never run)".to_string()
    } else {
        let now = now_epoch().max(0) as u64;
        let due = next_due_epoch(task, last_run);
        if now >= due {
            "due now".to_string()
        } else {
            format!("next due {}", iso8601(due as i64))
        }
    };
    format!(
        "{} ({}) every {}s: {}",
        task.id,
        task.kind.description(),
        task.interval_secs,
        status
    )
}

/// Pure execution plan for a due task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRun {
    pub task: ScheduleTask,
    pub action: &'static str,
    pub requires_root: bool,
}

/// Build the execution plan for a task without side effects.
pub fn plan_task(task: &ScheduleTask) -> PlannedRun {
    let (action, requires_root) = match task.kind {
        ScheduleKind::Scan => ("run read-only security scan", true),
        ScheduleKind::Fim => ("capture FIM snapshot and compare with baseline", true),
        ScheduleKind::RansomwareBackup => (
            "back up protected directories into bounded backup store",
            true,
        ),
        ScheduleKind::CanaryCheck => ("verify ransomware canary files", false),
        ScheduleKind::FeedRefresh => ("check configured signed feed pack directory", false),
    };
    PlannedRun {
        task: task.clone(),
        action,
        requires_root,
    }
}

/// Insert a task or replace an existing task with the same id.
pub fn add_or_update_task(config: &mut ScheduleConfig, task: ScheduleTask) -> Result<(), String> {
    task.validate()?;
    if let Some(existing) = config.tasks.iter_mut().find(|t| t.id == task.id) {
        *existing = task;
    } else {
        config.tasks.push(task);
    }
    Ok(())
}

/// Remove a task by id; returns whether a task was removed.
pub fn remove_task(config: &mut ScheduleConfig, id: &str) -> bool {
    let before = config.tasks.len();
    config.tasks.retain(|task| task.id != id);
    config.tasks.len() != before
}

/// Enable or disable the schedule globally.
pub fn set_enabled(config: &mut ScheduleConfig, enabled: bool) {
    config.enabled = enabled;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "yata-guard-schedule-test-{}-{}-{}",
            std::process::id(),
            nanos,
            name
        ))
    }

    fn task(id: &str, kind: ScheduleKind, interval_secs: u64) -> ScheduleTask {
        ScheduleTask {
            id: id.to_string(),
            kind,
            interval_secs,
            enabled: true,
        }
    }

    #[test]
    fn default_is_disabled_with_sensible_tasks() {
        let config = ScheduleConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.tasks.len(), 5);
        assert!(config.validate().is_ok());
        let scan = config
            .tasks
            .iter()
            .find(|t| t.id == "scan-daily")
            .expect("scan task");
        assert_eq!(scan.kind, ScheduleKind::Scan);
        assert_eq!(scan.interval_secs, 86_400);
        assert!(scan.enabled);
    }

    #[test]
    fn kind_roundtrip_and_display() {
        for kind in [
            ScheduleKind::Scan,
            ScheduleKind::Fim,
            ScheduleKind::RansomwareBackup,
            ScheduleKind::CanaryCheck,
            ScheduleKind::FeedRefresh,
        ] {
            assert_eq!(ScheduleKind::parse(kind.as_str()).unwrap(), kind);
            assert_eq!(kind.to_string(), kind.as_str());
            assert!(!kind.description().is_empty());
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(serde_json::from_str::<ScheduleKind>(&json).unwrap(), kind);
        }
        assert_eq!(
            serde_json::to_string(&ScheduleKind::RansomwareBackup).unwrap(),
            "\"ransomware_backup\""
        );
        assert!(ScheduleKind::parse("bogus").is_err());
    }

    #[test]
    fn validate_rejects_duplicate_bad_id_and_short_interval() {
        let mut config = ScheduleConfig::default();
        let dup = task("scan-daily", ScheduleKind::Scan, 3600);
        config.tasks.push(dup);
        assert!(config.validate().is_err());

        let mut config = ScheduleConfig::default();
        assert!(add_or_update_task(&mut config, task("", ScheduleKind::Scan, 3600)).is_err());
        assert!(
            add_or_update_task(&mut config, task("bad id!", ScheduleKind::Scan, 3600)).is_err()
        );

        let short = ScheduleTask {
            id: "too-fast".to_string(),
            kind: ScheduleKind::CanaryCheck,
            interval_secs: 59,
            enabled: true,
        };
        assert!(short.validate().is_err());
        let zero = ScheduleTask {
            id: "zero".to_string(),
            kind: ScheduleKind::Scan,
            interval_secs: 0,
            enabled: true,
        };
        assert!(zero.validate().is_err());
        assert!(task("ok_id-1", ScheduleKind::Scan, 60).validate().is_ok());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let path = temp_path("schedule.json");
        let mut config = ScheduleConfig::default();
        set_enabled(&mut config, true);
        add_or_update_task(&mut config, task("extra-scan", ScheduleKind::Scan, 120)).unwrap();
        save_schedule(&path, &config).unwrap();
        let loaded = load_schedule(&path);
        assert_eq!(loaded, config);
        let _ = std::fs::remove_file(&path);

        // Missing file falls back to defaults.
        let missing = temp_path("missing.json");
        assert_eq!(load_schedule(&missing), ScheduleConfig::default());

        // Invalid content falls back to defaults.
        let invalid = temp_path("invalid.json");
        write_atomic(&invalid, "{not json").unwrap();
        assert_eq!(load_schedule(&invalid), ScheduleConfig::default());
        let _ = std::fs::remove_file(&invalid);
    }

    #[test]
    fn save_rejects_invalid_config() {
        let path = temp_path("invalid-save.json");
        let mut config = ScheduleConfig::default();
        config
            .tasks
            .push(task("scan-daily", ScheduleKind::Scan, 3600));
        assert!(save_schedule(&path, &config).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn state_roundtrip_and_mark_ran() {
        let dir = temp_path("state-dir");
        let mut state = load_schedule_state(&dir);
        assert!(state.last_runs.is_empty());
        mark_ran(&mut state, "scan-daily", 1_000);
        save_schedule_state(&dir, &state).unwrap();
        let loaded = load_schedule_state(&dir);
        assert_eq!(loaded.last_runs.get("scan-daily"), Some(&1_000));
        assert_eq!(state_path(&dir), dir.join("schedule-state.json"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn due_tasks_respects_enabled_last_run_intervals_and_order() {
        let mut config = ScheduleConfig {
            enabled: false,
            tasks: vec![
                task("b-scan", ScheduleKind::Scan, 100),
                task("a-scan", ScheduleKind::Scan, 100),
                task("fim", ScheduleKind::Fim, 100),
                task("feed", ScheduleKind::FeedRefresh, 100),
                task("canary", ScheduleKind::CanaryCheck, 100),
            ],
        };
        let mut state = ScheduleState::default();
        let now = 10_000;

        // Disabled globally => nothing due.
        assert!(due_tasks(&config, &state, now).is_empty());

        set_enabled(&mut config, true);
        let due = due_tasks(&config, &state, now);
        let ids: Vec<&str> = due.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["a-scan", "b-scan", "fim", "canary", "feed"]);

        // Mark scan tasks as recently run; only they become not-due.
        mark_ran(&mut state, "a-scan", now);
        mark_ran(&mut state, "b-scan", now - 50);
        let due = due_tasks(&config, &state, now);
        let ids: Vec<&str> = due.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["fim", "canary", "feed"]);
        assert!(!is_due(&config.tasks[0], Some(now), now));
        assert!(!is_due(&config.tasks[0], Some(now - 50), now));
        assert!(is_due(&config.tasks[0], Some(now - 100), now));

        // Disabled task never due.
        config.tasks[2].enabled = false;
        let due = due_tasks(&config, &state, now);
        assert!(!due.iter().any(|t| t.id == "fim"));
    }

    #[test]
    fn next_due_epoch_handles_never_run_and_saturation() {
        let t = task("scan", ScheduleKind::Scan, 100);
        assert_eq!(next_due_epoch(&t, None), 0);
        assert_eq!(next_due_epoch(&t, Some(50)), 150);
        assert_eq!(next_due_epoch(&t, Some(u64::MAX)), u64::MAX);
        assert!(is_due(&t, None, 0));
    }

    #[test]
    fn describe_task_covers_disabled_never_run_and_scheduled() {
        let t = task("scan-daily", ScheduleKind::Scan, 86_400);
        let never = describe_task(&t, None);
        assert!(never.contains("never run"), "{never}");
        let mut disabled = t.clone();
        disabled.enabled = false;
        assert!(describe_task(&disabled, Some(1)).contains("disabled"));
        let scheduled = describe_task(&t, Some(now_epoch().max(0) as u64 + 86_400));
        assert!(scheduled.contains("next due"), "{scheduled}");
    }

    #[test]
    fn plan_task_root_requirements_and_actions() {
        let scan = plan_task(&task("s", ScheduleKind::Scan, 60));
        assert!(scan.requires_root);
        assert_eq!(scan.action, "run read-only security scan");
        let fim = plan_task(&task("f", ScheduleKind::Fim, 60));
        assert!(fim.requires_root);
        assert_eq!(fim.action, "capture FIM snapshot and compare with baseline");
        let backup = plan_task(&task("b", ScheduleKind::RansomwareBackup, 60));
        assert!(backup.requires_root);
        assert_eq!(
            backup.action,
            "back up protected directories into bounded backup store"
        );
        let canary = plan_task(&task("c", ScheduleKind::CanaryCheck, 60));
        assert!(!canary.requires_root);
        assert_eq!(canary.action, "verify ransomware canary files");
        let feed = plan_task(&task("r", ScheduleKind::FeedRefresh, 60));
        assert!(!feed.requires_root);
        assert_eq!(feed.action, "check configured signed feed pack directory");
    }

    #[test]
    fn remove_and_upsert_tasks() {
        let mut config = ScheduleConfig::default();
        let count = config.tasks.len();
        let updated = ScheduleTask {
            id: "scan-daily".to_string(),
            kind: ScheduleKind::Scan,
            interval_secs: 43_200,
            enabled: false,
        };
        add_or_update_task(&mut config, updated.clone()).unwrap();
        assert_eq!(config.tasks.len(), count);
        let found = config.tasks.iter().find(|t| t.id == "scan-daily").unwrap();
        assert_eq!(found, &updated);

        assert!(remove_task(&mut config, "scan-daily"));
        assert!(!remove_task(&mut config, "scan-daily"));
        assert_eq!(config.tasks.len(), count - 1);
    }
}
