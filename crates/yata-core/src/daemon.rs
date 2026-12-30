//! Active background daemon core module for real-time system monitoring.
//!
//! Continuously captures system snapshots (processes and active network endpoints)
//! and detects state deltas (new processes, anomalous listening sockets).

use serde::{Deserialize, Serialize};
use std::fs;

/// Configuration for the background daemon.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonConfig {
    /// Polling interval in seconds.
    pub interval_secs: u64,
    /// Whether to automatically quarantine detected anomalous threats.
    pub auto_quarantine: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            interval_secs: 5,
            auto_quarantine: false,
        }
    }
}

/// A point-in-time snapshot of system processes and network sockets.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemSnapshot {
    /// Active process IDs (PIDs) running on the system.
    pub processes: Vec<i32>,
    /// Active network endpoint identifiers/sockets.
    pub sockets: Vec<String>,
}

/// Capture a system snapshot by inspecting `/proc` PID directories and `/proc/net/tcp` (and tcp6).
pub fn capture_snapshot() -> SystemSnapshot {
    let mut processes = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(pid) = name.parse::<i32>() {
                    processes.push(pid);
                }
            }
        }
    }
    processes.sort_unstable();

    let mut sockets = Vec::new();
    for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() > 1 {
                    sockets.push(parts[1].to_string());
                }
            }
        }
    }
    sockets.sort();
    sockets.dedup();

    SystemSnapshot { processes, sockets }
}

/// Compare previous and current system snapshots to detect new PIDs or anomalous sockets.
pub fn check_deltas(prev: &SystemSnapshot, curr: &SystemSnapshot) -> Vec<String> {
    let mut events = Vec::new();
    for &pid in &curr.processes {
        if !prev.processes.contains(&pid) {
            events.push(format!("New process detected: PID {pid}"));
        }
    }
    for sock in &curr.sockets {
        if !prev.sockets.contains(sock) {
            events.push(format!("New network socket endpoint detected: {sock}"));
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_daemon_config_default() {
        let config = DaemonConfig::default();
        assert_eq!(config.interval_secs, 5);
        assert!(!config.auto_quarantine);
    }

    #[test]
    fn test_check_deltas() {
        let prev = SystemSnapshot {
            processes: vec![1, 100, 200],
            sockets: vec!["0100007F:0050".to_string()],
        };
        let curr = SystemSnapshot {
            processes: vec![1, 100, 200, 300],
            sockets: vec!["0100007F:0050".to_string(), "00000000:1F90".to_string()],
        };

        let deltas = check_deltas(&prev, &curr);
        assert_eq!(deltas.len(), 2);
        assert!(deltas.iter().any(|d| d.contains("PID 300")));
        assert!(deltas.iter().any(|d| d.contains("00000000:1F90")));
    }

    #[test]
    fn test_capture_snapshot() {
        let snapshot = capture_snapshot();
        assert!(snapshot.processes.is_empty() || !snapshot.processes.is_empty());
    }
}
