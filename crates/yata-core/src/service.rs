//! Shared IPC protocol, persistent policy and event-log helpers for the
//! privileged `yata-guardd` real-time protection service.
//!
//! Everything here is pure data and local filesystem I/O so both the service
//! and unprivileged clients (`yata-cli protection ...` or a GUI) can reuse the
//! same types without touching privileged operations.

use crate::realtime::ProtectionScan;
use crate::util;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const READ_TAIL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Filesystem locations used by the protection service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePaths {
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub policy_dir: PathBuf,
}

impl ServicePaths {
    /// Default system paths, with environment overrides for tests/packaging.
    pub fn default_paths() -> Self {
        Self {
            runtime_dir: env_path("YATA_GUARD_RUNTIME_DIR", "/run/yata-guard"),
            state_dir: env_path("YATA_GUARD_STATE_DIR", "/var/lib/yata-guard"),
            policy_dir: env_path("YATA_GUARD_POLICY_DIR", "/etc/yata-guard"),
        }
    }

    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir.join("guardd.sock")
    }

    pub fn events_path(&self) -> PathBuf {
        self.state_dir.join("events.jsonl")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    pub fn state_path(&self) -> PathBuf {
        self.state_dir.join("service.json")
    }

    pub fn policy_path(&self) -> PathBuf {
        self.policy_dir.join("policy.json")
    }

    /// Create runtime, state and policy directories (best effort on errors).
    pub fn ensure_dirs(&self) -> Result<(), String> {
        for dir in [&self.runtime_dir, &self.state_dir, &self.policy_dir] {
            fs::create_dir_all(dir)
                .map_err(|e| format!("could not create {}: {e}", dir.display()))?;
        }
        Ok(())
    }
}

fn env_path(key: &str, default: &str) -> PathBuf {
    match std::env::var_os(key) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(default),
    }
}

fn entry_matches(entry: &str, path: &str) -> bool {
    if entry.ends_with('/') {
        path.starts_with(entry)
    } else {
        path == entry
    }
}

/// Persistent real-time protection policy.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GuardPolicy {
    pub allowed_paths: Vec<String>,
    pub blocked_paths: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub watched_roots: Vec<String>,
    pub prompt_timeout_secs: u64,
    pub auto_block_confirmed: bool,
    pub monitor_processes: bool,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            allowed_paths: Vec::new(),
            blocked_paths: Vec::new(),
            excluded_paths: Vec::new(),
            watched_roots: vec![
                "/home".to_string(),
                "/tmp".to_string(),
                "/var/tmp".to_string(),
                "/dev/shm".to_string(),
                "/run/media".to_string(),
                "/media".to_string(),
            ],
            prompt_timeout_secs: 20,
            auto_block_confirmed: true,
            monitor_processes: true,
        }
    }
}

impl GuardPolicy {
    fn path_text(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    /// True when `path` falls under any configured watched root.
    pub fn is_watched(&self, path: &Path) -> bool {
        let text = Self::path_text(path);
        self.watched_roots.iter().any(|root| {
            let root = root.trim_end_matches('/');
            if root.is_empty() {
                return true;
            }
            text == root || text.starts_with(&format!("{root}/"))
        })
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        let text = Self::path_text(path);
        self.excluded_paths
            .iter()
            .any(|entry| entry_matches(entry, &text))
    }

    pub fn is_allowed(&self, path: &Path) -> bool {
        let text = Self::path_text(path);
        self.allowed_paths
            .iter()
            .any(|entry| entry_matches(entry, &text))
    }

    pub fn is_blocked(&self, path: &Path) -> bool {
        let text = Self::path_text(path);
        self.blocked_paths
            .iter()
            .any(|entry| entry_matches(entry, &text))
    }

    pub fn add_allowed(&mut self, path: impl Into<String>) {
        let path = path.into();
        if !self.allowed_paths.contains(&path) {
            self.allowed_paths.push(path);
        }
    }

    pub fn remove_allowed(&mut self, path: &str) {
        self.allowed_paths.retain(|entry| entry != path);
    }

    pub fn add_blocked(&mut self, path: impl Into<String>) {
        let path = path.into();
        if !self.blocked_paths.contains(&path) {
            self.blocked_paths.push(path);
        }
    }

    pub fn remove_blocked(&mut self, path: &str) {
        self.blocked_paths.retain(|entry| entry != path);
    }
}

/// Load the policy file, returning defaults when missing or unreadable/invalid.
pub fn load_policy(path: &Path) -> GuardPolicy {
    let Some(text) = util::read_text(path) else {
        return GuardPolicy::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Persist the policy atomically, creating parent directories as needed.
pub fn save_policy(path: &Path, policy: &GuardPolicy) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
    }
    let mut text = serde_json::to_string_pretty(policy)
        .map_err(|e| format!("could not serialize policy: {e}"))?;
    text.push('\n');
    util::write_atomic(path, &text).map_err(|e| format!("could not write policy: {e}"))
}

/// Runtime engine mode reported by the service.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineMode {
    Fanotify,
    MonitorOnly,
}

impl EngineMode {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineMode::Fanotify => "fanotify",
            EngineMode::MonitorOnly => "monitor_only",
        }
    }
}

/// Live service status snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceStatus {
    pub pid: u32,
    pub version: String,
    pub started_at: String,
    pub mode: EngineMode,
    pub paused: bool,
    pub watched_roots: Vec<String>,
    pub events_total: u64,
    pub blocked_total: u64,
    pub prompted_total: u64,
    pub pending_count: usize,
    pub healthy: bool,
    pub message: String,
    pub last_event_at: String,
}

/// One protection/policy/service event stored in `events.jsonl`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceEvent {
    pub id: String,
    pub timestamp: String,
    pub kind: String,
    pub path: String,
    pub pid: i32,
    pub verdict: String,
    pub threat_class: String,
    pub rule: String,
    pub severity: String,
    pub note: String,
    pub decision: String,
    pub undoable: bool,
}

/// A pending operator decision for a prompted execution.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingEvent {
    pub id: String,
    pub path: String,
    pub pid: i32,
    pub rule: String,
    pub severity: String,
    pub threat_class: String,
    pub note: String,
    pub created_at: String,
    pub expires_in_ms: u64,
}

/// Operator decision for a pending prompt.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    AllowOnce,
    AllowPersistent,
    Block,
    Defer,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::AllowOnce => "allow_once",
            Decision::AllowPersistent => "allow_persistent",
            Decision::Block => "block",
            Decision::Defer => "defer",
        }
    }
}

/// IPC request sent as one JSON line to the service socket.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ServiceRequest {
    Status,
    Events { limit: usize },
    Pending,
    Respond { id: String, decision: Decision },
    AllowPath { path: String },
    BlockPath { path: String },
    UnblockPath { path: String },
    RemoveAllow { path: String },
    Undo { id: String },
    Pause,
    Resume,
    ScanPath { path: String },
}

/// IPC response sent as one JSON line back to a client.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceResponse {
    pub ok: bool,
    pub message: String,
    pub status: Option<ServiceStatus>,
    pub events: Vec<ServiceEvent>,
    pub pending: Vec<PendingEvent>,
    pub scan: Option<ProtectionScan>,
    pub policy: Option<GuardPolicy>,
}

impl ServiceResponse {
    pub fn new(ok: bool, message: impl Into<String>) -> Self {
        Self {
            ok,
            message: message.into(),
            status: None,
            events: Vec::new(),
            pending: Vec::new(),
            scan: None,
            policy: None,
        }
    }

    pub fn succeed(message: impl Into<String>) -> Self {
        Self::new(true, message)
    }

    pub fn fail(message: impl Into<String>) -> Self {
        Self::new(false, message)
    }
}

static EVENT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generate a process-unique event/pending identifier.
pub fn next_event_id() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let counter = EVENT_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("ev-{}-{}-{counter}", now.as_secs(), now.subsec_nanos())
}

fn ensure_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn append_line(path: &Path, line: &str) -> Result<(), String> {
    ensure_parent(path)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("could not open {}: {e}", path.display()))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("could not flush {}: {e}", path.display()))
}

/// Append an event to `events.jsonl` and a compact audit line to `audit.jsonl`.
pub fn append_event(paths: &ServicePaths, event: &ServiceEvent) -> Result<(), String> {
    let mut json = serde_json::to_string(event)
        .map_err(|e| format!("could not serialize service event: {e}"))?;
    json.push('\n');
    append_line(&paths.events_path(), &json)?;
    let audit = format!(
        "{} kind={} path={} decision={}\n",
        event.timestamp, event.kind, event.path, event.decision
    );
    append_line(&paths.audit_path(), &audit)
}

/// Read up to the last `limit` valid events from a JSON Lines event log.
pub fn read_events(path: &Path, limit: usize) -> Vec<ServiceEvent> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let tail = len.min(READ_TAIL_BYTES);
    if file.seek(SeekFrom::End(-(tail as i64))).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(tail as usize);
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let data = if len > tail {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => return Vec::new(),
        }
    } else {
        &buf[..]
    };
    let mut events = Vec::new();
    for raw in data.split(|&b| b == b'\n') {
        let line = raw.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if let Ok(event) = serde_json::from_slice::<ServiceEvent>(line) {
            events.push(event);
        }
    }
    if events.len() > limit {
        let skip = events.len() - limit;
        events.drain(..skip);
    }
    events
}

/// Atomically persist the service status state file.
pub fn write_status(paths: &ServicePaths, status: &ServiceStatus) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(status)
        .map_err(|e| format!("could not serialize service status: {e}"))?;
    text.push('\n');
    util::write_atomic(&paths.state_path(), &text)
        .map_err(|e| format!("could not write service status: {e}"))
}

/// Read the last persisted service status, if present and valid.
pub fn read_status(paths: &ServicePaths) -> Option<ServiceStatus> {
    let text = util::read_text(paths.state_path())?;
    serde_json::from_str(&text).ok()
}

/// Send one request over the Unix socket and parse the one-line response.
pub fn send_request(
    socket_path: &Path,
    req: &ServiceRequest,
    timeout: Duration,
) -> Result<ServiceResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("could not connect to {}: {e}", socket_path.display()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("could not set write timeout: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("could not set read timeout: {e}"))?;

    let mut payload =
        serde_json::to_string(req).map_err(|e| format!("could not serialize request: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("could not send request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("could not flush request: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_RESPONSE_BYTES {
                    return Err("service response exceeded 4 MiB limit".into());
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("could not read response: {e}")),
        }
    }
    if buf.is_empty() {
        return Err("service closed the connection without a response".into());
    }
    let line = match buf.iter().position(|&b| b == b'\n') {
        Some(pos) => &buf[..pos],
        None => &buf[..],
    };
    serde_json::from_slice(line).map_err(|e| format!("invalid service response: {e}"))
}

/// Convenience wrapper using the default socket path and a 5 second timeout.
pub fn socket_request(
    paths: &ServicePaths,
    req: &ServiceRequest,
) -> Result<ServiceResponse, String> {
    send_request(&paths.socket_path(), req, Duration::from_secs(5))
}

/// Read the kernel-authenticated peer uid of a connected Unix socket, if any.
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || (len as usize) < std::mem::size_of::<libc::ucred>() {
        return None;
    }
    Some(cred.uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realtime::{ProtectionScan, ScanVerdict};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("yata-service-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn policy_path_matching_and_dedupe() {
        let mut policy = GuardPolicy::default();
        assert!(policy.is_watched(Path::new("/home/alice/file")));
        assert!(policy.is_watched(Path::new("/tmp/x")));
        assert!(!policy.is_watched(Path::new("/usr/bin/true")));

        policy.add_allowed("/tmp/exact");
        policy.add_allowed("/tmp/exact");
        policy.add_allowed("/tmp/dir/");
        assert_eq!(policy.allowed_paths.len(), 2);
        assert!(policy.is_allowed(Path::new("/tmp/exact")));
        assert!(!policy.is_allowed(Path::new("/tmp/exact/child")));
        assert!(policy.is_allowed(Path::new("/tmp/dir/child")));

        policy.add_blocked("/tmp/blocked");
        policy.add_blocked("/tmp/blocked");
        assert!(policy.is_blocked(Path::new("/tmp/blocked")));
        assert!(!policy.is_blocked(Path::new("/tmp/blocked/child")));
        policy.remove_blocked("/tmp/blocked");
        assert!(!policy.is_blocked(Path::new("/tmp/blocked")));

        policy.excluded_paths.push("/tmp/cache/".into());
        assert!(policy.is_excluded(Path::new("/tmp/cache/file")));
        assert!(!policy.is_excluded(Path::new("/tmp/cache2/file")));

        policy.remove_allowed("/tmp/dir/");
        assert!(!policy.is_allowed(Path::new("/tmp/dir/child")));
    }

    #[test]
    fn policy_save_and_load_roundtrip() {
        let root = temp_root("policy");
        let paths = ServicePaths {
            runtime_dir: root.join("run"),
            state_dir: root.join("state"),
            policy_dir: root.join("etc"),
        };
        let path = paths.policy_path();
        assert_eq!(load_policy(&path), GuardPolicy::default());

        let mut policy = GuardPolicy::default();
        policy.add_allowed("/home/alice/bin/");
        policy.add_blocked("/tmp/bad");
        policy.excluded_paths.push("/home/alice/.cache/".into());
        policy.prompt_timeout_secs = 7;
        policy.auto_block_confirmed = false;
        policy.monitor_processes = false;
        save_policy(&path, &policy).unwrap();
        let loaded = load_policy(&path);
        assert_eq!(loaded, policy);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn request_json_roundtrip_every_variant() {
        let requests = vec![
            ServiceRequest::Status,
            ServiceRequest::Events { limit: 25 },
            ServiceRequest::Pending,
            ServiceRequest::Respond {
                id: "ev-1".into(),
                decision: Decision::AllowOnce,
            },
            ServiceRequest::Respond {
                id: "ev-2".into(),
                decision: Decision::AllowPersistent,
            },
            ServiceRequest::Respond {
                id: "ev-3".into(),
                decision: Decision::Block,
            },
            ServiceRequest::Respond {
                id: "ev-4".into(),
                decision: Decision::Defer,
            },
            ServiceRequest::AllowPath {
                path: "/tmp/ok".into(),
            },
            ServiceRequest::BlockPath {
                path: "/tmp/bad".into(),
            },
            ServiceRequest::UnblockPath {
                path: "/tmp/bad".into(),
            },
            ServiceRequest::RemoveAllow {
                path: "/tmp/ok".into(),
            },
            ServiceRequest::Undo { id: "ev-5".into() },
            ServiceRequest::Pause,
            ServiceRequest::Resume,
            ServiceRequest::ScanPath {
                path: "/tmp/file".into(),
            },
        ];
        for req in requests {
            let json = serde_json::to_string(&req).unwrap();
            let parsed: ServiceRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, req, "roundtrip failed for {json}");
        }
        let json = serde_json::to_string(&ServiceRequest::ScanPath {
            path: "/tmp/file".into(),
        })
        .unwrap();
        assert_eq!(json, r#"{"action":"scan_path","path":"/tmp/file"}"#);
        let json = serde_json::to_string(&ServiceRequest::Respond {
            id: "p1".into(),
            decision: Decision::AllowPersistent,
        })
        .unwrap();
        assert!(json.contains(r#""action":"respond""#));
        assert!(json.contains(r#""decision":"allow_persistent""#));
    }

    #[test]
    fn response_json_roundtrip() {
        let response = ServiceResponse {
            ok: true,
            message: "ok".into(),
            status: Some(ServiceStatus {
                pid: 42,
                version: "0.1.0".into(),
                started_at: "2026-01-01T00:00:00Z".into(),
                mode: EngineMode::MonitorOnly,
                paused: false,
                watched_roots: vec!["/tmp".into()],
                events_total: 3,
                blocked_total: 1,
                prompted_total: 1,
                pending_count: 0,
                healthy: true,
                message: "test".into(),
                last_event_at: "2026-01-01T00:00:01Z".into(),
            }),
            events: vec![],
            pending: vec![],
            scan: Some(ProtectionScan {
                hits: vec![],
                verdict: ScanVerdict::Block,
            }),
            policy: Some(GuardPolicy::default()),
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: ServiceResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, response);
    }

    #[test]
    fn events_audit_and_status_files() {
        let root = temp_root("files");
        let paths = ServicePaths {
            runtime_dir: root.join("run"),
            state_dir: root.join("state"),
            policy_dir: root.join("etc"),
        };
        paths.ensure_dirs().unwrap();
        let first = ServiceEvent {
            id: next_event_id(),
            timestamp: "2026-01-01T00:00:00Z".into(),
            kind: "blocked".into(),
            path: "/tmp/a".into(),
            pid: 10,
            verdict: "block".into(),
            threat_class: "Virus".into(),
            rule: "eicar-test".into(),
            severity: "critical".into(),
            note: "test".into(),
            decision: "auto-block".into(),
            undoable: true,
        };
        let second = ServiceEvent {
            id: next_event_id(),
            timestamp: "2026-01-01T00:00:01Z".into(),
            kind: "detected".into(),
            path: "/tmp/b".into(),
            pid: 11,
            verdict: "prompt".into(),
            threat_class: "Suspicious".into(),
            rule: "test-rule".into(),
            severity: "medium".into(),
            note: "test2".into(),
            decision: "monitor".into(),
            undoable: false,
        };
        assert_ne!(first.id, second.id);
        append_event(&paths, &first).unwrap();
        append_event(&paths, &second).unwrap();
        let all = read_events(&paths.events_path(), 10);
        assert_eq!(all, vec![first.clone(), second.clone()]);
        let last = read_events(&paths.events_path(), 1);
        assert_eq!(last, vec![second]);
        let audit = fs::read_to_string(paths.audit_path()).unwrap();
        assert!(audit.contains("kind=blocked path=/tmp/a decision=auto-block"));
        assert!(audit.contains("2026-01-01T00:00:01Z kind=detected"));

        let status = ServiceStatus {
            pid: 99,
            version: "0.1.0".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            mode: EngineMode::Fanotify,
            paused: false,
            watched_roots: vec!["/tmp".into()],
            events_total: 2,
            blocked_total: 1,
            prompted_total: 0,
            pending_count: 0,
            healthy: true,
            message: "active".into(),
            last_event_at: "2026-01-01T00:00:01Z".into(),
        };
        write_status(&paths, &status).unwrap();
        assert_eq!(read_status(&paths), Some(status));
        let _ = fs::remove_dir_all(&root);
    }
}
