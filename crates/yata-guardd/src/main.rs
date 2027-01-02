//! `yata-guardd`: privileged real-time protection service for Yata Guard.
//!
//! Uses Linux fanotify for execution permission checks and write-close
//! monitoring, with an honest monitor-only polling fallback when fanotify is
//! unavailable. Also watches new processes via `/proc`, enforces a persistent
//! allow/block policy, serves a Unix-socket IPC API for the CLI/GUI and writes
//! JSON Lines events plus an audit log. No external scanner or firewall tool
//! is invoked.

use clap::Parser;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use yata_core::realtime::{scan_single_file, ScanCache, ScanVerdict};
use yata_core::service::{
    append_event, load_policy, next_event_id, peer_uid, read_events, save_policy, write_status,
    Decision, EngineMode, GuardPolicy, PendingEvent, ServiceEvent, ServicePaths, ServiceRequest,
    ServiceResponse, ServiceStatus,
};
use yata_core::threat::ThreatHit;
use yata_core::util;

mod fanotify;
mod platform;

const RECENT_EVENT_CAP: usize = 500;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MONITOR_MAX_SCAN_PER_PASS: usize = 200;

static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Parser)]
#[command(
    name = "yata-guardd",
    version,
    about = "Yata Guard privileged real-time protection service"
)]
struct Args {
    /// Run in the foreground (the service always runs attached; accepted for systemd clarity)
    #[arg(long)]
    foreground: bool,
    /// Polling interval in seconds for monitor-only fallback and process checks
    #[arg(long, default_value_t = 2)]
    interval: u64,
    /// Disable fanotify and run in monitor-only polling mode
    #[arg(long)]
    no_fanotify: bool,
    /// Override the pending prompt timeout in seconds for this run
    #[arg(long)]
    prompt_timeout: Option<u64>,
}

extern "C" fn handle_signal(_signal: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

fn main() {
    let args = Args::parse();
    if let Err(message) = run(args) {
        eprintln!("yata-guardd: {message}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> Result<(), String> {
    let _ = args.foreground;
    if !util::is_root() {
        return Err(
            "real-time protection service must be run as root (try: sudo yata-guardd)".into(),
        );
    }

    let paths = ServicePaths::default_paths();
    paths.ensure_dirs()?;
    fs::set_permissions(&paths.runtime_dir, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("could not set runtime directory permissions: {e}"))?;

    let mut policy = load_policy(&paths.policy_path());
    if let Some(timeout) = args.prompt_timeout {
        policy.prompt_timeout_secs = timeout;
    }

    let mut fanotify_handle = None;
    let (mode, message) = if args.no_fanotify {
        (
            EngineMode::MonitorOnly,
            "fanotify disabled; monitor-only mode".to_string(),
        )
    } else {
        match fanotify::Fanotify::open() {
            Ok(fan) => {
                fanotify_handle = Some(fan);
                (
                    EngineMode::Fanotify,
                    "fanotify real-time protection active".to_string(),
                )
            }
            Err(err) => (
                EngineMode::MonitorOnly,
                format!("fanotify unavailable ({err}); monitor-only mode"),
            ),
        }
    };

    let status = ServiceStatus {
        pid: std::process::id(),
        version: yata_core::VERSION.to_string(),
        started_at: util::now_iso(),
        mode,
        paused: false,
        watched_roots: policy.watched_roots.clone(),
        events_total: 0,
        blocked_total: 0,
        prompted_total: 0,
        pending_count: 0,
        healthy: true,
        message: message.clone(),
        last_event_at: String::new(),
    };
    let shared = Arc::new(Mutex::new(Shared {
        policy,
        status,
        pending: HashMap::new(),
        recent_events: VecDeque::new(),
        cache: ScanCache::new(),
    }));

    let socket_path = paths.socket_path();
    match fs::symlink_metadata(&socket_path) {
        Ok(meta) if meta.file_type().is_dir() => {
            return Err(format!(
                "socket path {} is a directory",
                socket_path.display()
            ));
        }
        Ok(_) => {
            fs::remove_file(&socket_path)
                .map_err(|e| format!("could not remove stale socket: {e}"))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("could not inspect socket path: {e}")),
    }
    let listener = UnixListener::bind(&socket_path)
        .map_err(|e| format!("could not bind {}: {e}", socket_path.display()))?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("could not set socket permissions: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("could not set listener nonblocking: {e}"))?;

    // SAFETY: installing a simple async-signal-safe handler that only stores
    // into an AtomicBool.
    unsafe {
        let handler: extern "C" fn(libc::c_int) = handle_signal;
        let addr = handler as usize;
        libc::signal(libc::SIGTERM, addr);
        libc::signal(libc::SIGINT, addr);
    }

    let mode_label = mode.as_str();
    publish_event(
        &shared,
        &paths,
        make_event(
            "started",
            "",
            0,
            "info",
            "",
            "",
            "info",
            &format!("service started in {mode_label} mode: {message}"),
            "started",
            false,
        ),
    );

    let interval = Duration::from_secs(args.interval.max(1));
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    if let Some(fan) = fanotify_handle {
        let s = shared.clone();
        let p = paths.clone();
        handles.push(thread::spawn(move || run_fanotify(fan, s, p)));
    } else {
        let s = shared.clone();
        let p = paths.clone();
        handles.push(thread::spawn(move || run_monitor_watcher(s, p, interval)));
    }
    {
        let s = shared.clone();
        let p = paths.clone();
        handles.push(thread::spawn(move || run_process_monitor(s, p, interval)));
    }
    {
        let s = shared.clone();
        let p = paths.clone();
        handles.push(thread::spawn(move || {
            platform::run_firewall_guard(s, p, interval)
        }));
    }
    {
        let s = shared.clone();
        let p = paths.clone();
        handles.push(thread::spawn(move || {
            platform::run_platform_scheduler(s, p, interval)
        }));
    }
    {
        let s = shared.clone();
        let p = paths.clone();
        handles.push(thread::spawn(move || platform::run_local_api(s, p)));
    }

    let mut last_heartbeat = Instant::now();
    while !stop_requested() {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let s = shared.clone();
                let p = paths.clone();
                thread::spawn(move || handle_client(stream, s, p));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("yata-guardd: accept error: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
        if last_heartbeat.elapsed() >= Duration::from_secs(2) {
            last_heartbeat = Instant::now();
            let snapshot = {
                let mut s = lock_shared(&shared);
                s.refresh();
                s.status.clone()
            };
            let _ = write_status(&paths, &snapshot);
        }
    }

    STOP.store(true, Ordering::SeqCst);
    for handle in handles {
        let _ = handle.join();
    }
    let _ = fs::remove_file(&socket_path);

    publish_event(
        &shared,
        &paths,
        make_event(
            "stopped",
            "",
            0,
            "info",
            "",
            "",
            "info",
            "service stopped",
            "stopped",
            false,
        ),
    );
    let snapshot = {
        let mut s = lock_shared(&shared);
        s.status.healthy = false;
        s.status.message = "stopped".to_string();
        s.refresh();
        s.status.clone()
    };
    let _ = write_status(&paths, &snapshot);
    Ok(())
}

struct PendingSlot {
    info: PendingEvent,
    decision: Option<Decision>,
}

struct Shared {
    policy: GuardPolicy,
    status: ServiceStatus,
    pending: HashMap<String, PendingSlot>,
    recent_events: VecDeque<ServiceEvent>,
    cache: ScanCache,
}

impl Shared {
    fn refresh(&mut self) {
        self.status.pending_count = self.pending.len();
        self.status.watched_roots = self.policy.watched_roots.clone();
    }
}

fn lock_shared(shared: &Arc<Mutex<Shared>>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(|poison| poison.into_inner())
}

#[allow(clippy::too_many_arguments)]
fn make_event(
    kind: &str,
    path: &str,
    pid: i32,
    verdict: &str,
    threat_class: &str,
    rule: &str,
    severity: &str,
    note: &str,
    decision: &str,
    undoable: bool,
) -> ServiceEvent {
    ServiceEvent {
        id: next_event_id(),
        timestamp: util::now_iso(),
        kind: kind.to_string(),
        path: path.to_string(),
        pid,
        verdict: verdict.to_string(),
        threat_class: threat_class.to_string(),
        rule: rule.to_string(),
        severity: severity.to_string(),
        note: note.to_string(),
        decision: decision.to_string(),
        undoable,
    }
}

fn publish_event(
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    event: ServiceEvent,
) -> ServiceEvent {
    let _ = append_event(paths, &event);
    platform::forward_webhook_if_configured(paths, &event);
    let snapshot = {
        let mut s = lock_shared(shared);
        s.status.events_total = s.status.events_total.saturating_add(1);
        s.status.last_event_at = event.timestamp.clone();
        match event.kind.as_str() {
            "blocked" | "process_blocked" => {
                s.status.blocked_total = s.status.blocked_total.saturating_add(1);
            }
            "prompted" | "process_detected" => {
                s.status.prompted_total = s.status.prompted_total.saturating_add(1);
            }
            _ => {}
        }
        s.recent_events.push_back(event.clone());
        while s.recent_events.len() > RECENT_EVENT_CAP {
            s.recent_events.pop_front();
        }
        s.refresh();
        s.status.clone()
    };
    let _ = write_status(paths, &snapshot);
    event
}

fn strongest_hit(hits: &[ThreatHit]) -> Option<&ThreatHit> {
    hits.iter().max_by_key(|hit| hit.severity.weight())
}

fn hit_fields(hits: &[ThreatHit]) -> (String, String, String, String) {
    let Some(hit) = strongest_hit(hits) else {
        return (String::new(), String::new(), String::new(), String::new());
    };
    let note = if hits.len() > 1 {
        format!("{} (+{} more finding(s))", hit.note, hits.len() - 1)
    } else {
        hit.note.clone()
    };
    (
        hit.class.label().to_string(),
        hit.rule.clone(),
        hit.severity.label().to_ascii_lowercase(),
        note,
    )
}

fn is_mutating(req: &ServiceRequest) -> bool {
    matches!(
        req,
        ServiceRequest::Respond { .. }
            | ServiceRequest::AllowPath { .. }
            | ServiceRequest::BlockPath { .. }
            | ServiceRequest::UnblockPath { .. }
            | ServiceRequest::RemoveAllow { .. }
            | ServiceRequest::Undo { .. }
            | ServiceRequest::Pause
            | ServiceRequest::Resume
    )
}

fn request_action(req: &ServiceRequest) -> &'static str {
    match req {
        ServiceRequest::Status => "status",
        ServiceRequest::Events { .. } => "events",
        ServiceRequest::Pending => "pending",
        ServiceRequest::Respond { .. } => "respond",
        ServiceRequest::AllowPath { .. } => "allow_path",
        ServiceRequest::BlockPath { .. } => "block_path",
        ServiceRequest::UnblockPath { .. } => "unblock_path",
        ServiceRequest::RemoveAllow { .. } => "remove_allow",
        ServiceRequest::Undo { .. } => "undo",
        ServiceRequest::Pause => "pause",
        ServiceRequest::Resume => "resume",
        ServiceRequest::ScanPath { .. } => "scan_path",
    }
}

fn request_path(req: &ServiceRequest) -> Option<String> {
    match req {
        ServiceRequest::AllowPath { path }
        | ServiceRequest::BlockPath { path }
        | ServiceRequest::UnblockPath { path }
        | ServiceRequest::RemoveAllow { path }
        | ServiceRequest::ScanPath { path } => Some(path.clone()),
        _ => None,
    }
}

fn read_request_line(stream: &mut UnixStream) -> Result<Option<Vec<u8>>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_REQUEST_BYTES {
                    return Err("request exceeded 64 KiB limit".into());
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err("request timed out".into());
            }
            Err(e) => return Err(format!("could not read request: {e}")),
        }
    }
    if buf.is_empty() {
        return Ok(None);
    }
    if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        buf.truncate(pos);
    }
    while buf.last().is_some_and(|b| b.is_ascii_whitespace()) {
        buf.pop();
    }
    Ok(Some(buf))
}

fn handle_client(mut stream: UnixStream, shared: Arc<Mutex<Shared>>, paths: ServicePaths) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let requester_uid = peer_uid(&stream);
    let response = match read_request_line(&mut stream) {
        Ok(Some(bytes)) => match serde_json::from_slice::<ServiceRequest>(&bytes) {
            Ok(req) => handle_request(&shared, &paths, &req, requester_uid),
            Err(e) => ServiceResponse::fail(format!("invalid request: {e}")),
        },
        Ok(None) => return,
        Err(e) => ServiceResponse::fail(e),
    };
    if let Ok(mut json) = serde_json::to_string(&response) {
        json.push('\n');
        let _ = stream.write_all(json.as_bytes());
        let _ = stream.flush();
    }
}

fn handle_request(
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    req: &ServiceRequest,
    requester_uid: Option<u32>,
) -> ServiceResponse {
    if is_mutating(req) && requester_uid != Some(0) {
        let action = request_action(req);
        let path = request_path(req).unwrap_or_default();
        let note = format!(
            "denied mutating request '{action}' from uid {:?}: administrator privileges required",
            requester_uid
        );
        publish_event(
            shared,
            paths,
            make_event(
                "access_denied",
                &path,
                0,
                "denied",
                "",
                "peer-cred",
                "warning",
                &note,
                "rejected",
                false,
            ),
        );
        return ServiceResponse::fail("administrator privileges required");
    }

    match req {
        ServiceRequest::Status => {
            let status = {
                let mut s = lock_shared(shared);
                s.refresh();
                s.status.clone()
            };
            let mut response = ServiceResponse::succeed("running");
            response.status = Some(status);
            response
        }
        ServiceRequest::Events { limit } => {
            let events = read_events(&paths.events_path(), *limit);
            let mut response = ServiceResponse::succeed(format!("{} event(s)", events.len()));
            response.events = events;
            response
        }
        ServiceRequest::Pending => {
            let pending = {
                let mut s = lock_shared(shared);
                s.refresh();
                s.pending
                    .values()
                    .filter(|slot| slot.decision.is_none())
                    .map(|slot| slot.info.clone())
                    .collect::<Vec<_>>()
            };
            let mut response =
                ServiceResponse::succeed(format!("{} pending decision(s)", pending.len()));
            response.pending = pending;
            response
        }
        ServiceRequest::ScanPath { path } => {
            let scan = scan_single_file(Path::new(path));
            let message = match scan.verdict {
                ScanVerdict::Allow => "no threats detected",
                ScanVerdict::Prompt => "suspicious file; review recommended",
                ScanVerdict::Block => "threat detected",
            };
            let mut response = ServiceResponse::succeed(message);
            response.scan = Some(scan);
            response
        }
        ServiceRequest::Respond { id, decision } => {
            let mut s = lock_shared(shared);
            let Some((path, already_decided)) = s
                .pending
                .get(id)
                .map(|slot| (slot.info.path.clone(), slot.decision.is_some()))
            else {
                return ServiceResponse::fail(format!("pending decision not found: {id}"));
            };
            if already_decided {
                return ServiceResponse::fail("pending decision was already recorded");
            }
            if *decision == Decision::AllowPersistent {
                let mut new_policy = s.policy.clone();
                new_policy.add_allowed(path.clone());
                new_policy.remove_blocked(&path);
                if let Err(e) = save_policy(&paths.policy_path(), &new_policy) {
                    return ServiceResponse::fail(format!("could not save policy: {e}"));
                }
                s.policy = new_policy;
            }
            if let Some(slot) = s.pending.get_mut(id) {
                slot.decision = Some(*decision);
            }
            s.refresh();
            ServiceResponse::succeed(format!("decision recorded: {}", decision.as_str()))
        }
        ServiceRequest::AllowPath { path } => {
            if path.trim().is_empty() {
                return ServiceResponse::fail("path is required");
            }
            let policy = {
                let mut s = lock_shared(shared);
                let mut new_policy = s.policy.clone();
                new_policy.add_allowed(path.clone());
                new_policy.remove_blocked(path);
                if let Err(e) = save_policy(&paths.policy_path(), &new_policy) {
                    return ServiceResponse::fail(format!("could not save policy: {e}"));
                }
                s.policy = new_policy;
                s.refresh();
                s.policy.clone()
            };
            publish_event(
                shared,
                paths,
                make_event(
                    "policy",
                    path,
                    0,
                    "allow",
                    "",
                    "policy",
                    "info",
                    "path added to allow list",
                    "allow_path",
                    false,
                ),
            );
            let mut response = ServiceResponse::succeed(format!("allowed path: {path}"));
            response.policy = Some(policy);
            response
        }
        ServiceRequest::BlockPath { path } => {
            if path.trim().is_empty() {
                return ServiceResponse::fail("path is required");
            }
            let policy = {
                let mut s = lock_shared(shared);
                let mut new_policy = s.policy.clone();
                new_policy.add_blocked(path.clone());
                new_policy.remove_allowed(path);
                if let Err(e) = save_policy(&paths.policy_path(), &new_policy) {
                    return ServiceResponse::fail(format!("could not save policy: {e}"));
                }
                s.policy = new_policy;
                s.refresh();
                s.policy.clone()
            };
            publish_event(
                shared,
                paths,
                make_event(
                    "policy",
                    path,
                    0,
                    "block",
                    "",
                    "policy",
                    "info",
                    "path added to blocked list",
                    "block_path",
                    false,
                ),
            );
            let mut response = ServiceResponse::succeed(format!("blocked path: {path}"));
            response.policy = Some(policy);
            response
        }
        ServiceRequest::UnblockPath { path } => {
            let policy = {
                let mut s = lock_shared(shared);
                let mut new_policy = s.policy.clone();
                new_policy.remove_blocked(path);
                if let Err(e) = save_policy(&paths.policy_path(), &new_policy) {
                    return ServiceResponse::fail(format!("could not save policy: {e}"));
                }
                s.policy = new_policy;
                s.refresh();
                s.policy.clone()
            };
            publish_event(
                shared,
                paths,
                make_event(
                    "policy",
                    path,
                    0,
                    "allow",
                    "",
                    "policy",
                    "info",
                    "path removed from blocked list",
                    "unblock_path",
                    false,
                ),
            );
            let mut response = ServiceResponse::succeed(format!("unblocked path: {path}"));
            response.policy = Some(policy);
            response
        }
        ServiceRequest::RemoveAllow { path } => {
            let policy = {
                let mut s = lock_shared(shared);
                let mut new_policy = s.policy.clone();
                new_policy.remove_allowed(path);
                if let Err(e) = save_policy(&paths.policy_path(), &new_policy) {
                    return ServiceResponse::fail(format!("could not save policy: {e}"));
                }
                s.policy = new_policy;
                s.refresh();
                s.policy.clone()
            };
            publish_event(
                shared,
                paths,
                make_event(
                    "policy",
                    path,
                    0,
                    "info",
                    "",
                    "policy",
                    "info",
                    "path removed from allow list",
                    "remove_allow",
                    false,
                ),
            );
            let mut response = ServiceResponse::succeed(format!("removed allow path: {path}"));
            response.policy = Some(policy);
            response
        }
        ServiceRequest::Undo { id } => {
            let target = {
                let s = lock_shared(shared);
                s.recent_events
                    .iter()
                    .rev()
                    .find(|event| event.id == *id)
                    .cloned()
            };
            let Some(event) = target else {
                return ServiceResponse::fail(format!("event not found in recent history: {id}"));
            };
            if !event.undoable || event.kind != "blocked" || event.path.is_empty() {
                return ServiceResponse::fail("event is not undoable");
            }
            let policy = {
                let mut s = lock_shared(shared);
                let mut new_policy = s.policy.clone();
                new_policy.add_allowed(event.path.clone());
                new_policy.remove_blocked(&event.path);
                if let Err(e) = save_policy(&paths.policy_path(), &new_policy) {
                    return ServiceResponse::fail(format!("could not save policy: {e}"));
                }
                s.policy = new_policy;
                s.refresh();
                s.policy.clone()
            };
            publish_event(
                shared,
                paths,
                make_event(
                    "undo",
                    &event.path,
                    event.pid,
                    "allow",
                    "",
                    &event.rule,
                    "info",
                    &format!("undo of blocked event {}", event.id),
                    "allowed",
                    false,
                ),
            );
            let mut response = ServiceResponse::succeed(format!(
                "undid blocked event {} for {}",
                event.id, event.path
            ));
            response.policy = Some(policy);
            response
        }
        ServiceRequest::Pause => {
            {
                let mut s = lock_shared(shared);
                s.status.paused = true;
                s.refresh();
            }
            publish_event(
                shared,
                paths,
                make_event(
                    "paused",
                    "",
                    0,
                    "info",
                    "",
                    "service",
                    "info",
                    "real-time protection paused",
                    "paused",
                    false,
                ),
            );
            let status = {
                let mut s = lock_shared(shared);
                s.refresh();
                s.status.clone()
            };
            let mut response = ServiceResponse::succeed("protection paused");
            response.status = Some(status);
            response
        }
        ServiceRequest::Resume => {
            {
                let mut s = lock_shared(shared);
                s.status.paused = false;
                s.refresh();
            }
            publish_event(
                shared,
                paths,
                make_event(
                    "resumed",
                    "",
                    0,
                    "info",
                    "",
                    "service",
                    "info",
                    "real-time protection resumed",
                    "resumed",
                    false,
                ),
            );
            let status = {
                let mut s = lock_shared(shared);
                s.refresh();
                s.status.clone()
            };
            let mut response = ServiceResponse::succeed("protection resumed");
            response.status = Some(status);
            response
        }
    }
}

fn skip_runtime_path(path: &Path, current_exe: Option<&Path>) -> bool {
    let text = path.to_string_lossy();
    if text.starts_with("/proc/") || text.starts_with("/sys/") {
        return true;
    }
    if text.starts_with("/dev/") && !text.starts_with("/dev/shm/") {
        return true;
    }
    if current_exe.is_some_and(|exe| exe == path) {
        return true;
    }
    false
}

fn is_high_risk_write_path(path: &Path) -> bool {
    for root in ["/tmp", "/var/tmp", "/dev/shm", "/run/media", "/media"] {
        if path.starts_with(root) {
            return true;
        }
    }
    if let Ok(rest) = path.strip_prefix("/home") {
        let mut comps = rest.components();
        if let Some(Component::Normal(_user)) = comps.next() {
            if let Some(Component::Normal(leaf)) = comps.next() {
                let leaf = leaf.to_string_lossy();
                if leaf == "Downloads" || leaf == "Desktop" {
                    return true;
                }
            }
        }
    }
    false
}

fn run_fanotify(fan: fanotify::Fanotify, shared: Arc<Mutex<Shared>>, paths: ServicePaths) {
    let mut buf = vec![0u8; 64 * 1024];
    while !stop_requested() {
        match fan.read(&mut buf) {
            Ok(0) => thread::sleep(Duration::from_millis(15)),
            Ok(n) => {
                for raw in fanotify::parse_events(&buf[..n]) {
                    if raw.mask & fanotify::FAN_Q_OVERFLOW != 0 {
                        publish_event(
                            &shared,
                            &paths,
                            make_event(
                                "system",
                                "",
                                raw.pid,
                                "warning",
                                "",
                                "fanotify-overflow",
                                "warning",
                                "fanotify event queue overflow; some events may have been missed",
                                "warning",
                                false,
                            ),
                        );
                        if raw.fd >= 0 {
                            unsafe {
                                libc::close(raw.fd);
                            }
                        }
                        continue;
                    }
                    if raw.mask & fanotify::FAN_FS_ERROR != 0 {
                        eprintln!("yata-guardd: warning: fanotify filesystem error event received");
                        if raw.fd >= 0 {
                            unsafe {
                                libc::close(raw.fd);
                            }
                        }
                        continue;
                    }
                    if raw.fd < 0 {
                        continue;
                    }
                    let is_permission = raw.mask & fanotify::FAN_OPEN_EXEC_PERM != 0;
                    let path = match fs::read_link(format!("/proc/self/fd/{}", raw.fd)) {
                        Ok(path) => path,
                        Err(_) => {
                            // Internal lookup error: never leave a permission
                            // event unanswered; allow to avoid bricking exec.
                            if is_permission {
                                fan.respond(raw.fd, true);
                            }
                            unsafe {
                                libc::close(raw.fd);
                            }
                            continue;
                        }
                    };
                    if is_permission {
                        process_exec_permission(&fan, &shared, &paths, raw.fd, raw.pid, &path);
                        unsafe {
                            libc::close(raw.fd);
                        }
                    } else {
                        unsafe {
                            libc::close(raw.fd);
                        }
                        if raw.mask & fanotify::FAN_CLOSE_WRITE != 0 {
                            process_close_write(&shared, &paths, raw.pid, &path);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("yata-guardd: fanotify read error: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn process_exec_permission(
    fan: &fanotify::Fanotify,
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    event_fd: i32,
    pid: i32,
    path: &Path,
) {
    let paused = {
        let mut s = lock_shared(shared);
        s.refresh();
        s.status.paused
    };
    if paused {
        fan.respond(event_fd, true);
        return;
    }
    let current_exe = std::env::current_exe().ok();
    if skip_runtime_path(path, current_exe.as_deref()) {
        fan.respond(event_fd, true);
        return;
    }
    let policy = {
        let s = lock_shared(shared);
        s.policy.clone()
    };
    if !policy.is_watched(path) || policy.is_excluded(path) || policy.is_allowed(path) {
        fan.respond(event_fd, true);
        return;
    }
    let path_text = path.to_string_lossy().into_owned();
    if policy.is_blocked(path) {
        fan.respond(event_fd, false);
        publish_event(
            shared,
            paths,
            make_event(
                "blocked",
                &path_text,
                pid,
                "block",
                "",
                "policy-block",
                "high",
                "path is on the blocked list",
                "policy_block",
                true,
            ),
        );
        return;
    }
    let scan = {
        let mut s = lock_shared(shared);
        s.cache.scan_cached(path)
    };
    match scan.verdict {
        ScanVerdict::Allow => {
            fan.respond(event_fd, true);
        }
        ScanVerdict::Block if policy.auto_block_confirmed => {
            fan.respond(event_fd, false);
            let (class, rule, severity, note) = hit_fields(&scan.hits);
            publish_event(
                shared,
                paths,
                make_event(
                    "blocked",
                    &path_text,
                    pid,
                    "block",
                    &class,
                    &rule,
                    &severity,
                    &note,
                    "auto-block",
                    true,
                ),
            );
        }
        _ => {
            prompt_exec_permission(fan, shared, paths, event_fd, pid, path, &policy, &scan);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prompt_exec_permission(
    fan: &fanotify::Fanotify,
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    event_fd: i32,
    pid: i32,
    path: &Path,
    policy: &GuardPolicy,
    scan: &yata_core::realtime::ProtectionScan,
) {
    let path_text = path.to_string_lossy().into_owned();
    let (class, rule, severity, note) = hit_fields(&scan.hits);
    let id = next_event_id();
    let timeout_secs = policy.prompt_timeout_secs;
    let info = PendingEvent {
        id: id.clone(),
        path: path_text.clone(),
        pid,
        rule: rule.clone(),
        severity: severity.clone(),
        threat_class: class.clone(),
        note: note.clone(),
        created_at: util::now_iso(),
        expires_in_ms: timeout_secs.saturating_mul(1000),
    };
    {
        let mut s = lock_shared(shared);
        s.pending.insert(
            id.clone(),
            PendingSlot {
                info,
                decision: None,
            },
        );
        s.refresh();
    }
    publish_event(
        shared,
        paths,
        make_event(
            "prompted", &path_text, pid, "prompt", &class, &rule, &severity, &note, "pending",
            false,
        ),
    );

    enum WaitOutcome {
        Waiting,
        Decision(Decision),
        Timeout,
        Missing,
        Stopping,
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let outcome = loop {
        if stop_requested() {
            break WaitOutcome::Stopping;
        }
        let check = {
            let mut s = lock_shared(shared);
            match s.pending.get(&id).map(|slot| slot.decision) {
                Some(Some(decision)) => {
                    s.pending.remove(&id);
                    s.refresh();
                    WaitOutcome::Decision(decision)
                }
                Some(None) => {
                    if Instant::now() >= deadline {
                        s.pending.remove(&id);
                        s.refresh();
                        WaitOutcome::Timeout
                    } else {
                        WaitOutcome::Waiting
                    }
                }
                None => {
                    s.refresh();
                    WaitOutcome::Missing
                }
            }
        };
        match check {
            WaitOutcome::Waiting => thread::sleep(Duration::from_millis(25)),
            other => break other,
        }
    };

    match outcome {
        WaitOutcome::Decision(Decision::AllowOnce) => {
            fan.respond(event_fd, true);
            publish_event(
                shared,
                paths,
                make_event(
                    "allowed_once",
                    &path_text,
                    pid,
                    "allow",
                    &class,
                    &rule,
                    &severity,
                    &note,
                    "allowed_once",
                    false,
                ),
            );
        }
        WaitOutcome::Decision(Decision::AllowPersistent) => {
            {
                let mut s = lock_shared(shared);
                if !s.policy.is_allowed(path) {
                    let mut new_policy = s.policy.clone();
                    new_policy.add_allowed(path_text.clone());
                    new_policy.remove_blocked(&path_text);
                    s.policy = new_policy;
                    s.refresh();
                    let _ = save_policy(&paths.policy_path(), &s.policy);
                }
            }
            fan.respond(event_fd, true);
            publish_event(
                shared,
                paths,
                make_event(
                    "allowed_persistent",
                    &path_text,
                    pid,
                    "allow",
                    &class,
                    &rule,
                    &severity,
                    &note,
                    "allowed_persistent",
                    false,
                ),
            );
        }
        WaitOutcome::Decision(Decision::Block) => {
            fan.respond(event_fd, false);
            publish_event(
                shared,
                paths,
                make_event(
                    "blocked",
                    &path_text,
                    pid,
                    "block",
                    &class,
                    &rule,
                    &severity,
                    &note,
                    "blocked_manual",
                    true,
                ),
            );
        }
        WaitOutcome::Decision(Decision::Defer) => {
            fan.respond(event_fd, false);
            publish_event(
                shared,
                paths,
                make_event(
                    "blocked",
                    &path_text,
                    pid,
                    "block",
                    &class,
                    &rule,
                    &severity,
                    &note,
                    "prompt_declined",
                    true,
                ),
            );
        }
        WaitOutcome::Timeout | WaitOutcome::Waiting => {
            fan.respond(event_fd, false);
            publish_event(
                shared,
                paths,
                make_event(
                    "blocked",
                    &path_text,
                    pid,
                    "block",
                    &class,
                    &rule,
                    &severity,
                    &note,
                    "blocked_timeout",
                    true,
                ),
            );
        }
        WaitOutcome::Missing => {
            fan.respond(event_fd, false);
            let timeout_note = if note.is_empty() {
                "pending prompt disappeared".to_string()
            } else {
                format!("{note}; pending prompt disappeared")
            };
            publish_event(
                shared,
                paths,
                make_event(
                    "blocked",
                    &path_text,
                    pid,
                    "block",
                    &class,
                    &rule,
                    &severity,
                    &timeout_note,
                    "blocked_timeout",
                    true,
                ),
            );
        }
        WaitOutcome::Stopping => {
            fan.respond(event_fd, false);
            let stop_note = if note.is_empty() {
                "service stopping".to_string()
            } else {
                format!("{note}; service stopping")
            };
            publish_event(
                shared,
                paths,
                make_event(
                    "blocked",
                    &path_text,
                    pid,
                    "block",
                    &class,
                    &rule,
                    &severity,
                    &stop_note,
                    "blocked_timeout",
                    true,
                ),
            );
        }
    }
}

fn process_close_write(shared: &Arc<Mutex<Shared>>, paths: &ServicePaths, pid: i32, path: &Path) {
    let current_exe = std::env::current_exe().ok();
    if skip_runtime_path(path, current_exe.as_deref()) {
        return;
    }
    let policy = {
        let s = lock_shared(shared);
        s.policy.clone()
    };
    if !policy.is_watched(path) || policy.is_excluded(path) || !is_high_risk_write_path(path) {
        return;
    }
    let scan = {
        let mut s = lock_shared(shared);
        s.cache.scan_cached(path)
    };
    let path_text = path.to_string_lossy().into_owned();
    if scan.verdict == ScanVerdict::Allow {
        let download = yata_core::web::scan_download(path);
        if !download.safe {
            let note = download
                .hits
                .first()
                .map(|hit| hit.note.clone())
                .filter(|note| !note.is_empty())
                .unwrap_or_else(|| download.verdict.clone());
            let rule = format!("download-{}", download.verdict);
            publish_event(
                shared,
                paths,
                make_event(
                    "download_suspicious",
                    &path_text,
                    pid,
                    &download.verdict,
                    "Download",
                    &rule,
                    "medium",
                    &note,
                    "monitor",
                    false,
                ),
            );
        }
        return;
    }
    let (class, rule, severity, note) = hit_fields(&scan.hits);
    publish_event(
        shared,
        paths,
        make_event(
            "detected",
            &path_text,
            pid,
            scan.verdict.as_str(),
            &class,
            &rule,
            &severity,
            &note,
            "monitor",
            false,
        ),
    );
}

fn sleep_interruptible(duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop_requested() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep(
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(100)),
        );
    }
}

fn high_risk_scan_dirs(policy: &GuardPolicy) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for raw in &policy.watched_roots {
        let root = PathBuf::from(raw);
        if root == Path::new("/home") {
            if let Ok(entries) = fs::read_dir("/home") {
                for entry in entries.flatten() {
                    if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        for leaf in ["Downloads", "Desktop"] {
                            let dir = entry.path().join(leaf);
                            if dir.is_dir() {
                                dirs.push(dir);
                            }
                        }
                    }
                }
            }
            continue;
        }
        if is_high_risk_write_path(&root) {
            if root.is_dir() {
                dirs.push(root);
            }
            continue;
        }
        if root.starts_with("/home") {
            for leaf in ["Downloads", "Desktop"] {
                let dir = root.join(leaf);
                if dir.is_dir() {
                    dirs.push(dir);
                }
            }
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

fn collect_files(dir: &Path, depth: usize, max_depth: usize, cap: usize, out: &mut Vec<PathBuf>) {
    if out.len() >= cap {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if out.len() >= cap {
            break;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if depth < max_depth {
                collect_files(&entry.path(), depth + 1, max_depth, cap, out);
            }
        } else if file_type.is_file() {
            out.push(entry.path());
        }
    }
}

fn run_monitor_watcher(shared: Arc<Mutex<Shared>>, paths: ServicePaths, interval: Duration) {
    let mut seen: HashMap<PathBuf, (u64, i64, i64, u64)> = HashMap::new();
    let current_exe = std::env::current_exe().ok();
    while !stop_requested() {
        sleep_interruptible(interval);
        if stop_requested() {
            break;
        }
        let policy = {
            let s = lock_shared(&shared);
            s.policy.clone()
        };
        let dirs = high_risk_scan_dirs(&policy);
        let mut files = Vec::new();
        for dir in &dirs {
            let mut local = Vec::new();
            collect_files(dir, 0, 2, 2000, &mut local);
            files.extend(local);
            if files.len() >= 6000 {
                break;
            }
        }
        files.sort();
        files.dedup();
        let mut scanned = 0usize;
        for file in files {
            if stop_requested() || scanned >= MONITOR_MAX_SCAN_PER_PASS {
                break;
            }
            if skip_runtime_path(&file, current_exe.as_deref()) {
                continue;
            }
            if !policy.is_watched(&file)
                || policy.is_excluded(&file)
                || !is_high_risk_write_path(&file)
            {
                continue;
            }
            let Ok(meta) = fs::metadata(&file) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let sig = (meta.len(), meta.mtime(), meta.mtime_nsec(), meta.ino());
            if seen.get(&file) == Some(&sig) {
                continue;
            }
            seen.insert(file.clone(), sig);
            scanned += 1;
            let scan = {
                let mut s = lock_shared(&shared);
                s.cache.scan_cached(&file)
            };
            if scan.verdict == ScanVerdict::Allow {
                continue;
            }
            let (class, rule, severity, note) = hit_fields(&scan.hits);
            let path_text = file.to_string_lossy().into_owned();
            publish_event(
                &shared,
                &paths,
                make_event(
                    "detected",
                    &path_text,
                    0,
                    scan.verdict.as_str(),
                    &class,
                    &rule,
                    &severity,
                    &note,
                    "monitor",
                    false,
                ),
            );
        }
        if seen.len() > 16_384 {
            seen.clear();
        }
    }
}

fn snapshot_pids() -> HashSet<i32> {
    let mut pids = HashSet::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(pid) = name.parse::<i32>() {
                    pids.insert(pid);
                }
            }
        }
    }
    pids
}

fn run_process_monitor(shared: Arc<Mutex<Shared>>, paths: ServicePaths, interval: Duration) {
    // Seed with currently running processes so startup does not scan or kill
    // pre-existing programs; only newly spawned processes are evaluated.
    let mut seen = snapshot_pids();
    let self_pid = std::process::id() as i32;
    let parent_pid = unsafe { libc::getppid() };
    let current_exe = std::env::current_exe().ok();
    while !stop_requested() {
        sleep_interruptible(interval);
        if stop_requested() {
            break;
        }
        let (monitor_enabled, paused) = {
            let s = lock_shared(&shared);
            (s.policy.monitor_processes, s.status.paused)
        };
        let current = snapshot_pids();
        let mut new_pids: Vec<i32> = current.difference(&seen).copied().collect();
        new_pids.sort_unstable();
        // Always update the snapshot, even while paused/disabled, so processes
        // started during that window are not treated as new after resuming.
        seen = current;
        if !monitor_enabled || paused {
            continue;
        }
        for pid in new_pids {
            if stop_requested() {
                break;
            }
            if pid <= 1 || pid == self_pid || pid == parent_pid {
                continue;
            }
            let exe_link = format!("/proc/{pid}/exe");
            let Ok(target) = fs::read_link(&exe_link) else {
                continue;
            };
            if target.to_string_lossy().ends_with(" (deleted)") {
                continue;
            }
            let Ok(exe) = fs::canonicalize(&target) else {
                continue;
            };
            if skip_runtime_path(&exe, current_exe.as_deref()) {
                continue;
            }
            let Ok(meta) = fs::metadata(&exe) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let policy = {
                let s = lock_shared(&shared);
                s.policy.clone()
            };
            if !policy.is_watched(&exe) || policy.is_excluded(&exe) || policy.is_allowed(&exe) {
                continue;
            }
            let blocked_by_policy = policy.is_blocked(&exe);
            let (verdict, hits) = if blocked_by_policy {
                (ScanVerdict::Block, Vec::new())
            } else {
                let scan = {
                    let mut s = lock_shared(&shared);
                    s.cache.scan_cached(&exe)
                };
                (scan.verdict, scan.hits)
            };
            let (class, rule, severity, note) = if blocked_by_policy {
                (
                    String::new(),
                    "policy-block".to_string(),
                    "high".to_string(),
                    "path is on the blocked list".to_string(),
                )
            } else {
                hit_fields(&hits)
            };
            let exe_text = exe.to_string_lossy().into_owned();
            match verdict {
                ScanVerdict::Allow => {}
                ScanVerdict::Block if policy.auto_block_confirmed => {
                    // Guard against PID reuse: verify the executable path is
                    // still identical immediately before sending SIGKILL.
                    let still_same = fs::read_link(&exe_link)
                        .ok()
                        .and_then(|path| fs::canonicalize(path).ok())
                        .as_deref()
                        == Some(exe.as_path());
                    if !still_same {
                        continue;
                    }
                    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
                    if rc == 0 {
                        publish_event(
                            &shared,
                            &paths,
                            make_event(
                                "process_blocked",
                                &exe_text,
                                pid,
                                "block",
                                &class,
                                &rule,
                                &severity,
                                &note,
                                "killed",
                                false,
                            ),
                        );
                    } else {
                        let err = io::Error::last_os_error();
                        let fail_note = if note.is_empty() {
                            format!("could not kill process: {err}")
                        } else {
                            format!("{note}; could not kill process: {err}")
                        };
                        publish_event(
                            &shared,
                            &paths,
                            make_event(
                                "process_detected",
                                &exe_text,
                                pid,
                                "block",
                                &class,
                                &rule,
                                &severity,
                                &fail_note,
                                "kill_failed",
                                false,
                            ),
                        );
                    }
                }
                ScanVerdict::Block | ScanVerdict::Prompt => {
                    publish_event(
                        &shared,
                        &paths,
                        make_event(
                            "process_detected",
                            &exe_text,
                            pid,
                            "prompt",
                            &class,
                            &rule,
                            &severity,
                            &note,
                            "prompted",
                            false,
                        ),
                    );
                }
            }
        }
    }
}
