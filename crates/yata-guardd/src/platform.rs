//! Platform background subsystems for `yata-guardd`.
//!
//! Keeps firewall policy application/connection monitoring, the local HTTP
//! automation API, signed webhook forwarding and scheduled platform tasks
//! (canaries, FIM, ransomware backups, feed refresh, full scans) decoupled from
//! the fanotify hot path.

use crate::{handle_request, lock_shared, make_event, publish_event, Shared};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use yata_core::api::HttpResponse;
use yata_core::firewall::{self, FirewallAction, FirewallDirection, FirewallPolicy, FirewallRule};
use yata_core::schedule::{self, ScheduleKind};
use yata_core::service::{Decision, ServiceEvent, ServicePaths, ServiceRequest, ServiceResponse};
use yata_core::{api, feed, fim, ransomware, util};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 1_000_000;

fn append_audit_line(path: &Path, value: &serde_json::Value) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let Ok(mut line) = serde_json::to_string(value) else {
        return;
    };
    line.push('\n');
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
}

fn publish_warning(
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    kind: &str,
    rule: &str,
    note: &str,
) {
    publish_event(
        shared,
        paths,
        make_event(
            kind, "", 0, "warning", "", rule, "warning", note, "warning", false,
        ),
    );
}

// ---------------------------------------------------------------------------
// Webhook forwarding
// ---------------------------------------------------------------------------

/// Forward a published event to the configured signed webhook, if any.
///
/// Runs in a detached thread so slow endpoints never block fanotify permission
/// handling. Audit entries never include the webhook secret.
pub(crate) fn forward_webhook_if_configured(paths: &ServicePaths, event: &ServiceEvent) {
    let cfg = api::load_webhook_config(&api::webhook_config_path());
    if !api::should_forward(&cfg, event) {
        return;
    }
    let event = event.clone();
    let audit_path = paths.state_dir.join("webhook-audit.jsonl");
    thread::spawn(move || match api::send_webhook(&cfg, &event) {
        Ok(_status) => {}
        Err(error) => {
            append_audit_line(
                &audit_path,
                &serde_json::json!({
                    "timestamp": util::now_iso(),
                    "event_id": event.id,
                    "error": error,
                }),
            );
        }
    });
}

// ---------------------------------------------------------------------------
// Firewall guard
// ---------------------------------------------------------------------------

fn split_remote_endpoint(endpoint: &str) -> Option<(String, u16)> {
    let (host, port_text) = endpoint.rsplit_once(':')?;
    let port = port_text.parse::<u16>().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ip = host.parse::<std::net::IpAddr>().ok()?;
    Some((ip.to_string(), port))
}

pub(crate) fn run_firewall_guard(
    shared: Arc<Mutex<Shared>>,
    paths: ServicePaths,
    interval: Duration,
) {
    let policy_path = firewall::default_policy_path();
    let audit_path = paths.state_dir.join("firewall-audit.jsonl");
    let policy_every = Duration::from_secs(interval.as_secs().max(10));
    let scan_every = Duration::from_secs(interval.as_secs().saturating_mul(3).max(5));

    let mut policy = firewall::load_policy(&policy_path);
    let mut last_file_meta: Option<Option<(i64, i64, u64)>> = None;
    let mut last_policy_check: Option<Instant> = None;
    let mut last_policy_sig: Option<String> = None;
    let mut applied_enabled = false;
    let mut last_reported_failure: Option<String> = None;
    let mut app_augments: HashMap<String, FirewallRule> = HashMap::new();
    let mut applied_app_keys: HashSet<String> = HashSet::new();
    let mut failed_app_keys: HashSet<String> = HashSet::new();
    let mut seen_matches: HashSet<(String, String, String, i32)> = HashSet::new();
    let mut last_scan: Option<Instant> = None;

    while !crate::stop_requested() {
        let now = Instant::now();
        let file_meta = fs::metadata(&policy_path)
            .ok()
            .map(|meta| (meta.mtime(), meta.mtime_nsec(), meta.len()));
        let file_changed = last_file_meta.as_ref() != Some(&file_meta);
        let policy_due = last_policy_check
            .map(|checked| now.duration_since(checked) >= policy_every)
            .unwrap_or(true);

        if file_changed || policy_due {
            policy = firewall::load_policy(&policy_path);
            last_file_meta = Some(file_meta);
            last_policy_check = Some(now);

            if !policy.enabled {
                if applied_enabled {
                    match firewall::rollback_policy() {
                        Ok(message) => {
                            append_audit_line(
                                &audit_path,
                                &serde_json::json!({
                                    "timestamp": util::now_iso(),
                                    "action": "rollback",
                                    "ok": true,
                                    "message": message,
                                }),
                            );
                            last_reported_failure = None;
                        }
                        Err(err) => {
                            let fail_key = format!("rollback:{err}");
                            if last_reported_failure.as_deref() != Some(fail_key.as_str()) {
                                last_reported_failure = Some(fail_key);
                                append_audit_line(
                                    &audit_path,
                                    &serde_json::json!({
                                        "timestamp": util::now_iso(),
                                        "action": "rollback",
                                        "ok": false,
                                        "message": &err,
                                    }),
                                );
                                publish_event(
                                    &shared,
                                    &paths,
                                    make_event(
                                        "firewall_error",
                                        &policy_path.to_string_lossy(),
                                        0,
                                        "warning",
                                        "Firewall",
                                        "firewall-rollback",
                                        "warning",
                                        &format!("firewall policy rollback failed: {err}"),
                                        "error",
                                        false,
                                    ),
                                );
                            }
                        }
                    }
                    applied_enabled = false;
                    app_augments.clear();
                    applied_app_keys.clear();
                    failed_app_keys.clear();
                }
                if last_policy_sig.as_deref() != Some("<disabled>") {
                    last_policy_sig = Some("<disabled>".to_string());
                    last_reported_failure = None;
                    app_augments.clear();
                    applied_app_keys.clear();
                    failed_app_keys.clear();
                }
            } else {
                let sig =
                    serde_json::to_string(&policy).unwrap_or_else(|_| format!("{:?}", policy));
                if last_policy_sig.as_deref() != Some(sig.as_str()) {
                    match firewall::apply_policy(&policy) {
                        Ok(message) => {
                            last_policy_sig = Some(sig);
                            applied_enabled = true;
                            last_reported_failure = None;
                            app_augments.clear();
                            applied_app_keys.clear();
                            failed_app_keys.clear();
                            append_audit_line(
                                &audit_path,
                                &serde_json::json!({
                                    "timestamp": util::now_iso(),
                                    "action": "apply",
                                    "ok": true,
                                    "enabled": true,
                                    "rule_count": policy.rules.len(),
                                    "message": message,
                                }),
                            );
                        }
                        Err(err) => {
                            let fail_key = format!("apply:{sig}:{err}");
                            if last_reported_failure.as_deref() != Some(fail_key.as_str()) {
                                last_reported_failure = Some(fail_key);
                                append_audit_line(
                                    &audit_path,
                                    &serde_json::json!({
                                        "timestamp": util::now_iso(),
                                        "action": "apply",
                                        "ok": false,
                                        "enabled": true,
                                        "rule_count": policy.rules.len(),
                                        "message": &err,
                                    }),
                                );
                                publish_event(
                                    &shared,
                                    &paths,
                                    make_event(
                                        "firewall_error",
                                        &policy_path.to_string_lossy(),
                                        0,
                                        "warning",
                                        "Firewall",
                                        "firewall-apply",
                                        "warning",
                                        &format!("firewall policy apply failed: {err}"),
                                        "error",
                                        false,
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        let scan_due = last_scan
            .map(|scanned| now.duration_since(scanned) >= scan_every)
            .unwrap_or(true);
        if scan_due {
            last_scan = Some(now);
            let paused = {
                let s = lock_shared(&shared);
                s.status.paused
            };
            if policy.enabled && !paused {
                let matches = firewall::scan_connections(&policy);
                let active: HashSet<(String, String, String, i32)> = matches
                    .iter()
                    .map(|(conn, rule_id)| {
                        (
                            conn.remote_addr.clone(),
                            conn.protocol.clone(),
                            (*rule_id).clone(),
                            conn.pid.unwrap_or(0),
                        )
                    })
                    .collect();
                seen_matches.retain(|key| active.contains(key));

                for (conn, rule_id) in matches {
                    if crate::stop_requested() {
                        break;
                    }
                    let pid = conn.pid.unwrap_or(0);
                    let key = (
                        conn.remote_addr.clone(),
                        conn.protocol.clone(),
                        rule_id.clone(),
                        pid,
                    );
                    let mut note = format!(
                        "{} {} -> {} state={} app={}",
                        conn.protocol,
                        conn.local_addr,
                        conn.remote_addr,
                        conn.state,
                        conn.process.as_deref().unwrap_or("-")
                    );

                    if let Some(rule) = policy.rules.iter().find(|r| r.id == rule_id) {
                        if rule.app.is_some() {
                            if let Some((ip, port)) = split_remote_endpoint(&conn.remote_addr) {
                                let augment_id = format!("app-{}-{}-{}", rule_id, ip, port);
                                if !applied_app_keys.contains(&augment_id)
                                    && !failed_app_keys.contains(&augment_id)
                                {
                                    let augment_rule = FirewallRule {
                                        id: augment_id.clone(),
                                        action: FirewallAction::Block,
                                        direction: FirewallDirection::Outbound,
                                        target: ip,
                                        protocol: rule.protocol,
                                        port: Some(port),
                                        app: None,
                                        note: "dynamic app-scoped block".to_string(),
                                    };
                                    let mut augmented: FirewallPolicy = policy.clone();
                                    augmented.enabled = true;
                                    for existing in app_augments.values() {
                                        if !augmented
                                            .rules
                                            .iter()
                                            .any(|candidate| candidate.id == existing.id)
                                        {
                                            augmented.rules.push(existing.clone());
                                        }
                                    }
                                    augmented.upsert_rule(augment_rule.clone());
                                    match firewall::apply_policy(&augmented) {
                                        Ok(message) => {
                                            applied_enabled = true;
                                            applied_app_keys.insert(augment_id.clone());
                                            app_augments.insert(augment_id.clone(), augment_rule);
                                            append_audit_line(
                                                &audit_path,
                                                &serde_json::json!({
                                                    "timestamp": util::now_iso(),
                                                    "action": "augment",
                                                    "ok": true,
                                                    "rule_id": augment_id,
                                                    "message": message,
                                                }),
                                            );
                                        }
                                        Err(err) => {
                                            failed_app_keys.insert(augment_id.clone());
                                            append_audit_line(
                                                &audit_path,
                                                &serde_json::json!({
                                                    "timestamp": util::now_iso(),
                                                    "action": "augment",
                                                    "ok": false,
                                                    "rule_id": augment_id,
                                                    "message": &err,
                                                }),
                                            );
                                            note.push_str(&format!(
                                                "; dynamic app rule apply failed: {err}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if seen_matches.insert(key) {
                        let path = conn
                            .process
                            .clone()
                            .filter(|process| !process.is_empty())
                            .unwrap_or_else(|| {
                                format!("{} -> {}", conn.local_addr, conn.remote_addr)
                            });
                        publish_event(
                            &shared,
                            &paths,
                            make_event(
                                "network_blocked",
                                &path,
                                pid,
                                "block",
                                "Network",
                                &rule_id,
                                "high",
                                &note,
                                "kernel_block",
                                false,
                            ),
                        );
                    }
                }
            }
        }

        crate::sleep_interruptible(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------------------
// Local HTTP API
// ---------------------------------------------------------------------------

pub(crate) fn run_local_api(shared: Arc<Mutex<Shared>>, paths: ServicePaths) {
    let config = api::load_api_config(&api::api_config_path());
    if !config.enabled {
        return;
    }
    if let Err(err) = api::validate_api_config(&config) {
        publish_warning(
            &shared,
            &paths,
            "api_error",
            "api-config",
            &format!("local API disabled: {err}"),
        );
        return;
    }
    let token = match api::load_or_create_token(Path::new(&config.token_file)) {
        Ok(token) => Arc::new(token),
        Err(err) => {
            publish_warning(
                &shared,
                &paths,
                "api_error",
                "api-token",
                &format!("local API disabled: {err}"),
            );
            return;
        }
    };
    let listener = match TcpListener::bind(config.bind.as_str()) {
        Ok(listener) => listener,
        Err(err) => {
            publish_warning(
                &shared,
                &paths,
                "api_error",
                "api-bind",
                &format!("local API could not bind {}: {err}", config.bind),
            );
            return;
        }
    };
    if let Err(err) = listener.set_nonblocking(true) {
        publish_warning(
            &shared,
            &paths,
            "api_error",
            "api-bind",
            &format!("local API could not set nonblocking listener: {err}"),
        );
        return;
    }

    while !crate::stop_requested() {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let s = shared.clone();
                let p = paths.clone();
                let t = token.clone();
                thread::spawn(move || handle_http_client(stream, s, p, t));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                crate::sleep_interruptible(Duration::from_millis(20));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!("yata-guardd: local API accept error: {err}");
                crate::sleep_interruptible(Duration::from_millis(100));
            }
        }
    }
}

fn find_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    raw.windows(2)
        .position(|window| window == b"\n\n")
        .map(|pos| (pos, 2))
}

fn header_content_length(raw_head: &[u8]) -> Result<Option<usize>, String> {
    let text = String::from_utf8_lossy(raw_head);
    let mut length: Option<usize> = None;
    let mut invalid = false;
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                match value.trim().parse::<usize>() {
                    Ok(parsed) => {
                        if let Some(previous) = length {
                            if previous != parsed {
                                return Err("conflicting Content-Length headers".to_string());
                            }
                        }
                        length = Some(parsed);
                    }
                    Err(_) => invalid = true,
                }
            }
        }
    }
    if invalid {
        Err("invalid Content-Length header".to_string())
    } else {
        Ok(length)
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some((header_end, separator_len)) = find_header_end(&buf) {
            if header_end > MAX_HTTP_HEADER_BYTES {
                return Err("HTTP request headers exceed 64 KiB".to_string());
            }
            let body_start = header_end + separator_len;
            let declared = header_content_length(&buf[..header_end])?;
            if let Some(content_length) = declared {
                if content_length > MAX_HTTP_BODY_BYTES {
                    return Err(format!(
                        "HTTP request body exceeds {MAX_HTTP_BODY_BYTES} bytes"
                    ));
                }
                let total = body_start
                    .checked_add(content_length)
                    .ok_or_else(|| "HTTP request size overflow".to_string())?;
                if total > MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES {
                    return Err("HTTP request exceeds maximum size".to_string());
                }
                if buf.len() >= total {
                    buf.truncate(total);
                    return Ok(buf);
                }
            } else {
                return Ok(buf);
            }
        } else if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP request headers exceed 64 KiB".to_string());
        }

        if buf.len() >= MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES {
            return Err("HTTP request exceeds maximum size".to_string());
        }

        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err("empty HTTP request".to_string());
                }
                return Err("incomplete HTTP request".to_string());
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err("HTTP request timed out".to_string());
            }
            Err(err) => return Err(format!("could not read HTTP request: {err}")),
        }
    }
}

fn handle_http_client(
    mut stream: TcpStream,
    shared: Arc<Mutex<Shared>>,
    paths: ServicePaths,
    token: Arc<String>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let response = match read_http_request(&mut stream) {
        Ok(bytes) => match api::parse_http_request(&bytes, MAX_HTTP_BODY_BYTES) {
            Ok(req) => handle_http_request(&req, &shared, &paths, token.as_str()),
            Err(err) => HttpResponse::json(
                400,
                &serde_json::json!({"ok": false, "error": format!("malformed request: {err}")}),
            ),
        },
        Err(err) => HttpResponse::json(400, &serde_json::json!({"ok": false, "error": err})),
    };
    let bytes = response.to_bytes();
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

fn bad_request(message: impl Into<String>) -> HttpResponse {
    HttpResponse::json(
        400,
        &serde_json::json!({"ok": false, "error": message.into()}),
    )
}

fn service_http_response(response: ServiceResponse) -> HttpResponse {
    let status = if response.ok {
        200
    } else if response.message.contains("not found") {
        404
    } else {
        400
    };
    HttpResponse::json(status, &response)
}

fn parse_json_body(req: &api::HttpRequest) -> Result<serde_json::Value, String> {
    if req.body.is_empty() {
        return Err("request body is required".to_string());
    }
    serde_json::from_slice(&req.body).map_err(|e| format!("invalid JSON body: {e}"))
}

fn required_string(value: &serde_json::Value, key: &str) -> Result<String, String> {
    match value.get(key).and_then(|field| field.as_str()) {
        Some(text) if !text.trim().is_empty() => Ok(text.to_string()),
        _ => Err(format!("field '{key}' must be a non-empty string")),
    }
}

fn handle_http_request(
    req: &api::HttpRequest,
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    token: &str,
) -> HttpResponse {
    let segments = api::path_segments(&req.path);
    let is_health = req.method == "GET" && segments.as_slice() == &["v1", "health"][..];
    if !is_health && !api::bearer_matches(req, token) {
        return HttpResponse::json(
            401,
            &serde_json::json!({"ok": false, "error": "unauthorized"}),
        );
    }

    let known = matches!(
        segments.as_slice(),
        ["v1", "health"]
            | ["v1", "status"]
            | ["v1", "events"]
            | ["v1", "pending"]
            | ["v1", "respond"]
            | ["v1", "scan"]
            | ["v1", "pause"]
            | ["v1", "resume"]
            | ["v1", "allow"]
            | ["v1", "block"]
            | ["v1", "unblock"]
            | ["v1", "remove-allow"]
            | ["v1", "undo"]
            | ["v1", "firewall"]
            | ["v1", "firewall", "connections"]
            | ["v1", "fim"]
            | ["v1", "compliance", "latest"]
            | ["v1", "modules"]
    );
    if !known {
        return HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not found"}));
    }

    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["v1", "health"]) => HttpResponse::json(
            200,
            &serde_json::json!({"ok": true, "version": yata_core::VERSION}),
        ),
        ("GET", ["v1", "status"]) => service_http_response(handle_request(
            shared,
            paths,
            &ServiceRequest::Status,
            Some(0),
        )),
        ("GET", ["v1", "events"]) => {
            let limit = api::query_param(&req.query, "limit")
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 1000);
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::Events { limit },
                Some(0),
            ))
        }
        ("GET", ["v1", "pending"]) => service_http_response(handle_request(
            shared,
            paths,
            &ServiceRequest::Pending,
            Some(0),
        )),
        ("POST", ["v1", "respond"]) => {
            let body = match parse_json_body(req) {
                Ok(body) => body,
                Err(err) => return bad_request(err),
            };
            let id = match required_string(&body, "id") {
                Ok(id) => id,
                Err(err) => return bad_request(err),
            };
            let decision = match body.get("decision").and_then(|value| value.as_str()) {
                Some("allow_once") => Decision::AllowOnce,
                Some("allow_persistent") => Decision::AllowPersistent,
                Some("block") => Decision::Block,
                Some("defer") => Decision::Defer,
                _ => return bad_request(
                    "field 'decision' must be one of allow_once, allow_persistent, block, defer",
                ),
            };
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::Respond { id, decision },
                Some(0),
            ))
        }
        ("POST", ["v1", "scan"]) => {
            let body = match parse_json_body(req) {
                Ok(body) => body,
                Err(err) => return bad_request(err),
            };
            let path = match required_string(&body, "path") {
                Ok(path) => path,
                Err(err) => return bad_request(err),
            };
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::ScanPath { path },
                Some(0),
            ))
        }
        ("POST", ["v1", "pause"]) => service_http_response(handle_request(
            shared,
            paths,
            &ServiceRequest::Pause,
            Some(0),
        )),
        ("POST", ["v1", "resume"]) => service_http_response(handle_request(
            shared,
            paths,
            &ServiceRequest::Resume,
            Some(0),
        )),
        ("POST", ["v1", "allow"]) => {
            let body = match parse_json_body(req) {
                Ok(body) => body,
                Err(err) => return bad_request(err),
            };
            let path = match required_string(&body, "path") {
                Ok(path) => path,
                Err(err) => return bad_request(err),
            };
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::AllowPath { path },
                Some(0),
            ))
        }
        ("POST", ["v1", "block"]) => {
            let body = match parse_json_body(req) {
                Ok(body) => body,
                Err(err) => return bad_request(err),
            };
            let path = match required_string(&body, "path") {
                Ok(path) => path,
                Err(err) => return bad_request(err),
            };
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::BlockPath { path },
                Some(0),
            ))
        }
        ("POST", ["v1", "unblock"]) => {
            let body = match parse_json_body(req) {
                Ok(body) => body,
                Err(err) => return bad_request(err),
            };
            let path = match required_string(&body, "path") {
                Ok(path) => path,
                Err(err) => return bad_request(err),
            };
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::UnblockPath { path },
                Some(0),
            ))
        }
        ("POST", ["v1", "remove-allow"]) => {
            let body = match parse_json_body(req) {
                Ok(body) => body,
                Err(err) => return bad_request(err),
            };
            let path = match required_string(&body, "path") {
                Ok(path) => path,
                Err(err) => return bad_request(err),
            };
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::RemoveAllow { path },
                Some(0),
            ))
        }
        ("POST", ["v1", "undo"]) => {
            let body = match parse_json_body(req) {
                Ok(body) => body,
                Err(err) => return bad_request(err),
            };
            let id = match required_string(&body, "id") {
                Ok(id) => id,
                Err(err) => return bad_request(err),
            };
            service_http_response(handle_request(
                shared,
                paths,
                &ServiceRequest::Undo { id },
                Some(0),
            ))
        }
        ("GET", ["v1", "firewall"]) => {
            let policy_path = firewall::default_policy_path();
            let policy = firewall::load_policy(&policy_path);
            let status = firewall::firewall_status(&policy_path);
            let mut connections = firewall::list_connections();
            if connections.len() > 200 {
                connections.truncate(200);
            }
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "policy_path": policy_path.display().to_string(),
                    "status": status,
                    "rules": policy.rules,
                    "connections": connections,
                }),
            )
        }
        ("GET", ["v1", "firewall", "connections"]) => {
            HttpResponse::json(200, &firewall::list_connections())
        }
        ("GET", ["v1", "fim"]) => {
            let config_path = paths.policy_dir.join("fim.json");
            let store = fim::FimStore::new(paths.state_dir.join("fim"));
            let baseline_exists = store.has_baseline();
            let mut entries = 0usize;
            let mut error: Option<String> = None;
            if baseline_exists {
                match store.load_baseline() {
                    Ok(baseline) => entries = baseline.entries.len(),
                    Err(err) => error = Some(err),
                }
            }
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "config_path": config_path.display().to_string(),
                    "baseline_exists": baseline_exists,
                    "entries": entries,
                    "error": error,
                }),
            )
        }
        ("GET", ["v1", "compliance", "latest"]) => {
            let path = paths.state_dir.join("compliance.json");
            match fs::read(&path) {
                Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(value) => HttpResponse::json(200, &value),
                    Err(err) => HttpResponse::json(
                        500,
                        &serde_json::json!({
                            "ok": false,
                            "error": format!("invalid compliance report JSON: {err}"),
                        }),
                    ),
                },
                Err(err) if err.kind() == io::ErrorKind::NotFound => HttpResponse::json(
                    404,
                    &serde_json::json!({
                        "ok": false,
                        "error": "no compliance report generated yet",
                    }),
                ),
                Err(err) => HttpResponse::json(
                    500,
                    &serde_json::json!({
                        "ok": false,
                        "error": format!("could not read compliance report: {err}"),
                    }),
                ),
            }
        }
        ("GET", ["v1", "modules"]) => {
            let firewall_policy_path = firewall::default_policy_path();
            let firewall_status = firewall::firewall_status(&firewall_policy_path);
            let fim_config_path = paths.policy_dir.join("fim.json");
            let fim_store = fim::FimStore::new(paths.state_dir.join("fim"));
            let fim_baseline = fim_store.has_baseline();
            let fim_entries = if fim_baseline {
                fim_store
                    .load_baseline()
                    .map(|baseline| baseline.entries.len())
                    .unwrap_or(0)
            } else {
                0
            };
            let ransomware_store =
                ransomware::RansomwareStore::new(paths.state_dir.join("ransomware"));
            let backups = ransomware_store
                .list_backups()
                .map(|entries| entries.len())
                .unwrap_or(0);
            let applied_feed = feed::load_applied_reputation(&paths.state_dir);
            let feed_applied = applied_feed.is_some();
            let feed_active = applied_feed
                .map(|applied| applied.active_len())
                .unwrap_or(0);
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "firewall": firewall_status,
                    "fim": {
                        "config_path": fim_config_path.display().to_string(),
                        "baseline_exists": fim_baseline,
                        "entries": fim_entries,
                    },
                    "ransomware": {
                        "backups": backups,
                    },
                    "feed": {
                        "applied": feed_applied,
                        "active_entries": feed_active,
                    },
                }),
            )
        }
        _ => HttpResponse::json(
            405,
            &serde_json::json!({"ok": false, "error": "method not allowed"}),
        ),
    }
}

// ---------------------------------------------------------------------------
// Scheduled platform tasks
// ---------------------------------------------------------------------------

fn env_path_or(key: &str, default: PathBuf) -> PathBuf {
    match std::env::var(key) {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => default,
    }
}

fn run_canary_task(
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    last_signature: &mut Option<String>,
) {
    let policy = match ransomware::RansomwarePolicy::load(&paths.policy_dir.join("ransomware.json"))
    {
        Ok(policy) => policy,
        Err(err) => {
            publish_warning(
                shared,
                paths,
                "scheduler_error",
                "ransomware-canary",
                &format!("could not load ransomware policy: {err}"),
            );
            return;
        }
    };
    if policy.protected_dirs.is_empty() {
        *last_signature = None;
        return;
    }
    let store = ransomware::RansomwareStore::new(paths.state_dir.join("ransomware"));
    let status = store.check_canaries(&policy);
    if status.ok {
        *last_signature = None;
        return;
    }
    let signature = format!(
        "missing={}|modified={}",
        status.missing.join(","),
        status.modified.join(",")
    );
    if last_signature.as_deref() == Some(signature.as_str()) {
        return;
    }
    *last_signature = Some(signature);
    let mut combined = status.missing.clone();
    combined.extend(status.modified.iter().cloned());
    let path = if combined.is_empty() {
        "canaries".to_string()
    } else {
        combined.join(",")
    };
    let note = format!(
        "missing: {}; modified: {}",
        status.missing.join(", "),
        status.modified.join(", ")
    );
    publish_event(
        shared,
        paths,
        make_event(
            "ransomware_canary",
            &path,
            0,
            "alert",
            "Ransomware",
            "canary-tamper",
            "critical",
            &note,
            "alert",
            false,
        ),
    );
}

fn warn_once(
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    last_warning: &mut Option<String>,
    kind: &str,
    rule: &str,
    note: String,
) {
    if last_warning.as_deref() == Some(note.as_str()) {
        return;
    }
    *last_warning = Some(note.clone());
    publish_warning(shared, paths, kind, rule, &note);
}

fn run_fim_task(
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    last_warning: &mut Option<String>,
) {
    let config_path = paths.policy_dir.join("fim.json");
    let config = match fim::FimConfig::load(&config_path) {
        Ok(config) => config,
        Err(err) => {
            warn_once(
                shared,
                paths,
                last_warning,
                "fim_error",
                "fim-config",
                format!("FIM skipped: {err}"),
            );
            return;
        }
    };
    let store = fim::FimStore::new(paths.state_dir.join("fim"));
    if config.roots.is_empty() || !store.has_baseline() {
        let reason = if config.roots.is_empty() {
            format!(
                "FIM skipped: no roots configured in {}",
                config_path.display()
            )
        } else {
            format!(
                "FIM skipped: no baseline found at {}",
                store.baseline_path().display()
            )
        };
        warn_once(shared, paths, last_warning, "fim_error", "fim-skip", reason);
        return;
    }
    match store.scan(&config) {
        Ok(diff) => {
            *last_warning = None;
            if diff.is_empty() {
                return;
            }
            let mut sample = Vec::new();
            for change in diff
                .modified
                .iter()
                .chain(diff.removed.iter())
                .chain(diff.added.iter())
            {
                if sample.len() >= 5 {
                    break;
                }
                sample.push(format!("{}:{}", change.kind.as_str(), change.path));
            }
            let path = diff
                .modified
                .first()
                .or_else(|| diff.removed.first())
                .or_else(|| diff.added.first())
                .map(|change| change.path.clone())
                .unwrap_or_else(|| format!("{} changes", diff.total()));
            let severity = if !diff.modified.is_empty() || !diff.removed.is_empty() {
                "high"
            } else {
                "medium"
            };
            let note = format!(
                "{} change(s): {} added, {} modified, {} removed; sample: {}",
                diff.total(),
                diff.added.len(),
                diff.modified.len(),
                diff.removed.len(),
                sample.join(", ")
            );
            publish_event(
                shared,
                paths,
                make_event(
                    "fim_change",
                    &path,
                    0,
                    "alert",
                    "File integrity",
                    "fim-diff",
                    severity,
                    &note,
                    "alert",
                    false,
                ),
            );
        }
        Err(err) => warn_once(
            shared,
            paths,
            last_warning,
            "fim_error",
            "fim-scan",
            format!("FIM scan failed: {err}"),
        ),
    }
}

fn run_ransomware_backup_task(shared: &Arc<Mutex<Shared>>, paths: &ServicePaths) {
    let policy = match ransomware::RansomwarePolicy::load(&paths.policy_dir.join("ransomware.json"))
    {
        Ok(policy) => policy,
        Err(err) => {
            publish_warning(
                shared,
                paths,
                "ransomware_backup",
                "scheduled-backup",
                &format!("could not load ransomware policy: {err}"),
            );
            return;
        }
    };
    let dirs = policy.expand_dirs();
    if dirs.is_empty() {
        return;
    }
    let store = ransomware::RansomwareStore::new(paths.state_dir.join("ransomware"));
    match store.backup_tree(&dirs, &policy, "scheduled") {
        Ok(entries) => {
            if entries.is_empty() {
                return;
            }
            let total_bytes: u64 = entries.iter().map(|entry| entry.size).sum();
            let note = format!(
                "{} file(s) backed up ({} bytes)",
                entries.len(),
                total_bytes
            );
            publish_event(
                shared,
                paths,
                make_event(
                    "ransomware_backup",
                    "",
                    0,
                    "info",
                    "Ransomware",
                    "scheduled-backup",
                    "info",
                    &note,
                    "completed",
                    false,
                ),
            );
        }
        Err(err) => {
            publish_event(
                shared,
                paths,
                make_event(
                    "ransomware_backup",
                    "",
                    0,
                    "warning",
                    "Ransomware",
                    "scheduled-backup",
                    "warning",
                    &format!("ransomware backup failed: {err}"),
                    "error",
                    false,
                ),
            );
        }
    }
}

fn run_feed_refresh_task(
    shared: &Arc<Mutex<Shared>>,
    paths: &ServicePaths,
    last_error: &mut Option<String>,
) {
    let pack = env_path_or(
        "YATA_GUARD_FEED_PACK",
        paths.state_dir.join("reputation-pack"),
    );
    let trusted_key = env_path_or(
        "YATA_GUARD_TRUSTED_FEED_KEY",
        paths.policy_dir.join("trusted-feed.pub"),
    );
    if !pack.is_dir() || !trusted_key.is_file() {
        return;
    }
    match feed::apply_feed_pack(&pack, &trusted_key, &paths.state_dir) {
        Ok(count) => {
            *last_error = None;
            publish_event(
                shared,
                paths,
                make_event(
                    "feed_updated",
                    &pack.to_string_lossy(),
                    0,
                    "info",
                    "Feed",
                    "feed-refresh",
                    "info",
                    &format!("applied reputation feed pack: {count} entries"),
                    "completed",
                    false,
                ),
            );
        }
        Err(err) => {
            let message = format!("feed refresh failed: {err}");
            if last_error.as_deref() == Some(message.as_str()) {
                return;
            }
            *last_error = Some(message.clone());
            publish_event(
                shared,
                paths,
                make_event(
                    "feed_error",
                    &pack.to_string_lossy(),
                    0,
                    "warning",
                    "Feed",
                    "feed-refresh",
                    "warning",
                    &message,
                    "error",
                    false,
                ),
            );
        }
    }
}

fn run_scheduled_scan_task(shared: &Arc<Mutex<Shared>>, paths: &ServicePaths) {
    let checks = yata_core::all_checks();
    let ctx = yata_core::ScanContext::new(Duration::from_secs(5), Duration::from_secs(120));
    let report = yata_core::run_scan(&checks, &ctx, None);

    let mut write_errors = Vec::new();
    if let Err(err) = util::write_atomic(
        &paths.state_dir.join("last-scan.json"),
        &report.to_json_pretty(),
    ) {
        write_errors.push(format!("could not write last-scan.json: {err}"));
    }
    let compliance = yata_core::compliance::evaluate(&report);
    if let Err(err) = util::write_atomic(
        &paths.state_dir.join("compliance.json"),
        &compliance.to_json_pretty(),
    ) {
        write_errors.push(format!("could not write compliance.json: {err}"));
    }

    if !write_errors.is_empty() {
        publish_event(
            shared,
            paths,
            make_event(
                "scheduled_scan",
                "",
                0,
                "warning",
                "System scan",
                "scheduled-scan",
                "warning",
                &format!("scheduled scan failed: {}", write_errors.join("; ")),
                "error",
                false,
            ),
        );
        return;
    }

    let counts = report.summary.counts;
    let grade = report.summary.grade.label();
    let has_failure = counts.fail > 0;
    let verdict = if has_failure { "alert" } else { "clean" };
    let severity = if has_failure { "high" } else { "info" };
    let note = format!(
        "scheduled scan: grade {grade}, score {}/100; pass {}, warning {}, fail {}, skipped {}, error {}",
        report.summary.score,
        counts.pass,
        counts.warning,
        counts.fail,
        counts.skipped,
        counts.error
    );
    publish_event(
        shared,
        paths,
        make_event(
            "scheduled_scan",
            "",
            0,
            verdict,
            "System scan",
            "scheduled-scan",
            severity,
            &note,
            "completed",
            false,
        ),
    );
}

pub(crate) fn run_platform_scheduler(
    shared: Arc<Mutex<Shared>>,
    paths: ServicePaths,
    interval: Duration,
) {
    let loop_every = Duration::from_secs(interval.as_secs().max(5));
    let mut canary_signature: Option<String> = None;
    let mut fim_warning: Option<String> = None;
    let mut feed_error: Option<String> = None;

    while !crate::stop_requested() {
        let config = schedule::load_schedule(&schedule::default_schedule_path());
        let mut state = schedule::load_schedule_state(&paths.state_dir);
        let now = util::now_epoch().max(0) as u64;
        let due = schedule::due_tasks(&config, &state, now);
        if !due.is_empty() {
            let paused = {
                let s = lock_shared(&shared);
                s.status.paused
            };
            for task in due {
                if crate::stop_requested() {
                    break;
                }
                let is_canary = matches!(task.kind, ScheduleKind::CanaryCheck);
                if paused && !is_canary {
                    continue;
                }
                match task.kind {
                    ScheduleKind::CanaryCheck => {
                        run_canary_task(&shared, &paths, &mut canary_signature)
                    }
                    ScheduleKind::Fim => run_fim_task(&shared, &paths, &mut fim_warning),
                    ScheduleKind::RansomwareBackup => run_ransomware_backup_task(&shared, &paths),
                    ScheduleKind::FeedRefresh => {
                        run_feed_refresh_task(&shared, &paths, &mut feed_error)
                    }
                    ScheduleKind::Scan => run_scheduled_scan_task(&shared, &paths),
                }
                schedule::mark_ran(&mut state, &task.id, now);
            }
            let _ = schedule::save_schedule_state(&paths.state_dir, &state);
        }
        crate::sleep_interruptible(loop_every);
    }
}
