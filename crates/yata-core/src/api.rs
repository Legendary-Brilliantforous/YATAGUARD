//! Local automation API helpers, SIEM export formatting and signed webhook
//! delivery.
//!
//! This module only contains pure parsing/building helpers and configuration
//! management. The privileged listener loop lives elsewhere; everything here
//! is intentionally synchronous and easy to unit test without network access.

use crate::service::ServiceEvent;
use crate::util::{now_iso, write_atomic};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default loopback bind address for the local automation API.
pub const DEFAULT_API_BIND: &str = "127.0.0.1:17890";

/// Persistent settings for the local HTTP automation API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub enabled: bool,
    pub bind: String,
    pub token_file: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: DEFAULT_API_BIND.to_string(),
            token_file: "/var/lib/yata-guard/api-token".to_string(),
        }
    }
}

fn env_path(key: &str, default: &str) -> PathBuf {
    match std::env::var(key) {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => PathBuf::from(default),
    }
}

/// Path of the API config file, with an environment override for tests.
pub fn api_config_path() -> PathBuf {
    env_path("YATA_GUARD_API_CONFIG", "/etc/yata-guard/api.json")
}

/// Validate API settings. The API must only listen on IPv4 loopback.
pub fn validate_api_config(cfg: &ApiConfig) -> Result<(), String> {
    let bind = cfg.bind.trim();
    if !bind.starts_with("127.0.0.1:") {
        return Err("api bind must be a loopback address starting with 127.0.0.1:".to_string());
    }
    let port = &bind["127.0.0.1:".len()..];
    let parsed = port
        .parse::<u16>()
        .map_err(|_| format!("api bind has invalid port: {bind:?}"))?;
    if parsed == 0 {
        return Err("api bind port must be non-zero".to_string());
    }
    if cfg.enabled && cfg.token_file.trim().is_empty() {
        return Err("api token_file must not be empty when enabled".to_string());
    }
    Ok(())
}

/// Load the API config, falling back to defaults when missing or invalid.
pub fn load_api_config(path: &Path) -> ApiConfig {
    let Some(text) = crate::util::read_text(path) else {
        return ApiConfig::default();
    };
    match serde_json::from_str::<ApiConfig>(&text) {
        Ok(cfg) if validate_api_config(&cfg).is_ok() => cfg,
        _ => ApiConfig::default(),
    }
}

/// Validate and atomically persist the API config.
pub fn save_api_config(path: &Path, cfg: &ApiConfig) -> Result<(), String> {
    validate_api_config(cfg)?;
    let mut text = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("could not serialize api config: {e}"))?;
    text.push('\n');
    write_atomic(path, &text).map_err(|e| format!("could not write api config: {e}"))
}

/// Read an existing API token or create a new random 256-bit token.
///
/// Newly created token files are written atomically with mode `0600`.
pub fn load_or_create_token(path: &Path) -> Result<String, String> {
    if path.exists() {
        let existing = fs::read_to_string(path)
            .map_err(|e| format!("could not read token file {}: {e}", path.display()))?;
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    let mut bytes = [0u8; 32];
    let rng = ring::rand::SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut bytes)
        .map_err(|_| "could not generate random API token".to_string())?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut token, "{byte:02x}");
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
    }
    write_atomic(path, &token).map_err(|e| format!("could not write token file: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("could not secure token file: {e}"))?;
    Ok(token)
}

/// A parsed HTTP/1.x request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn find_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    raw.windows(2)
        .position(|w| w == b"\n\n")
        .map(|pos| (pos, 2))
}

/// Parse one HTTP/1.x request from a complete raw buffer.
///
/// Header names are lowercased, header values are trimmed, and the declared
/// `Content-Length` must match the bytes that follow the header block.
pub fn parse_http_request(raw: &[u8], max_body: usize) -> Result<HttpRequest, String> {
    let (header_end, separator_len) =
        find_header_end(raw).ok_or_else(|| "incomplete HTTP request headers".to_string())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "HTTP request headers are not valid UTF-8".to_string())?;

    let mut lines = head
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let request_line = lines
        .next()
        .ok_or_else(|| "missing HTTP request line".to_string())?;
    let parts: Vec<&str> = request_line.split(' ').filter(|p| !p.is_empty()).collect();
    if parts.len() != 3 {
        return Err("malformed HTTP request line".to_string());
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_')
    {
        return Err("malformed HTTP method".to_string());
    }
    if !target.starts_with('/') {
        return Err("HTTP request target must be an absolute path".to_string());
    }
    if target.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
        return Err("HTTP request target contains control characters".to_string());
    }
    if !version.starts_with("HTTP/1.")
        || !version["HTTP/1.".len()..]
            .bytes()
            .all(|b| b.is_ascii_digit())
        || version.len() == "HTTP/1.".len()
    {
        return Err("unsupported HTTP version".to_string());
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("obsolete folded header line is not supported".to_string());
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed HTTP header line".to_string())?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err("invalid HTTP header name".to_string());
        }
        let value = value.trim();
        if value.contains('\r') || value.contains('\n') {
            return Err("HTTP header value contains CR/LF".to_string());
        }
        if name == "content-length" {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header".to_string())?;
            if let Some(previous) = content_length {
                if previous != parsed {
                    return Err("conflicting Content-Length headers".to_string());
                }
            }
            content_length = Some(parsed);
        }
        if name == "transfer-encoding" {
            return Err("Transfer-Encoding is not supported".to_string());
        }
        headers.push((name, value.to_string()));
    }

    let body_start = header_end + separator_len;
    let body_bytes = &raw[body_start..];

    let declared = match content_length {
        Some(len) => len,
        None => {
            if body_bytes.is_empty() {
                0
            } else {
                return Err("missing Content-Length for request body".to_string());
            }
        }
    };
    if declared > max_body {
        return Err(format!(
            "request body exceeds maximum size of {max_body} bytes"
        ));
    }
    if body_bytes.len() < declared {
        return Err("incomplete HTTP request body".to_string());
    }
    if body_bytes.len() > declared {
        return Err("unexpected bytes after HTTP request body".to_string());
    }

    Ok(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body: body_bytes[..declared].to_vec(),
    })
}

/// HTTP response produced by the local automation API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json<T: Serialize + ?Sized>(status: u16, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self {
                status,
                content_type: "application/json".to_string(),
                headers: Vec::new(),
                body,
            },
            Err(_) => Self::json_value(
                status,
                serde_json::json!({ "error": "failed to serialize response" }),
            ),
        }
    }

    pub fn json_value(status: u16, value: serde_json::Value) -> Self {
        let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"null".to_vec());
        Self {
            status,
            content_type: "application/json".to_string(),
            headers: Vec::new(),
            body,
        }
    }

    pub fn text(status: u16, text: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8".to_string(),
            headers: Vec::new(),
            body: text.as_bytes().to_vec(),
        }
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            422 => "Unprocessable Entity",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Unknown",
        }
    }

    /// Serialize the response with HTTP/1.1 framing suitable for a
    /// connection-close server.
    pub fn to_bytes(&self) -> Vec<u8> {
        let sanitize = |s: &str| -> String {
            s.chars()
                .filter(|c| *c != '\r' && *c != '\n')
                .collect::<String>()
        };
        let mut out = Vec::new();
        out.extend_from_slice(
            format!("HTTP/1.1 {} {}\r\n", self.status, Self::reason(self.status)).as_bytes(),
        );
        out.extend_from_slice(
            format!("Content-Type: {}\r\n", sanitize(&self.content_type)).as_bytes(),
        );
        out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        out.extend_from_slice(b"Connection: close\r\n");
        out.extend_from_slice(b"Cache-Control: no-store\r\n");
        for (name, value) in &self.headers {
            out.extend_from_slice(
                format!("{}: {}\r\n", sanitize(name), sanitize(value)).as_bytes(),
            );
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

/// Case-insensitive request header lookup.
pub fn header<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Check an `Authorization: Bearer <token>` header in constant time.
pub fn bearer_matches(req: &HttpRequest, token: &str) -> bool {
    let Some(value) = header(req, "authorization") else {
        return false;
    };
    let Some((scheme, presented)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    constant_time_eq(presented.as_bytes(), token.as_bytes())
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let high = (bytes[i + 1] as char).to_digit(16)?;
                let low = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((high << 4) | low) as u8);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Extract and percent-decode a query string parameter.
pub fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(decoded_key) = percent_decode(raw_key) else {
            continue;
        };
        if decoded_key == key {
            return percent_decode(raw_value);
        }
    }
    None
}

/// Split an HTTP path into non-empty path segments.
pub fn path_segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// Format events as a pretty-printed JSON array.
pub fn events_to_json(events: &[ServiceEvent]) -> String {
    serde_json::to_string_pretty(events).unwrap_or_else(|_| "[]".to_string())
}

/// Format events as compact JSON Lines with a trailing newline per event.
pub fn events_to_jsonl(events: &[ServiceEvent]) -> String {
    let mut out = String::new();
    for event in events {
        if let Ok(line) = serde_json::to_string(event) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

fn csv_field(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        let mut quoted = String::with_capacity(field.len() + 2);
        quoted.push('"');
        for ch in field.chars() {
            if ch == '"' {
                quoted.push('"');
            }
            quoted.push(ch);
        }
        quoted.push('"');
        quoted
    } else {
        field.to_string()
    }
}

/// Format events as CSV with RFC 4180 quoting.
pub fn events_to_csv(events: &[ServiceEvent]) -> String {
    let mut out = String::from(
        "id,timestamp,kind,path,pid,verdict,threat_class,rule,severity,note,decision,undoable\n",
    );
    for event in events {
        let fields = [
            event.id.clone(),
            event.timestamp.clone(),
            event.kind.clone(),
            event.path.clone(),
            event.pid.to_string(),
            event.verdict.clone(),
            event.threat_class.clone(),
            event.rule.clone(),
            event.severity.clone(),
            event.note.clone(),
            event.decision.clone(),
            if event.undoable { "true" } else { "false" }.to_string(),
        ];
        for (index, field) in fields.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&csv_field(field));
        }
        out.push('\n');
    }
    out
}

fn cef_severity(severity: &str) -> u8 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => 9,
        "medium" => 5,
        "low" => 3,
        _ => 1,
    }
}

fn cef_header_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn cef_ext_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '|' => out.push_str("\\|"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Format events as Common Event Format (CEF) lines.
pub fn events_to_cef(events: &[ServiceEvent]) -> String {
    let mut out = String::new();
    for event in events {
        let rule = if event.rule.trim().is_empty() {
            event.kind.as_str()
        } else {
            event.rule.as_str()
        };
        let extension = format!(
            "src={} pid={} verdict={} decision={} threat_class={} cs1={} cs1Label=rule rt={} msg={}",
            cef_ext_escape(&event.path),
            event.pid,
            cef_ext_escape(&event.verdict),
            cef_ext_escape(&event.decision),
            cef_ext_escape(&event.threat_class),
            cef_ext_escape(rule),
            cef_ext_escape(&event.timestamp),
            cef_ext_escape(&event.note),
        );
        out.push_str(&format!(
            "CEF:0|Yata Guard|Yata Guard|{}|{}|{}|{}|{}\n",
            cef_header_escape(crate::VERSION),
            cef_header_escape(&event.kind),
            cef_header_escape(rule),
            cef_severity(&event.severity),
            extension,
        ));
    }
    out
}

/// Supported SIEM export formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Jsonl,
    Csv,
    Cef,
}

/// Parse an export format name (case-insensitive).
pub fn parse_export_format(input: &str) -> Result<ExportFormat, String> {
    match input.trim().to_ascii_lowercase().as_str() {
        "json" => Ok(ExportFormat::Json),
        "jsonl" | "ndjson" => Ok(ExportFormat::Jsonl),
        "csv" => Ok(ExportFormat::Csv),
        "cef" => Ok(ExportFormat::Cef),
        other => Err(format!("unsupported export format: {other:?}")),
    }
}

/// Export events in the requested format.
pub fn export_events(events: &[ServiceEvent], format: ExportFormat) -> String {
    match format {
        ExportFormat::Json => events_to_json(events),
        ExportFormat::Jsonl => events_to_jsonl(events),
        ExportFormat::Csv => events_to_csv(events),
        ExportFormat::Cef => events_to_cef(events),
    }
}

/// Atomically write exported SIEM content, creating parent directories.
pub fn write_export(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
    }
    write_atomic(path, content).map_err(|e| format!("could not write export: {e}"))
}

/// Persistent webhook delivery settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url: String,
    pub secret: String,
    pub min_severity: Option<String>,
    pub kinds: Vec<String>,
}

/// Path of the webhook config file, with an environment override for tests.
pub fn webhook_config_path() -> PathBuf {
    env_path("YATA_GUARD_WEBHOOK_CONFIG", "/etc/yata-guard/webhook.json")
}

/// Validate webhook settings.
pub fn validate_webhook_config(cfg: &WebhookConfig) -> Result<(), String> {
    if !cfg.url.is_empty() && cfg.url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("webhook url must not contain whitespace or control characters".to_string());
    }
    let url = cfg.url.trim();
    if cfg.enabled && url.is_empty() {
        return Err("webhook url is required when enabled".to_string());
    }
    if !url.is_empty() && !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("webhook url must start with http:// or https://".to_string());
    }
    if cfg.enabled && cfg.secret.len() < 16 {
        return Err("webhook secret must be at least 16 characters".to_string());
    }
    Ok(())
}

/// Load webhook settings, falling back to defaults when missing or invalid.
pub fn load_webhook_config(path: &Path) -> WebhookConfig {
    let Some(text) = crate::util::read_text(path) else {
        return WebhookConfig::default();
    };
    match serde_json::from_str::<WebhookConfig>(&text) {
        Ok(cfg) if validate_webhook_config(&cfg).is_ok() => cfg,
        _ => WebhookConfig::default(),
    }
}

/// Validate and atomically persist webhook settings.
pub fn save_webhook_config(path: &Path, cfg: &WebhookConfig) -> Result<(), String> {
    validate_webhook_config(cfg)?;
    let mut text = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("could not serialize webhook config: {e}"))?;
    text.push('\n');
    write_atomic(path, &text).map_err(|e| format!("could not write webhook config: {e}"))
}

fn severity_rank(severity: &str) -> u8 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "info" => 1,
        "low" => 2,
        "medium" => 3,
        "high" => 4,
        "critical" => 5,
        _ => 0,
    }
}

/// Decide whether an event should be forwarded to the configured webhook.
pub fn should_forward(cfg: &WebhookConfig, event: &ServiceEvent) -> bool {
    if !cfg.enabled || cfg.url.trim().is_empty() {
        return false;
    }
    if !cfg.kinds.is_empty() && !cfg.kinds.iter().any(|kind| kind == &event.kind) {
        return false;
    }
    if let Some(min) = cfg.min_severity.as_deref() {
        let threshold = severity_rank(min);
        if severity_rank(&event.severity) < threshold {
            return false;
        }
    }
    true
}

/// Sign a webhook body with HMAC-SHA256, returning `sha256=<hex>`.
pub fn sign_webhook_body(secret: &str, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = ring::hmac::sign(&key, body);
    let mut out = String::from("sha256=");
    for byte in tag.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Build the JSON webhook payload for an event.
pub fn webhook_body(event: &ServiceEvent) -> String {
    let payload = serde_json::json!({
        "source": "yata-guard",
        "version": crate::VERSION,
        "sent_at": now_iso(),
        "event": event,
    });
    serde_json::to_string(&payload)
        .unwrap_or_else(|_| "{\"source\":\"yata-guard\",\"event\":null}".to_string())
}

/// Deliver an event to the configured webhook. Never logs the secret.
pub fn send_webhook(cfg: &WebhookConfig, event: &ServiceEvent) -> Result<u16, String> {
    if !cfg.enabled {
        return Ok(0);
    }
    validate_webhook_config(cfg)?;
    let body = webhook_body(event);
    let signature = sign_webhook_body(&cfg.secret, body.as_bytes());
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(8))
        .build();
    let response = agent
        .post(&cfg.url)
        .set("Content-Type", "application/json")
        .set("X-Yata-Signature", &signature)
        .send_string(&body)
        .map_err(|e| format!("webhook request failed: {e}"))?;
    let status = response.status();
    response
        .into_string()
        .map_err(|e| format!("could not read webhook response: {e}"))?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("yata-api-{tag}-{}-{nanos}-{n}", std::process::id()))
    }

    fn sample_event() -> ServiceEvent {
        ServiceEvent {
            id: "evt-1".to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            kind: "malware".to_string(),
            path: "/tmp/a,b\"c\nd".to_string(),
            pid: 4321,
            verdict: "blocked".to_string(),
            threat_class: "ransomware".to_string(),
            rule: "rule|pipe".to_string(),
            severity: "high".to_string(),
            note: "a=b|c\\d".to_string(),
            decision: "block".to_string(),
            undoable: true,
        }
    }

    fn request(auth: Option<&str>) -> HttpRequest {
        let mut headers = vec![("host".to_string(), "localhost".to_string())];
        if let Some(auth) = auth {
            headers.push(("authorization".to_string(), auth.to_string()));
        }
        HttpRequest {
            method: "GET".to_string(),
            path: "/api/events".to_string(),
            query: String::new(),
            headers,
            body: Vec::new(),
        }
    }

    #[test]
    fn token_created_then_reused_with_mode_0600() {
        let dir = temp_path("token");
        let path = dir.join("api-token");
        let first = load_or_create_token(&path).unwrap();
        assert_eq!(first.len(), 64);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(load_or_create_token(&path).unwrap(), first);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_get_request_with_query_and_headers() {
        let raw = b"GET /api/events?limit=5&q=a%20b HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer abc\r\n\r\n";
        let req = parse_http_request(raw, 1024).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/api/events");
        assert_eq!(req.query, "limit=5&q=a%20b");
        assert_eq!(header(&req, "AUTHORIZATION"), Some("Bearer abc"));
        assert_eq!(query_param(&req.query, "limit"), Some("5".to_string()));
        assert_eq!(query_param(&req.query, "q"), Some("a b".to_string()));
        assert!(req.body.is_empty());
    }

    #[test]
    fn parse_post_request_and_reject_bad_requests() {
        let raw = b"POST /api/actions HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\ntest";
        let req = parse_http_request(raw, 8).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, b"test");

        assert!(parse_http_request(raw, 3).is_err());
        assert!(parse_http_request(b"POST /api HTTP/1.1\r\nHost: x\r\n\r\ntest", 1024).is_err());
        assert!(parse_http_request(b"not a request", 1024).is_err());
        assert!(
            parse_http_request(b"GET /ok HTTP/1.1\r\nHost: x\r\nX-Bad: a\rb\r\n\r\n", 1024)
                .is_err()
        );
        assert!(parse_http_request(
            b"GET /ok HTTP/1.1\r\nHost: x\r\nContent-Length: nope\r\n\r\n",
            1024
        )
        .is_err());
    }

    #[test]
    fn response_bytes_include_status_headers_and_body() {
        let resp = HttpResponse::json(401, &serde_json::json!({"error": "unauthorized"}));
        let bytes = resp.to_bytes();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("Cache-Control: no-store\r\n"));
        assert!(text.contains("Content-Length: "));
        assert!(text.ends_with("{\"error\":\"unauthorized\"}"));
        let empty = HttpResponse::empty(200).to_bytes();
        assert!(String::from_utf8(empty)
            .unwrap()
            .starts_with("HTTP/1.1 200 OK\r\n"));
    }

    #[test]
    fn query_percent_decoding_is_safe() {
        assert_eq!(
            query_param("a=hello+world", "a"),
            Some("hello world".into())
        );
        assert_eq!(query_param("a=%E2%9C%93", "a"), Some("✓".into()));
        assert_eq!(query_param("a=%ZZ", "a"), None);
        assert_eq!(query_param("a=%FF", "a"), None);
        assert_eq!(query_param("a=1&a=2", "a"), Some("1".into()));
        assert_eq!(query_param("bare", "bare"), Some(String::new()));
    }

    #[test]
    fn bearer_header_matches_in_constant_time_helper() {
        assert!(bearer_matches(&request(Some("Bearer secret")), "secret"));
        assert!(bearer_matches(&request(Some("bearer secret")), "secret"));
        assert!(!bearer_matches(&request(Some("Bearer secrex")), "secret"));
        assert!(!bearer_matches(&request(Some("Bearer secret2")), "secret"));
        assert!(!bearer_matches(&request(Some("Basic secret")), "secret"));
        assert!(!bearer_matches(&request(None), "secret"));
    }

    #[test]
    fn csv_quotes_and_cef_escapes() {
        let event = sample_event();
        let csv = events_to_csv(std::slice::from_ref(&event));
        assert!(csv.starts_with("id,timestamp,kind,path,pid,verdict,threat_class,rule,severity,note,decision,undoable\n"));
        assert!(csv.contains("\"/tmp/a,b\"\"c\nd\""));
        let cef = events_to_cef(&[event]);
        assert!(cef.starts_with("CEF:0|Yata Guard|Yata Guard|"));
        assert!(cef.contains("|malware|rule\\|pipe|9|"));
        assert!(cef.contains("msg=a\\=b\\|c\\\\d"));
        assert!(cef.ends_with('\n'));
    }

    #[test]
    fn jsonl_and_export_format_helpers() {
        let events = vec![sample_event(), sample_event()];
        let jsonl = events_to_jsonl(&events);
        assert_eq!(jsonl.lines().count(), 2);
        assert!(jsonl.ends_with('\n'));
        assert!(events_to_json(&events).starts_with('['));
        let csv = events_to_csv(&events);
        assert!(csv.starts_with(
            "id,timestamp,kind,path,pid,verdict,threat_class,rule,severity,note,decision,undoable\n"
        ));
        assert!(csv.contains("evt-1"));
        assert_eq!(parse_export_format("JSON"), Ok(ExportFormat::Json));
        assert_eq!(parse_export_format("jsonl"), Ok(ExportFormat::Jsonl));
        assert_eq!(parse_export_format("csv"), Ok(ExportFormat::Csv));
        assert_eq!(parse_export_format("cef"), Ok(ExportFormat::Cef));
        assert!(parse_export_format("xml").is_err());
        assert!(export_events(&events, ExportFormat::Jsonl).contains("\"id\":\"evt-1\""));
    }

    #[test]
    fn export_write_creates_parent() {
        let dir = temp_path("export");
        let path = dir.join("nested/events.jsonl");
        write_export(&path, "{\"a\":1}\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"a\":1}\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn webhook_forward_filters() {
        let event = sample_event();
        let base = WebhookConfig {
            enabled: true,
            url: "https://example.test/hook".to_string(),
            secret: "0123456789abcdef".to_string(),
            min_severity: Some("high".to_string()),
            kinds: vec!["malware".to_string()],
        };
        assert!(should_forward(&base, &event));
        let mut disabled = base.clone();
        disabled.enabled = false;
        assert!(!should_forward(&disabled, &event));
        let mut low = base.clone();
        low.min_severity = Some("critical".to_string());
        assert!(!should_forward(&low, &event));
        let mut other_kind = base.clone();
        other_kind.kinds = vec!["other".to_string()];
        assert!(!should_forward(&other_kind, &event));
        let mut unknown_event = event.clone();
        unknown_event.severity = "mystery".to_string();
        assert!(!should_forward(&base, &unknown_event));
    }

    #[test]
    fn webhook_config_validation() {
        assert!(validate_webhook_config(&WebhookConfig::default()).is_ok());
        let mut cfg = WebhookConfig {
            enabled: true,
            url: String::new(),
            secret: "0123456789abcdef".to_string(),
            min_severity: None,
            kinds: Vec::new(),
        };
        assert!(validate_webhook_config(&cfg).is_err());
        cfg.url = "ftp://example.test/hook".to_string();
        assert!(validate_webhook_config(&cfg).is_err());
        cfg.url = "https://example.test/hook ".to_string();
        assert!(validate_webhook_config(&cfg).is_err());
        cfg.url = "https://example.test/hook".to_string();
        cfg.secret = "short".to_string();
        assert!(validate_webhook_config(&cfg).is_err());
        cfg.secret = "0123456789abcdef".to_string();
        assert!(validate_webhook_config(&cfg).is_ok());
    }

    #[test]
    fn webhook_signature_is_deterministic_and_sensitive() {
        let body = b"{\"hello\":\"world\"}";
        let sig = sign_webhook_body("secret-one", body);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), "sha256=".len() + 64);
        assert!(sig["sha256=".len()..]
            .chars()
            .all(|c| c.is_ascii_hexdigit()));
        assert_eq!(sig, sign_webhook_body("secret-one", body));
        assert_ne!(sig, sign_webhook_body("secret-two", body));
        assert_ne!(sig, sign_webhook_body("secret-one", b"different"));
    }

    #[test]
    fn webhook_body_shape() {
        let text = webhook_body(&sample_event());
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["source"], "yata-guard");
        assert_eq!(value["version"], crate::VERSION);
        assert_eq!(value["event"]["id"], "evt-1");
        assert!(value["sent_at"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn api_config_rejects_non_loopback_bind() {
        let cfg = ApiConfig::default();
        assert!(validate_api_config(&cfg).is_ok());
        let mut bad = cfg.clone();
        bad.bind = "0.0.0.0:17890".to_string();
        assert!(validate_api_config(&bad).is_err());
        bad.bind = "[::1]:17890".to_string();
        assert!(validate_api_config(&bad).is_err());
        bad.bind = "127.0.0.1:0".to_string();
        assert!(validate_api_config(&bad).is_err());

        let dir = temp_path("api-config");
        let path = dir.join("api.json");
        assert_eq!(load_api_config(&path), ApiConfig::default());
        save_api_config(&path, &cfg).unwrap();
        assert_eq!(load_api_config(&path), cfg);
        assert!(save_api_config(&path, &bad).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
