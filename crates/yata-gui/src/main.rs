//! Yata Guard desktop application.
//!
//! The UI thread only renders state. A background thread runs the same
//! [`yata_core::engine`] scan the CLI uses and sends progress and the final
//! report back through Slint's event loop. Every check is read-only; fixes
//! run only through explicit, administrator-authenticated user actions.

slint::include_modules!();

mod preload_logo;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use slint::{ModelRc, SharedString, VecModel};
use yata_core::context::ActivityUpdate;
use yata_core::model::{Category, CheckMeta, CheckReport, Detail, Grade, ScanReport, Status};
use yata_core::service::{send_request, EngineMode, ServicePaths, ServiceRequest};
use yata_core::{all_checks, run_scan, HostInfo, ScanContext, VERSION};

const MAX_DETAILS: usize = 80;
const COMMAND_TIMEOUT_SECS: u64 = 5;
const OVERALL_TIMEOUT_SECS: u64 = 120;
const HISTORY_LEN: usize = 30;

// Launch preloader timeline (milliseconds from startup).
const PRELOAD_DRAW_START: u64 = 60;
const PRELOAD_OUTLINE_MS: u64 = 1000;
const PRELOAD_FILL_FADE_MS: u64 = 180;
const PRELOAD_HOLD_AFTER_DRAW_MS: u64 = 90;
const PRELOAD_LIFT_MS: u64 = 220;
const PRELOAD_DROP_MS: u64 = 460;
const PRELOAD_FADE_DELAY_MS: u64 = 500;
const PRELOAD_FADE_MS: u64 = 340;

/// Set once the user explicitly uses our maximize/restore control so the
/// startup restore watch never fights a deliberate choice.
static USER_WINDOW_ACTION: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ThreatCandidate {
    path: String,
    reason: String,
}

struct State {
    metas: Vec<&'static CheckMeta>,
    report: Option<ScanReport>,
    /// Index into `metas` (same order as `report.checks`).
    selected: Option<usize>,
    overview: bool,
    view: String,
    /// `None` while in the check list means "all categories".
    category: Option<Category>,
    cancel: Option<Arc<AtomicBool>>,
    seq: u64,
    root: bool,
    host: HostInfo,
    processes: Vec<ProcessItem>,
    startup_items: Vec<StartupItem>,
    startup_entries: Vec<yata_core::startup::StartupEntry>,
    app_items: Vec<AppItem>,
    app_query: String,
    app_total: String,
    app_policy_count: String,
    app_no_policy_count: String,
    app_note: String,
    update_items: Vec<UpdateItem>,
    cve_items: Vec<CveItem>,
    cve_total: String,
    cve_fixed: String,
    cve_triage: String,
    cve_source: String,
    cve_note: String,
    cve_has_data: bool,
    cve_findings: Vec<yata_core::cve::CveFinding>,
    cve_query: String,
    cve_severity: String,
    cve_fix: String,
    cve_age: String,
    cve_group: String,
    cve_group_summary: String,
    resource_items: Vec<ResourceItem>,
    settings_items: Vec<ResourceItem>,
    protection_filter: String,
    connections: Vec<ConnectionItem>,
    connection_filter: String,
    connection_selected: Option<usize>,
    activity_items: Vec<ActivityItem>,
    activity_query: String,
    activity_kind: String,
    activity_severity: String,
    activity_source: String,
    activity_range: String,
    activity_total: String,
    activity_note: String,
    network_ticks: u32,
    live_summary: String,
    system_update_summary: String,
    prev_cpu_ticks: HashMap<i32, u64>,
    cpu_history: Vec<u8>,
    memory_history: Vec<u8>,
    network_in_history: Vec<u64>,
    network_out_history: Vec<u64>,
    disk_read_history: Vec<u64>,
    disk_write_history: Vec<u64>,
    cpu_percent: u8,
    memory_percent: u8,
    swap_percent: u8,
    disk_percent: u8,
    disk_used_gib: u64,
    disk_total_gib: u64,
    network_recv_bps: u64,
    network_sent_bps: u64,
    disk_read_bps: u64,
    disk_write_bps: u64,
    prev_network_recv: u64,
    prev_network_sent: u64,
    prev_disk_read: u64,
    prev_disk_write: u64,
    prev_cpu_stat: (u64, u64),
    prev_sample: Option<Instant>,
    host_uptime: String,
    cpu_freq: String,
    cpu_cores: String,
    mem_used_text: String,
    mem_total_text: String,
    mem_free_text: String,
    disk_used_text: String,
    disk_total_text: String,
    disk_free_text: String,
    swap_text: String,
    network_recv_total_text: String,
    network_sent_total_text: String,
    allowed_threat_paths: HashSet<String>,
    threat_prompt: bool,
    threat_queue: Vec<ThreatCandidate>,
}

impl State {
    fn new() -> Self {
        let checks = all_checks();
        let metas = checks.iter().map(|c| c.meta()).collect();
        Self {
            metas,
            report: None,
            selected: None,
            overview: true,
            view: "overview".to_string(),
            category: None,
            cancel: None,
            seq: 0,
            root: yata_core::util::is_root(),
            host: HostInfo::detect(),
            processes: Vec::new(),
            startup_items: Vec::new(),
            startup_entries: Vec::new(),
            app_items: Vec::new(),
            app_query: String::new(),
            app_total: "0".to_string(),
            app_policy_count: "0".to_string(),
            app_no_policy_count: "0".to_string(),
            app_note: String::new(),
            update_items: Vec::new(),
            cve_items: Vec::new(),
            cve_total: "0".to_string(),
            cve_fixed: "0".to_string(),
            cve_triage: "0".to_string(),
            cve_source: "No local CVE database loaded".to_string(),
            cve_note: String::new(),
            cve_has_data: false,
            cve_findings: Vec::new(),
            cve_query: String::new(),
            cve_severity: "all".to_string(),
            cve_fix: "all".to_string(),
            cve_age: "all".to_string(),
            cve_group: "severity".to_string(),
            cve_group_summary: String::new(),
            resource_items: Vec::new(),
            settings_items: Vec::new(),
            protection_filter: String::new(),
            connections: Vec::new(),
            connection_filter: String::new(),
            connection_selected: None,
            activity_items: Vec::new(),
            activity_query: String::new(),
            activity_kind: "all".to_string(),
            activity_severity: "all".to_string(),
            activity_source: "all".to_string(),
            activity_range: "all".to_string(),
            activity_total: "0".to_string(),
            activity_note: String::new(),
            network_ticks: 0,
            live_summary: "Refreshing live resources…".to_string(),
            system_update_summary: "Checking package updates…".to_string(),
            prev_cpu_ticks: HashMap::new(),
            cpu_history: Vec::new(),
            memory_history: Vec::new(),
            network_in_history: Vec::new(),
            network_out_history: Vec::new(),
            disk_read_history: Vec::new(),
            disk_write_history: Vec::new(),
            cpu_percent: 0,
            memory_percent: 0,
            swap_percent: 0,
            disk_percent: 0,
            disk_used_gib: 0,
            disk_total_gib: 0,
            network_sent_bps: 0,
            network_recv_bps: 0,
            disk_read_bps: 0,
            disk_write_bps: 0,
            prev_network_recv: network_bytes().0,
            prev_network_sent: network_bytes().1,
            prev_disk_read: diskstats_totals().0,
            prev_disk_write: diskstats_totals().1,
            prev_cpu_stat: read_cpu_times(),
            prev_sample: Some(Instant::now()),
            host_uptime: uptime_text(),
            cpu_freq: cpu_info().0,
            cpu_cores: cpu_info().1,
            mem_used_text: "–".to_string(),
            mem_total_text: "–".to_string(),
            mem_free_text: "–".to_string(),
            disk_used_text: "–".to_string(),
            disk_total_text: "–".to_string(),
            disk_free_text: "–".to_string(),
            swap_text: "–".to_string(),
            network_recv_total_text: "0 B".to_string(),
            network_sent_total_text: "0 B".to_string(),
            allowed_threat_paths: HashSet::new(),
            threat_prompt: false,
            threat_queue: Vec::new(),
        }
    }

    fn scanning(&self) -> bool {
        self.cancel.is_some()
    }
}

fn threat_reason(path: &str, detail: &Detail) -> String {
    let mut parts = Vec::new();
    let label = detail.label.trim();
    if !label.is_empty() && label != path {
        parts.push(label.to_string());
    }
    let value = detail.value.trim();
    if !value.is_empty() {
        parts.push(value.to_string());
    }
    if let Some(note) = detail
        .note
        .as_deref()
        .map(str::trim)
        .filter(|note| !note.is_empty())
    {
        parts.push(note.to_string());
    }
    if parts.is_empty() {
        "threat finding".to_string()
    } else {
        parts.join(" — ")
    }
}

fn threat_candidates_from_report(
    report: &ScanReport,
    allowed: &HashSet<String>,
) -> Vec<ThreatCandidate> {
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for check in &report.checks {
        for detail in &check.outcome.details {
            if !matches!(detail.status, Status::Fail | Status::Warning) {
                continue;
            }
            let Some(path) = detail.path.as_deref() else {
                continue;
            };
            if path.is_empty() || allowed.contains(path) || !seen.insert(path.to_string()) {
                continue;
            }
            candidates.push(ThreatCandidate {
                path: path.to_string(),
                reason: threat_reason(path, detail),
            });
        }
    }
    candidates
}

fn is_existing_regular_file(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

fn collect_threat_candidates(
    report: &ScanReport,
    allowed: &HashSet<String>,
) -> Vec<ThreatCandidate> {
    threat_candidates_from_report(report, allowed)
        .into_iter()
        .filter(|candidate| is_existing_regular_file(&candidate.path))
        .collect()
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::new());
}

// ---------------------------------------------------------------------------
// Small formatting helpers
// ---------------------------------------------------------------------------

fn status_key(status: Status) -> &'static str {
    match status {
        Status::Pass => "pass",
        Status::Info => "info",
        Status::Warning => "warning",
        Status::Fail => "fail",
        Status::Skipped => "skipped",
        Status::Error => "error",
    }
}

fn tone_for_grade(grade: Grade) -> &'static str {
    match grade {
        Grade::A | Grade::B => "pass",
        Grade::C | Grade::D => "warn",
        Grade::F => "fail",
        Grade::None => "none",
    }
}

fn category_key(category: Category) -> &'static str {
    match category {
        Category::Malware => "malware",
        Category::Exposure => "exposure",
        Category::System => "system",
        Category::Access => "access",
        Category::Updates => "updates",
        Category::Persistence => "persistence",
        Category::Network => "network",
        Category::Devices => "devices",
        Category::Integrity => "integrity",
        Category::Diagnostics => "diagnostics",
    }
}

fn parse_category_key(key: &str) -> Option<Category> {
    Category::ALL
        .into_iter()
        .find(|category| category_key(*category) == key)
}

fn format_duration(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

fn short_timestamp(timestamp: &str) -> String {
    let Some((_, time)) = timestamp.split_once('T') else {
        return timestamp.to_string();
    };
    let hhmm = time.get(0..5).unwrap_or(time);
    format!("{hhmm} UTC")
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 {
        format!("{count} {one}")
    } else {
        format!("{count} {many}")
    }
}

/// True when `value` has the `YYYY-MM-DDTHH:MM:SSZ` shape used by activity
/// timestamps, so lexicographic range comparisons only see valid instants.
fn is_iso8601_utc(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 20 {
        return false;
    }
    const DIGITS: [usize; 14] = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !DIGITS.iter().all(|&i| bytes[i].is_ascii_digit()) {
        return false;
    }
    bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z'
}

/// Truncate an activity detail string to roughly 600 characters.
fn truncate_activity_detail(text: &str) -> String {
    const MAX_CHARS: usize = 600;
    let trimmed = text.trim();
    let mut chars = trimmed.chars();
    let taken: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        format!("{taken}…")
    } else {
        taken
    }
}

/// Append one event to the local activity log, ignoring failures so logging
/// never changes the outcome of the action that triggered it.
fn log_activity(kind: &str, severity: &str, source: &str, summary: &str, detail: &str) {
    let detail = truncate_activity_detail(detail);
    let _ = yata_core::activity::ActivityLog::default_log()
        .record(kind, severity, source, summary, &detail);
}

// ---------------------------------------------------------------------------
// Launch preloader drawing
// ---------------------------------------------------------------------------

/// Local outline progress (0..1) for one traced layer at a point on the
/// preloader's global drawing timeline.
fn preload_layer_progress(elapsed_ms: f32, layer: &preload_logo::Layer) -> f32 {
    let outline_t = (elapsed_ms / PRELOAD_OUTLINE_MS as f32).clamp(0.0, 1.0);
    ((outline_t - layer.start) / (layer.end - layer.start)).clamp(0.0, 1.0)
}

/// Solid fill opacity (0..1): a layer fills in after its outline closes.
fn preload_layer_fill(elapsed_ms: f32, layer: &preload_logo::Layer) -> f32 {
    let layer_done_ms = layer.end * PRELOAD_OUTLINE_MS as f32;
    ((elapsed_ms - layer_done_ms) / PRELOAD_FILL_FADE_MS as f32).clamp(0.0, 1.0)
}

fn set_preload_layer(app: &AppWindow, index: usize, path: String, fill: f32) {
    debug_assert!(
        preload_logo::LAYERS
            .get(index)
            .is_some_and(|layer| !layer.name.is_empty()),
        "unexpected preloader layer {index}"
    );
    let path = SharedString::from(path);
    match index {
        0 => {
            app.set_preload_slate_path(path);
            app.set_preload_slate_fill(fill);
        }
        1 => {
            app.set_preload_green_path(path);
            app.set_preload_green_fill(fill);
        }
        2 => {
            app.set_preload_white_path(path);
            app.set_preload_white_fill(fill);
        }
        3 => {
            app.set_preload_steel_path(path);
            app.set_preload_steel_fill(fill);
        }
        4 => {
            app.set_preload_cyan_path(path);
            app.set_preload_cyan_fill(fill);
        }
        _ => debug_assert!(false, "unexpected preloader layer {index}"),
    }
}

/// Push one frame of the real Yata logo tracing to the UI.
///
/// Layers are drawn in order from the traced contours: the current layer
/// grows its stroke along the contour path, and each finished layer fades
/// its solid fill in while the next one starts tracing.
fn apply_preload_frame(app: &AppWindow, elapsed_ms: f32) {
    for (index, layer) in preload_logo::LAYERS.iter().enumerate() {
        let progress = preload_layer_progress(elapsed_ms, layer);
        let path = preload_logo::outline_path(layer, progress);
        let fill = preload_layer_fill(elapsed_ms, layer);
        set_preload_layer(app, index, path, fill);
    }
    let total_ms = (PRELOAD_OUTLINE_MS + PRELOAD_FILL_FADE_MS) as f32;
    app.set_preload_progress((elapsed_ms / total_ms).clamp(0.0, 1.0));
}

fn cpu_percent_from_load() -> u8 {
    let cores = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(1) as f64;
    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| {
            text.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .unwrap_or(0.0);
    ((load / cores * 100.0).clamp(0.0, 100.0)).round() as u8
}

fn disk_usage() -> (u64, u64, u8) {
    yata_core::util::disk_usage()
}

fn network_bytes() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut recv = 0u64;
    let mut sent = 0u64;
    for line in text.lines().skip(2) {
        let Some((iface, values)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let fields: Vec<_> = values.split_whitespace().collect();
        recv = recv.saturating_add(
            fields
                .first()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0),
        );
        sent = sent.saturating_add(
            fields
                .get(8)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0),
        );
    }
    (recv, sent)
}

fn read_cpu_times() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/stat") else {
        return (0, 0);
    };
    let Some(line) = text.lines().next() else {
        return (0, 0);
    };
    if !line.starts_with("cpu ") {
        return (0, 0);
    }
    let values: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if values.len() < 4 {
        return (0, 0);
    }
    let idle = values[3].saturating_add(values.get(4).copied().unwrap_or(0));
    let total: u64 = values.iter().sum();
    (total, idle)
}

fn diskstats_totals() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/diskstats") else {
        return (0, 0);
    };
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let name = fields[2];
        let whole_sd = (name.starts_with("sd")
            || name.starts_with("vd")
            || name.starts_with("hd")
            || name.starts_with("xvd"))
            && name.len() == 3
            && name.chars().nth(2).is_some_and(|c| c.is_ascii_alphabetic());
        let whole_nvme =
            name.starts_with("nvme") && name.matches('n').count() == 2 && !name.contains('p');
        let whole_mmc = name.starts_with("mmcblk")
            && name[6..].chars().all(|c| c.is_ascii_digit())
            && !name.is_empty();
        if !(whole_sd || whole_nvme || whole_mmc) {
            continue;
        }
        let sectors_read = fields[5].parse::<u64>().unwrap_or(0);
        let sectors_written = fields[9].parse::<u64>().unwrap_or(0);
        read_bytes = read_bytes.saturating_add(sectors_read.saturating_mul(512));
        write_bytes = write_bytes.saturating_add(sectors_written.saturating_mul(512));
    }
    (read_bytes, write_bytes)
}

fn uptime_text() -> String {
    let secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0);
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

fn cpu_info() -> (String, String) {
    let Ok(text) = fs::read_to_string("/proc/cpuinfo") else {
        return ("–".to_string(), "–".to_string());
    };
    let mut freq: Option<String> = None;
    let mut count = 0u32;
    for line in text.lines() {
        if line.starts_with("processor") {
            count += 1;
        }
        if freq.is_none() {
            if let Some((key, value)) = line.split_once(':') {
                if key.trim() == "cpu MHz" {
                    if let Ok(mhz) = value.trim().parse::<f64>() {
                        freq = Some(if mhz >= 1000.0 {
                            format!("{:.1} GHz", mhz / 1000.0)
                        } else {
                            format!("{mhz:.0} MHz")
                        });
                    }
                }
            }
        }
    }
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(count.max(1));
    (
        freq.unwrap_or_else(|| "–".to_string()),
        format!("{cores} vCPU"),
    )
}

fn format_gib(kib: u64) -> String {
    format!("{:.1} GiB", kib as f64 / 1024.0 / 1024.0)
}

fn format_bytes_per_sec(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB/s", bytes as f64 / 1024.0 / 1024.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB/s", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B/s")
    }
}

fn format_bytes_total(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", bytes as f64 / 1024.0 / 1024.0 / 1024.0)
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / 1024.0 / 1024.0)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn nice_ceil(value: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        return 1.0;
    }
    let exp = value.log10().floor();
    let base = 10f64.powf(exp);
    let n = value / base;
    let step = if n <= 1.0 {
        1.0
    } else if n <= 2.0 {
        2.0
    } else if n <= 5.0 {
        5.0
    } else {
        10.0
    };
    step * base
}

fn series_paths(values: &[f64], max: f64, width: f32, height: f32) -> (String, String) {
    if values.len() < 2 {
        return (String::new(), String::new());
    }
    let max = if max > 0.0 { max } else { 1.0 };
    let n = values.len();
    let step = width / (n - 1) as f32;
    let top = 4.0f32;
    let bottom = 4.0f32;
    let plot = height - top - bottom;
    let mut line = String::new();
    let mut coords = Vec::with_capacity(n);
    for (i, value) in values.iter().enumerate() {
        let x = i as f32 * step;
        let y = top + (1.0 - (*value / max).clamp(0.0, 1.0) as f32) * plot;
        coords.push((x, y));
        line.push_str(&format!(
            "{}{:.1} {:.1} ",
            if i == 0 { "M" } else { "L" },
            x,
            y
        ));
    }
    let first = coords[0];
    let last = coords[n - 1];
    let area = format!(
        "{}L {:.1} {:.1} L {:.1} {:.1} Z",
        line, last.0, height, first.0, height
    );
    (line.trim_end().to_string(), area)
}

fn gauge_arc(pct: u8, cx: f32, cy: f32, r: f32) -> String {
    let frac = (pct.min(100) as f32) / 100.0;
    if frac <= 0.0 {
        return String::new();
    }
    let start = -std::f32::consts::FRAC_PI_2;
    if frac >= 0.999 {
        return format!(
            "M {:.1} {:.1} A {:.1} {:.1} 0 1 1 {:.1} {:.1} A {:.1} {:.1} 0 1 1 {:.1} {:.1}",
            cx,
            cy - r,
            r,
            r,
            cx,
            cy + r,
            r,
            r,
            cx,
            cy - r
        );
    }
    let end = start + frac * std::f32::consts::TAU;
    let x = cx + r * end.cos();
    let y = cy + r * end.sin();
    let large = if frac > 0.5 { 1 } else { 0 };
    format!(
        "M {:.1} {:.1} A {:.1} {:.1} 0 {} 1 {:.1} {:.1}",
        cx,
        cy - r,
        r,
        r,
        large,
        x,
        y
    )
}

fn segment_arc(start_pct: f32, end_pct: f32, cx: f32, cy: f32, r: f32) -> String {
    let span = ((end_pct - start_pct) / 100.0).clamp(0.0, 1.0);
    if span <= 0.0001 {
        return String::new();
    }
    let start_angle = -std::f32::consts::FRAC_PI_2 + (start_pct / 100.0) * std::f32::consts::TAU;
    if span >= 0.999 {
        return format!(
            "M {:.2} {:.2} A {:.2} {:.2} 0 1 1 {:.2} {:.2} A {:.2} {:.2} 0 1 1 {:.2} {:.2}",
            cx,
            cy + r * start_angle.sin(),
            r,
            r,
            cx,
            cy - r * start_angle.sin(),
            r,
            r,
            cx,
            cy + r * start_angle.sin()
        );
    }
    let end_angle = -std::f32::consts::FRAC_PI_2 + (end_pct / 100.0) * std::f32::consts::TAU;
    let x0 = cx + r * start_angle.cos();
    let y0 = cy + r * start_angle.sin();
    let x1 = cx + r * end_angle.cos();
    let y1 = cy + r * end_angle.sin();
    let large = if span > 0.5 { 1 } else { 0 };
    format!(
        "M {:.2} {:.2} A {:.2} {:.2} 0 {} 1 {:.2} {:.2}",
        x0, y0, r, r, large, x1, y1
    )
}

fn trim_history<T>(values: &mut Vec<T>) {
    if values.len() > HISTORY_LEN {
        let excess = values.len() - HISTORY_LEN;
        values.drain(0..excess);
    }
}

fn meminfo() -> (u64, u64, u64, u64) {
    let mut total = 0u64;
    let mut avail = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let mut p = line.split_whitespace();
            let key = p.next().unwrap_or("");
            let value = p.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            match key {
                "MemTotal:" => total = value,
                "MemAvailable:" => avail = value,
                "SwapTotal:" => swap_total = value,
                "SwapFree:" => swap_free = value,
                _ => {}
            }
        }
    }
    (
        total,
        avail,
        swap_total.saturating_sub(swap_free),
        swap_total,
    )
}

fn read_processes(prev: &HashMap<i32, u64>) -> (Vec<ProcessItem>, HashMap<i32, u64>, u64) {
    let mut next = HashMap::new();
    let mut raw: Vec<(ProcessItem, u64)> = Vec::new();
    let page_kib = 4u64;
    let entries = fs::read_dir("/proc").ok();
    if let Some(entries) = entries {
        for entry in entries.flatten().take(260) {
            let name = entry.file_name();
            let pid_text = name.to_string_lossy();
            let Ok(pid) = pid_text.parse::<i32>() else {
                continue;
            };
            let dir = format!("/proc/{pid}");
            let stat = match fs::read_to_string(format!("{dir}/stat")) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let right = stat.rsplit_once(") ").map(|(_, r)| r).unwrap_or("");
            let fields: Vec<&str> = right.split_whitespace().collect();
            let ticks = fields
                .get(11)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_add(
                    fields
                        .get(12)
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0),
                );
            next.insert(pid, ticks);
            let comm = stat
                .split_once(" (")
                .and_then(|(_, r)| r.rsplit_once(") ").map(|(n, _)| n))
                .unwrap_or("process");
            let status = fs::read_to_string(format!("{dir}/status")).unwrap_or_default();
            let uid = status
                .lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("-")
                .to_string();
            let user = if uid == "0" {
                "root".to_string()
            } else {
                uid.clone()
            };
            let state = status
                .lines()
                .find(|l| l.starts_with("State:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("?")
                .to_string();
            let rss_kib = fs::read_to_string(format!("{dir}/statm"))
                .ok()
                .and_then(|s| {
                    s.split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse::<u64>().ok())
                })
                .unwrap_or(0)
                .saturating_mul(page_kib);
            let cpu = prev
                .get(&pid)
                .map(|old| ticks.saturating_sub(*old))
                .unwrap_or(0);
            let memory = if rss_kib >= 1024 * 1024 {
                format!("{:.1} GiB", rss_kib as f64 / 1024.0 / 1024.0)
            } else if rss_kib >= 1024 {
                format!("{} MiB", rss_kib / 1024)
            } else {
                format!("{rss_kib} KiB")
            };
            let item = ProcessItem {
                pid: pid.to_string().into(),
                name: comm.chars().take(40).collect::<String>().into(),
                user: user.into(),
                cpu: format!("{cpu} ticks").into(),
                memory: memory.into(),
                status: state.into(),
                mem_share: 0,
                rank: "".into(),
            };
            raw.push((item, rss_kib));
        }
    }
    raw.sort_by_key(|a| std::cmp::Reverse(a.1));
    let count = raw.len() as u64;
    raw.truncate(120);
    let max_rss = raw.first().map(|(_, rss)| *rss).unwrap_or(1).max(1);
    let processes: Vec<ProcessItem> = raw
        .into_iter()
        .enumerate()
        .map(|(index, (mut item, rss))| {
            item.mem_share = ((rss as f64 / max_rss as f64) * 100.0).round() as i32;
            item.rank = format!("{:02}", index + 1).into();
            item
        })
        .collect();
    (processes, next, count)
}

/// Re-read startup entries (XDG autostart + user services) and mirror them
/// into the GUI model, keeping the canonical entries for toggle previews.
/// Load the quarantine store into the GUI model. The store is the source of
/// truth; nothing is auto-quarantined.
fn load_quarantine_items() -> Vec<QuarantineItem> {
    yata_core::quarantine::default_store()
        .list()
        .map(|items| {
            items
                .into_iter()
                .map(|item| QuarantineItem {
                    id: item.id.into(),
                    path: item.path.into(),
                    reason: item.reason.into(),
                    status: item.status.as_str().into(),
                    quarantined_at: item.quarantined_at.into(),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn refresh_startup_data(state: &mut State) {
    let entries = yata_core::startup::list_startup_entries();
    state.startup_items = entries
        .iter()
        .map(|entry| StartupItem {
            id: entry.id.clone().into(),
            name: entry.name.clone().into(),
            source: entry.source.clone().into(),
            kind: entry.kind.clone().into(),
            state: if entry.enabled { "enabled" } else { "disabled" }.into(),
            impact: entry.impact.clone().into(),
        })
        .collect();
    state.startup_entries = entries;
}

/// Read the installed application inventory and link each entry to the
/// existing autostart policy entry, if any. Entries without a policy keep an
/// empty `policy_id` so the view offers no control for them.
fn refresh_app_data(state: &mut State) {
    let entries = yata_core::apps::list_applications();
    let items: Vec<AppItem> = entries
        .into_iter()
        .enumerate()
        .map(|(index, entry)| AppItem {
            key: index as i32,
            name: entry.name.into(),
            exec: entry.exec.into(),
            desktop_file: entry.desktop_file.into(),
            scope: entry.scope.into(),
            autostart: entry.autostart.into(),
            policy_id: entry.policy_id.into(),
            note: entry.note.into(),
        })
        .collect();
    let total = items.len();
    let policy_count = items
        .iter()
        .filter(|item| !item.policy_id.is_empty())
        .count();
    let no_policy_count = total.saturating_sub(policy_count);
    state.app_items = items;
    state.app_total = total.to_string();
    state.app_policy_count = policy_count.to_string();
    state.app_no_policy_count = no_policy_count.to_string();
    state.app_note = if total == 0 {
        "No desktop applications found in the standard application directories.".to_string()
    } else {
        format!(
            "{} · {} autostart policy entries · {} without policy control",
            plural(total, "application", "applications"),
            policy_count,
            no_policy_count
        )
    };
}

fn publish_apps(ui: &AppWindow, state: &State) {
    let query = state.app_query.trim().to_lowercase();
    let mut filtered: Vec<AppItem> = if query.is_empty() {
        state.app_items.clone()
    } else {
        state
            .app_items
            .iter()
            .filter(|item| {
                item.name.to_lowercase().contains(&query)
                    || item.exec.to_lowercase().contains(&query)
                    || item.desktop_file.to_lowercase().contains(&query)
                    || item.scope.to_lowercase().contains(&query)
                    || item.note.to_lowercase().contains(&query)
            })
            .cloned()
            .collect()
    };
    let total = state.app_items.len();
    let shown = filtered.len();
    filtered.truncate(250);
    let app_total = if query.is_empty() || total == 0 {
        state.app_total.clone()
    } else {
        format!("{shown} / {total}")
    };
    ui.set_app_items(ModelRc::new(VecModel::from(filtered)));
    ui.set_app_total(app_total.into());
    ui.set_app_policy_count(state.app_policy_count.clone().into());
    ui.set_app_no_policy_count(state.app_no_policy_count.clone().into());
    ui.set_app_note(state.app_note.clone().into());
    ui.set_app_query(state.app_query.clone().into());
}

/// Load the local CVE/advisory dataset and evaluate applicability against
/// the installed package versions. Never fetches anything at runtime.
fn refresh_cve_data(state: &mut State) {
    match yata_core::cve::load_dataset() {
        Ok(db) => {
            let installed = yata_core::cve::installed_packages();
            let mut findings = yata_core::cve::applicable_findings(&db, &installed);
            findings.sort_by(|a, b| {
                a.severity_rank()
                    .cmp(&b.severity_rank())
                    .then_with(|| b.has_fixed_version().cmp(&a.has_fixed_version()))
                    .then_with(|| a.id.cmp(&b.id))
                    .then_with(|| a.package.cmp(&b.package))
            });
            let total = findings.len();
            let fixed = findings.iter().filter(|f| f.has_fixed_version()).count();
            let triage = total.saturating_sub(fixed);
            state.cve_findings = findings;
            state.cve_total = total.to_string();
            state.cve_fixed = fixed.to_string();
            state.cve_triage = triage.to_string();
            state.cve_source = format!(
                "Local dataset: {} · {} · dataset generated {} · OVAL {}",
                db.source, db.release, db.generated_at, db.oval_timestamp
            );
            state.cve_has_data = true;
            apply_cve_filters(state);
        }
        Err(message) => {
            state.cve_items.clear();
            state.cve_findings.clear();
            state.cve_total = "0".to_string();
            state.cve_fixed = "0".to_string();
            state.cve_triage = "0".to_string();
            state.cve_source = format!("No local CVE database: {message}");
            state.cve_note = String::new();
            state.cve_has_data = false;
        }
    }
}

// ---------------------------------------------------------------------------
// CVE view filtering, grouping and mapping
// ---------------------------------------------------------------------------

/// Display cap for the CVE table rows (filters and grouping never raise it).
const CVE_MAX_ROWS: usize = 80;

/// Date-only cutoff (`YYYY-MM-DD`) for age filters.
fn cve_cutoff_date(days: i64) -> String {
    yata_core::util::iso8601(yata_core::util::now_epoch() - days * 86400)
        .chars()
        .take(10)
        .collect()
}

fn cve_date_part(f: &yata_core::cve::CveFinding) -> &str {
    f.public_date.get(..10).unwrap_or("")
}

fn cve_matches_query(f: &yata_core::cve::CveFinding, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    f.id.to_lowercase().contains(&q)
        || f.package.to_lowercase().contains(&q)
        || f.description.to_lowercase().contains(&q)
}

fn cve_matches_severity(f: &yata_core::cve::CveFinding, severity: &str) -> bool {
    let s = severity.trim();
    s.is_empty() || s.eq_ignore_ascii_case("all") || f.severity.eq_ignore_ascii_case(s)
}

fn cve_matches_fix(f: &yata_core::cve::CveFinding, fix: &str) -> bool {
    match fix.trim() {
        "all" | "" => true,
        "fixed" => f.has_fixed_version(),
        _ => !f.has_fixed_version(),
    }
}

fn cve_matches_age(f: &yata_core::cve::CveFinding, age: &str) -> bool {
    match age.trim() {
        "all" | "" => true,
        "30d" | "90d" | "1y" => {
            let days: i64 = match age.trim() {
                "30d" => 30,
                "90d" => 90,
                _ => 365,
            };
            let cutoff = cve_cutoff_date(days);
            !cve_date_part(f).is_empty() && cve_date_part(f) >= cutoff.as_str()
        }
        _ => false,
    }
}

fn filter_cve_findings(
    findings: Vec<yata_core::cve::CveFinding>,
    query: &str,
    severity: &str,
    fix: &str,
    age: &str,
) -> Vec<yata_core::cve::CveFinding> {
    findings
        .into_iter()
        .filter(|f| {
            cve_matches_query(f, query)
                && cve_matches_severity(f, severity)
                && cve_matches_fix(f, fix)
                && cve_matches_age(f, age)
        })
        .collect()
}

fn sort_cve_findings(findings: &mut [yata_core::cve::CveFinding], group: &str) {
    match group.trim() {
        "package" => findings.sort_by(|a, b| {
            a.package
                .cmp(&b.package)
                .then_with(|| a.severity_rank().cmp(&b.severity_rank()))
                .then_with(|| a.id.cmp(&b.id))
        }),
        "age" => findings.sort_by(|a, b| {
            let da = cve_date_part(a);
            let db = cve_date_part(b);
            db.cmp(da)
                .then_with(|| a.severity_rank().cmp(&b.severity_rank()))
                .then_with(|| a.id.cmp(&b.id))
        }),
        _ => findings.sort_by(|a, b| {
            a.severity_rank()
                .cmp(&b.severity_rank())
                .then_with(|| b.has_fixed_version().cmp(&a.has_fixed_version()))
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.package.cmp(&b.package))
        }),
    }
}

fn cve_group_summary(findings: &[yata_core::cve::CveFinding], group: &str) -> String {
    match group.trim() {
        "package" => {
            let mut counts: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for f in findings {
                *counts.entry(f.package.clone()).or_insert(0) += 1;
            }
            if counts.is_empty() {
                return "Grouped by package — no matching advisories".to_string();
            }
            let mut list: Vec<(String, usize)> = counts.into_iter().collect();
            list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let top: Vec<String> = list
                .iter()
                .take(6)
                .map(|(p, n)| format!("{p} ({n})"))
                .collect();
            format!("Grouped by package — {}", top.join(" · "))
        }
        "age" => {
            let cutoff30 = cve_cutoff_date(30);
            let cutoff90 = cve_cutoff_date(90);
            let cutoff365 = cve_cutoff_date(365);
            let mut counts = [0usize, 0, 0, 0, 0];
            for f in findings {
                let d = cve_date_part(f);
                if d.is_empty() {
                    counts[4] += 1;
                } else if d >= cutoff30.as_str() {
                    counts[0] += 1;
                } else if d >= cutoff90.as_str() {
                    counts[1] += 1;
                } else if d >= cutoff365.as_str() {
                    counts[2] += 1;
                } else {
                    counts[3] += 1;
                }
            }
            if findings.is_empty() {
                return "Grouped by age — no matching advisories".to_string();
            }
            format!(
                "Grouped by age — {} · {} · {} · {} · {}",
                counts[0], counts[1], counts[2], counts[3], counts[4]
            )
        }
        _ => {
            let order = [
                "Critical",
                "High",
                "Medium",
                "Low",
                "Negligible",
                "Untriaged",
            ];
            let mut counts = vec![0usize; order.len()];
            for f in findings {
                if let Some(i) = order
                    .iter()
                    .position(|s| s.eq_ignore_ascii_case(&f.severity))
                {
                    counts[i] += 1;
                }
            }
            if counts.iter().all(|c| *c == 0) {
                return "Grouped by severity — no matching advisories".to_string();
            }
            let parts: Vec<String> = order
                .iter()
                .zip(counts.iter())
                .map(|(s, c)| format!("{s}: {c}"))
                .filter(|p| !p.ends_with(": 0"))
                .collect();
            format!("Grouped by severity — {}", parts.join(" · "))
        }
    }
}

fn cve_finding_to_item(f: &yata_core::cve::CveFinding) -> CveItem {
    let has_fix = f.has_fixed_version();
    CveItem {
        id: f.id.clone().into(),
        severity: f.severity.clone().into(),
        package: f.package.clone().into(),
        installed: f.installed_version.clone().into(),
        fixed: f.fixed_version.clone().into(),
        status_label: if has_fix {
            "UPDATE AVAILABLE".into()
        } else {
            "NO FIX YET".into()
        },
        status_key: if has_fix {
            "fixed".into()
        } else {
            "triage".into()
        },
        date: cve_date_part(f).to_string().into(),
        description: f.description.clone().into(),
    }
}

/// Re-derive the displayed CVE rows from the stored findings and the
/// current filter/group state.
fn apply_cve_filters(state: &mut State) {
    let findings = filter_cve_findings(
        state.cve_findings.clone(),
        &state.cve_query,
        &state.cve_severity,
        &state.cve_fix,
        &state.cve_age,
    );
    let mut rows = findings;
    sort_cve_findings(&mut rows, &state.cve_group);
    state.cve_items = rows
        .iter()
        .take(CVE_MAX_ROWS)
        .map(cve_finding_to_item)
        .collect();
    state.cve_group_summary = cve_group_summary(&rows, &state.cve_group);
    let matched = rows.len();
    state.cve_note = if state.cve_findings.is_empty() {
        if state.cve_has_data {
            "No advisories apply to the installed packages".to_string()
        } else {
            String::new()
        }
    } else if matched == 0 {
        "No advisories match the current filters".to_string()
    } else if matched > CVE_MAX_ROWS {
        format!("Showing top {CVE_MAX_ROWS} of {matched} matching advisories")
    } else {
        format!("{matched} matching advisories")
    };
}

fn installed_package_versions() -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(text) = fs::read_to_string("/var/lib/dpkg/status") else {
        return map;
    };
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        if line.starts_with("Package:") {
            if let Some((name, version)) = current.take() {
                map.insert(name, version);
            }
            let name = line.trim_start_matches("Package:").trim().to_string();
            current = Some((name, String::new()));
        } else if let Some((_, _version)) = current.as_mut() {
            if let Some(rest) = line.strip_prefix("Status:") {
                if rest.trim() == "install ok installed" {
                    // keep version as parsed
                }
            }
            if let Some(ver) = line.strip_prefix("Version:") {
                if let Some((_, version_slot)) = current.as_mut() {
                    *version_slot = ver.trim().to_string();
                }
            }
        }
    }
    if let Some((name, version)) = current.take() {
        map.insert(name, version);
    }
    map
}

fn candidate_package_versions() -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    if let Ok(entries) = fs::read_dir("/var/lib/apt/lists") {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("Packages") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let mut name: Option<String> = None;
            let mut version: Option<String> = None;
            for line in text.lines() {
                if line.starts_with("Package:") {
                    name = Some(line.trim_start_matches("Package:").trim().to_string());
                } else if line.starts_with("Version:") {
                    version = Some(line.trim_start_matches("Version:").trim().to_string());
                } else if line.trim().is_empty() {
                    if let (Some(n), Some(v)) = (name.take(), version.take()) {
                        map.insert(n, v);
                    }
                }
            }
            if let (Some(n), Some(v)) = (name, version) {
                map.insert(n, v);
            }
        }
    }
    map
}

fn scan_updates() -> (Vec<UpdateItem>, String) {
    let installed = installed_package_versions();
    let candidates = candidate_package_versions();
    let mut items = Vec::new();
    for (name, available) in candidates {
        let current = installed
            .get(&name)
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        if current != available {
            items.push(UpdateItem {
                name: name.clone().into(),
                current: current.into(),
                available: available.into(),
                status: if name.contains("security") || name.contains("linux") {
                    "security"
                } else {
                    "update"
                }
                .into(),
            });
        }
    }
    let count = items.len();
    let summary = if count == 0 {
        "No pending package updates detected".to_string()
    } else {
        format!("{count} package update(s) available")
    };
    (items, summary)
}

fn scan_settings() -> Vec<ResourceItem> {
    let keys = [
        (
            "Unprivileged user namespaces",
            "kernel.unprivileged_userns_clone",
            "0",
        ),
        (
            "AppArmor namespace restriction",
            "kernel.apparmor_restrict_unprivileged_userns",
            "1",
        ),
        (
            "Unprivileged userfaultfd",
            "vm.unprivileged_userfaultfd",
            "0",
        ),
        ("io_uring restriction", "kernel.io_uring_disabled", "1"),
    ];
    keys.iter()
        .map(|(label, key, wanted)| {
            let value = yata_core::util::sysctl(key).unwrap_or_else(|| "not exposed".to_string());
            let tone = if value == *wanted { "pass" } else { "warning" };
            let detail = if value == *wanted {
                "Already aligned with Yata Guard hardening"
            } else {
                "Recommended value: "
            };
            let detail = if detail.ends_with(':') {
                format!("{detail} {wanted}")
            } else {
                detail.to_string()
            };
            ResourceItem {
                label: (*label).into(),
                value: value.into(),
                detail: detail.into(),
                tone: tone.into(),
            }
        })
        .collect()
}

/// SVG arc for the score ring (viewbox 180x180, centered at 90,90, r = 76).
fn ring_arc(score: u8) -> String {
    if score == 0 {
        return String::new();
    }
    const FULL: &str = "M 90 14 A 76 76 0 1 1 90 166 A 76 76 0 1 1 90 14";
    let fraction = (score.min(100) as f32) / 100.0;
    if fraction >= 0.999 {
        return FULL.to_string();
    }
    let angle = fraction * std::f32::consts::TAU;
    let x = 90.0 + 76.0 * angle.sin();
    let y = 90.0 - 76.0 * angle.cos();
    let large = if fraction > 0.5 { 1 } else { 0 };
    format!("M 90 14 A 76 76 0 {large} 1 {x:.2} {y:.2}")
}

// ---------------------------------------------------------------------------
// Mapping core reports into view models
// ---------------------------------------------------------------------------

fn check_item(key: usize, report: &CheckReport) -> CheckItem {
    CheckItem {
        key: key as i32,
        id: report.meta.id.into(),
        title: report.meta.title.into(),
        summary: report.outcome.summary.clone().into(),
        category: category_key(report.meta.category).into(),
        category_label: report.meta.category.label().into(),
        status: status_key(report.outcome.status).into(),
        severity: report.meta.severity.label().into(),
        severity_rank: report.meta.severity.weight() as i32,
        duration: report.duration_ms as i32,
        detail_count: report.outcome.details.len() as i32,
    }
}

fn category_items(report: Option<&ScanReport>) -> Vec<CategoryItem> {
    let mut items = Vec::with_capacity(Category::ALL.len());
    for &category in &Category::ALL {
        let found =
            report.and_then(|r| r.summary.categories.iter().find(|c| c.category == category));
        let (score_text, pct, grade, tone, summary) = match found {
            Some(cs) => {
                let counts = &cs.counts;
                let mut parts = vec![plural(counts.total(), "check", "checks")];
                if counts.pass > 0 {
                    parts.push(format!("{} passed", counts.pass));
                }
                if counts.warning > 0 {
                    parts.push(format!("{} to review", counts.warning));
                }
                if counts.fail > 0 {
                    parts.push(format!("{} at risk", counts.fail));
                }
                if counts.error > 0 {
                    parts.push(format!("{} errored", counts.error));
                }
                if counts.skipped > 0 {
                    parts.push(format!("{} skipped", counts.skipped));
                }
                if counts.info > 0 {
                    parts.push(format!("{} info", counts.info));
                }
                let scored = cs.grade != Grade::None;
                (
                    if scored {
                        cs.score.to_string()
                    } else {
                        "–".to_string()
                    },
                    if scored { cs.score as i32 } else { 0 },
                    cs.grade.label().to_string(),
                    tone_for_grade(cs.grade).to_string(),
                    parts.join(" · "),
                )
            }
            None => (
                "–".to_string(),
                0,
                "-".to_string(),
                "none".to_string(),
                if report.is_some() {
                    "No checks in this category".to_string()
                } else {
                    "Not scanned yet".to_string()
                },
            ),
        };
        items.push(CategoryItem {
            key: category_key(category).into(),
            label: category.label().into(),
            blurb: category.blurb().into(),
            score_text: score_text.into(),
            pct,
            grade: grade.into(),
            tone: tone.into(),
            summary: summary.into(),
        });
    }
    items
}

fn priority_items(report: &ScanReport) -> Vec<PriorityItem> {
    let mut rows: Vec<(usize, &CheckReport)> = report
        .checks
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            matches!(
                r.outcome.status,
                Status::Fail | Status::Warning | Status::Error
            )
        })
        .collect();
    rows.sort_by(|a, b| {
        let key = |r: &CheckReport| (r.meta.severity.weight(), r.outcome.status.rank());
        key(b.1)
            .cmp(&key(a.1))
            .then_with(|| a.1.meta.id.cmp(b.1.meta.id))
    });
    rows.into_iter()
        .map(|(key, r)| PriorityItem {
            key: key as i32,
            id: r.meta.id.into(),
            title: r.meta.title.into(),
            summary: r.outcome.summary.clone().into(),
            status: status_key(r.outcome.status).into(),
            severity: r.meta.severity.label().into(),
            category: r.meta.category.label().into(),
            category_key: category_key(r.meta.category).into(),
            remediation: r
                .outcome
                .remediation
                .clone()
                .unwrap_or_else(|| r.meta.remediation.to_string())
                .into(),
        })
        .collect()
}

/// Index of the first check shown in the current list (worst-first), if any.
fn top_visible_index(state: &State) -> Option<usize> {
    let report = state.report.as_ref()?;
    report
        .checks
        .iter()
        .enumerate()
        .filter(|(_, r)| state.category.is_none_or(|c| r.meta.category == c))
        .min_by(|a, b| {
            let key = |r: &CheckReport| (r.outcome.status.rank(), r.meta.severity.weight());
            key(b.1)
                .cmp(&key(a.1))
                .then_with(|| a.1.meta.id.cmp(b.1.meta.id))
        })
        .map(|(index, _)| index)
}

fn visible_items(state: &State) -> Vec<CheckItem> {
    let Some(report) = &state.report else {
        return Vec::new();
    };
    let mut rows: Vec<(usize, &CheckReport)> = report
        .checks
        .iter()
        .enumerate()
        .filter(|(_, r)| state.category.is_none_or(|c| r.meta.category == c))
        .collect();
    rows.sort_by(|a, b| {
        let key = |r: &CheckReport| (r.outcome.status.rank(), r.meta.severity.weight());
        key(b.1)
            .cmp(&key(a.1))
            .then_with(|| a.1.meta.id.cmp(b.1.meta.id))
    });
    rows.into_iter()
        .map(|(key, r)| check_item(key, r))
        .collect()
}

// ---------------------------------------------------------------------------
// Refreshing the window from state (always called on the UI thread)
// ---------------------------------------------------------------------------

fn publish_threat_prompt(ui: &AppWindow, state: &State) {
    if state.threat_prompt {
        if let Some(candidate) = state.threat_queue.first() {
            let remaining = state.threat_queue.len();
            ui.set_threat_prompt(true);
            ui.set_threat_count(
                format!(
                    "{} awaiting a decision",
                    plural(remaining, "threat file", "threat files")
                )
                .into(),
            );
            ui.set_threat_path(candidate.path.clone().into());
            ui.set_threat_reason(candidate.reason.clone().into());
            ui.set_threat_title("Threat detected".into());
            ui.set_threat_body(
                "A scan observed a threat finding in a file on this machine. No action has been taken yet. Review the file and choose whether to quarantine it, allow it to run, or decide later."
                    .into(),
            );
            return;
        }
    }
    ui.set_threat_prompt(false);
    ui.set_threat_count("".into());
    ui.set_threat_path("".into());
    ui.set_threat_reason("".into());
    ui.set_threat_title("Threat detected".into());
    ui.set_threat_body("".into());
}

fn platform_status() -> String {
    let paths = ServicePaths::default_paths();
    let status_text = match send_request(
        &paths.socket_path(),
        &ServiceRequest::Status,
        Duration::from_millis(400),
    ) {
        Ok(response) => match response.status {
            Some(status) => {
                let health = if status.paused {
                    "Paused"
                } else if status.healthy {
                    "Healthy"
                } else {
                    "Needs attention"
                };
                let mode = match status.mode {
                    EngineMode::Fanotify => "fanotify",
                    EngineMode::MonitorOnly => "monitor-only",
                };
                let activity = if status.paused { "paused" } else { "active" };
                let summary = format!(
                    "{health} · {mode} · {activity} · {} roots · {} pending · {} blocked",
                    status.watched_roots.len(),
                    status.pending_count,
                    status.blocked_total
                );
                let message = if !response.message.trim().is_empty() {
                    response.message.trim()
                } else {
                    status.message.trim()
                };
                if (!response.ok || !status.healthy) && !message.is_empty() {
                    format!("{summary} · {message}")
                } else {
                    summary
                }
            }
            None if response.message.trim().is_empty() => {
                "Protection service did not provide a status snapshot".to_string()
            }
            None => format!(
                "Protection service status unavailable · {}",
                response.message
            ),
        },
        Err(_) => match yata_core::service::read_status(&paths) {
            Some(status) if Path::new(&format!("/proc/{}", status.pid)).exists() => {
                let health = if status.healthy {
                    "healthy"
                } else {
                    "needs attention"
                };
                let mode = match status.mode {
                    EngineMode::Fanotify => "fanotify",
                    EngineMode::MonitorOnly => "monitor-only",
                };
                let activity = if status.paused { "paused" } else { "active" };
                format!(
                    "Socket unavailable · last local state {health} · {mode} · {activity} · {} roots · {} pending · {} blocked",
                    status.watched_roots.len(),
                    status.pending_count,
                    status.blocked_total
                )
            }
            Some(_) | None => "Protection service is not running".to_string(),
        },
    };

    status_text
}

fn refresh_page(ui: &AppWindow, state: &State) {
    let scanning = state.scanning();
    let (title, subtitle, view, active_category) = if state.view == "tasks" {
        (
            "System Status".to_string(),
            "Platform, resources, traffic, top processes and storage".to_string(),
            "tasks",
            "",
        )
    } else if state.view == "protections" {
        (
            "Protections".to_string(),
            "File access and system protection controls on this device".to_string(),
            "protections",
            "",
        )
    } else if state.view == "threats" {
        (
            "Threat Investigation".to_string(),
            "Evidence-led review of open findings and related signals".to_string(),
            "threats",
            "",
        )
    } else if state.view == "network" {
        (
            "Network Monitoring".to_string(),
            "Active sockets, process context and interface traffic".to_string(),
            "network",
            "",
        )
    } else if state.view == "vulnerabilities" {
        (
            "Vulnerabilities".to_string(),
            "Applicable package updates and local exposure findings".to_string(),
            "vulnerabilities",
            "",
        )
    } else if state.view == "quarantine" {
        (
            "Quarantine".to_string(),
            "Inventory and safety controls for isolated files".to_string(),
            "quarantine",
            "",
        )
    } else if state.view == "activity" {
        (
            "Activity Logs".to_string(),
            "Local event history · scans, threats, fixes, updates, quarantine and startup actions"
                .to_string(),
            "activity",
            "",
        )
    } else if state.view == "startup" {
        (
            "Startup Apps".to_string(),
            "Review apps and services that run during login or boot".to_string(),
            "startup",
            "",
        )
    } else if state.view == "apps" {
        (
            "Application Control".to_string(),
            "Installed applications and existing autostart policy controls".to_string(),
            "apps",
            "",
        )
    } else if state.view == "updates" {
        (
            "System Updates".to_string(),
            "Pending packages and update health".to_string(),
            "updates",
            "",
        )
    } else if state.view == "settings" {
        (
            "Settings".to_string(),
            "Protection, updates, privacy and advanced kernel hardening".to_string(),
            "settings",
            "",
        )
    } else if state.view == "realtime" {
        (
            "Real-time".to_string(),
            "fanotify exec blocking, monitor-only fallback, process kill policy, policy and pending decisions via yata-cli protection".to_string(),
            "realtime",
            "",
        )
    } else if state.view == "web" {
        (
            "Web".to_string(),
            "blocklist/host blocking, download scanning, hijack detection".to_string(),
            "web",
            "",
        )
    } else if state.view == "ransomware" {
        (
            "Ransomware".to_string(),
            "canaries, backups, restore".to_string(),
            "ransomware",
            "",
        )
    } else if state.view == "fim" {
        (
            "FIM".to_string(),
            "baseline capture and change diff".to_string(),
            "fim",
            "",
        )
    } else if state.view == "compliance" {
        (
            "Compliance".to_string(),
            "CIS-style controls evaluated from a scan".to_string(),
            "compliance",
            "",
        )
    } else if state.overview {
        let subtitle = if scanning {
            "Scanning this machine with read-only checks…".to_string()
        } else if let Some(report) = &state.report {
            let summary = &report.summary;
            format!(
                "Last scan {} · {} · {} · {} mode",
                short_timestamp(&report.generated_at),
                format_duration(summary.duration_ms),
                plural(summary.counts.total(), "check", "checks"),
                if summary.elevated {
                    "administrator"
                } else {
                    "standard user"
                }
            )
        } else {
            "Run a scan to inspect this machine — read-only, no changes made".to_string()
        };
        (
            "Global Command Center".to_string(),
            subtitle,
            "overview",
            "",
        )
    } else {
        let (label, blurb) = match state.category {
            Some(category) => (category.label().to_string(), category.blurb().to_string()),
            None => (
                "All checks".to_string(),
                "Every registered check, ordered with the worst findings first".to_string(),
            ),
        };
        let subtitle = if scanning {
            format!("{blurb} · scanning…")
        } else {
            blurb
        };
        (
            label,
            subtitle,
            "checks",
            state.category.map(category_key).unwrap_or(""),
        )
    };
    ui.set_view(view.into());
    ui.set_active_category(active_category.into());
    ui.set_page_title(title.into());
    ui.set_page_subtitle(subtitle.into());
    if matches!(
        view,
        "realtime" | "web" | "ransomware" | "fim" | "compliance"
    ) {
        ui.set_platform_status(platform_status().into());
    }
    publish_threat_prompt(ui, state);
}

fn refresh_summary(ui: &AppWindow, state: &State) {
    let elevated = state
        .report
        .as_ref()
        .map(|r| r.summary.elevated)
        .unwrap_or(state.root);
    ui.set_elevated(elevated);
    ui.set_mode_label(
        if elevated {
            "Administrator scan"
        } else {
            "Standard user scan"
        }
        .into(),
    );

    let Some(report) = &state.report else {
        ui.set_has_report(false);
        ui.set_score_text("–".into());
        ui.set_grade_text("-".into());
        ui.set_verdict("Awaiting scan".into());
        ui.set_tone("none".into());
        ui.set_ring_arc("".into());
        ui.set_pass_text("–".into());
        ui.set_warn_text("–".into());
        ui.set_fail_text("–".into());
        ui.set_skip_text("–".into());
        ui.set_info_text("–".into());
        ui.set_checks_trailing("".into());
        ui.set_checks_text(state.metas.len().to_string().into());
        ui.set_overview_fail_text("–".into());
        ui.set_overview_other_text("–".into());
        ui.set_overview_donut_pass("".into());
        ui.set_overview_donut_warn("".into());
        ui.set_overview_donut_fail("".into());
        ui.set_overview_donut_other("".into());
        ui.set_hero_title("Your machine at a glance".into());
        ui.set_hero_blurb(
            "Yata Guard inspects this Linux machine with read-only checks. Findings have recommended fixes that run only after your confirmation."
                .into(),
        );
        ui.set_hero_meta("".into());
        return;
    };

    let summary = &report.summary;
    let counts = &summary.counts;
    ui.set_has_report(true);
    ui.set_score_text(summary.score.to_string().into());
    ui.set_grade_text(summary.grade.label().into());
    ui.set_verdict(
        if summary.grade == Grade::None {
            "No scored checks".to_string()
        } else {
            summary.verdict.to_string()
        }
        .into(),
    );
    ui.set_tone(tone_for_grade(summary.grade).into());
    ui.set_ring_arc(ring_arc(summary.score).into());
    ui.set_pass_text(counts.pass.to_string().into());
    ui.set_warn_text(counts.warning.to_string().into());
    ui.set_fail_text(counts.fail.to_string().into());
    ui.set_skip_text(counts.skipped.to_string().into());
    ui.set_info_text(counts.info.to_string().into());
    ui.set_checks_text(counts.total().to_string().into());
    ui.set_checks_trailing(format!("{} / {}", counts.pass, counts.total()).into());

    let fail_total = counts.fail + counts.error;
    let other_total = counts.skipped + counts.info;
    ui.set_overview_fail_text(fail_total.to_string().into());
    ui.set_overview_other_text(other_total.to_string().into());
    let total_f = counts.total().max(1) as f32;
    let pass_pct = counts.pass as f32 / total_f * 100.0;
    let warn_pct = pass_pct + counts.warning as f32 / total_f * 100.0;
    let fail_pct = warn_pct + fail_total as f32 / total_f * 100.0;
    ui.set_overview_donut_pass(segment_arc(0.0, pass_pct, 60.0, 60.0, 42.0).into());
    ui.set_overview_donut_warn(segment_arc(pass_pct, warn_pct, 60.0, 60.0, 42.0).into());
    ui.set_overview_donut_fail(segment_arc(warn_pct, fail_pct, 60.0, 60.0, 42.0).into());
    ui.set_overview_donut_other(segment_arc(fail_pct, 100.0, 60.0, 60.0, 42.0).into());

    let hero_title = match summary.grade {
        Grade::A => "Hardened and healthy",
        Grade::B => "Solid posture",
        Grade::C => "Acceptable, with gaps",
        Grade::D => "Several gaps to close",
        Grade::F => "Immediate attention advised",
        Grade::None => "Scan finished",
    };
    ui.set_hero_title(hero_title.into());

    let mut parts = vec![
        format!("{} passed", counts.pass),
        format!("{} to review", counts.warning),
        format!("{} at risk", counts.fail),
    ];
    if counts.error > 0 {
        parts.push(format!("{} errored", counts.error));
    }
    if counts.skipped > 0 {
        parts.push(format!("{} skipped", counts.skipped));
    }
    if counts.info > 0 {
        parts.push(format!("{} informational", counts.info));
    }
    let blurb = format!(
        "{} completed in {}: {}. Nothing on this machine was modified.",
        plural(counts.total(), "check", "checks"),
        format_duration(summary.duration_ms),
        parts.join(", ")
    );
    ui.set_hero_blurb(blurb.into());
    ui.set_hero_meta(format!("took {}", format_duration(summary.duration_ms)).into());
}

fn timeline_items_for_check(
    check_id: &str,
    report_generated_at: &str,
    check: &CheckReport,
    activity_events: &[yata_core::activity::ActivityEvent],
) -> Vec<TimelineItem> {
    let mut items = Vec::new();
    let time = if report_generated_at.is_empty() {
        "Recent".to_string()
    } else {
        report_generated_at.to_string()
    };
    let scan_detail = if check.outcome.summary.trim().is_empty() {
        "Finding observed in the latest scan".to_string()
    } else {
        check.outcome.summary.clone()
    };
    items.push(TimelineItem {
        time: time.clone().into(),
        title: format!("Scan observed {check_id}").into(),
        detail: scan_detail.into(),
    });

    for d in check.outcome.details.iter().take(8) {
        if let Some(path) = &d.path {
            items.push(TimelineItem {
                time: time.clone().into(),
                title: "File finding observed".into(),
                detail: format!("{}: {} ({path})", d.label, d.value).into(),
            });
        }
    }

    let mut matched_events = 0;
    for ev in activity_events {
        if matched_events >= 5 {
            break;
        }
        let match_summary = ev.summary.to_lowercase();
        let match_detail = ev.detail.to_lowercase();
        let id_lower = check_id.to_lowercase();
        let mut hit = match_summary.contains(&id_lower) || match_detail.contains(&id_lower);
        if !hit {
            for d in &check.outcome.details {
                if let Some(path) = &d.path {
                    let p_low = path.to_lowercase();
                    if !p_low.is_empty()
                        && (match_summary.contains(&p_low) || match_detail.contains(&p_low))
                    {
                        hit = true;
                        break;
                    }
                }
            }
        }
        if hit {
            matched_events += 1;
            items.push(TimelineItem {
                time: ev.timestamp.clone().into(),
                title: format!("Activity · {}", ev.kind).into(),
                detail: if ev.summary.trim().is_empty() {
                    ev.detail.clone()
                } else {
                    ev.summary.clone()
                }
                .into(),
            });
        }
    }
    items
}

fn clear_selection(ui: &AppWindow) {
    ui.set_sel_id("".into());
    ui.set_sel_details(ModelRc::new(VecModel::from(Vec::<DetailItem>::new())));
    ui.set_sel_refs(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
    ui.set_sel_tags("".into());
    ui.set_sel_timeline(ModelRc::new(VecModel::from(Vec::<TimelineItem>::new())));
    ui.set_sel_timeline_note("No timeline or related events recorded for this finding yet.".into());
}

fn refresh_selection(ui: &AppWindow, state: &State) {
    let Some(key) = state.selected else {
        clear_selection(ui);
        return;
    };
    let (Some(report), Some(meta)) = (&state.report, state.metas.get(key).copied()) else {
        clear_selection(ui);
        return;
    };
    let Some(check) = report.checks.get(key) else {
        clear_selection(ui);
        return;
    };

    ui.set_sel_id(meta.id.into());
    ui.set_sel_title(meta.title.into());
    ui.set_sel_status(status_key(check.outcome.status).into());
    ui.set_sel_summary(check.outcome.summary.clone().into());
    ui.set_sel_category(meta.category.label().into());
    ui.set_sel_category_key(category_key(meta.category).into());
    ui.set_sel_severity(meta.severity.label().into());
    ui.set_sel_duration(format_duration(check.duration_ms).into());
    ui.set_sel_why(meta.why.into());
    // A check skipped because its subject is absent (no SSH server, no
    // Docker, ...) has no remediation to offer; say so instead of printing
    // instructions for software the machine does not run. Privilege skips
    // carry their own remediation from the engine.
    let skipped_absent =
        check.outcome.status == Status::Skipped && check.outcome.remediation.is_none();
    let remediation = if skipped_absent {
        "Nothing to do. This check was skipped because the feature or service it inspects is not present or active on this machine.".to_string()
    } else {
        check
            .outcome
            .remediation
            .clone()
            .unwrap_or_else(|| meta.remediation.to_string())
    };
    ui.set_sel_remediation(remediation.into());
    ui.set_sel_fix_title(
        if skipped_absent {
            "NO ACTION NEEDED"
        } else {
            "HOW TO FIX IT"
        }
        .into(),
    );
    ui.set_sel_skipped(check.outcome.status == Status::Skipped);

    // Only offer an executable Fix button when the remediation engine has a
    // real, supported fix for this check on this machine.
    let fix_id: &str = meta.id;
    let fix_supported = yata_core::remediate::fix_supported(fix_id);
    ui.set_sel_fix_supported(fix_supported);
    ui.set_sel_fix_label(
        if fix_supported {
            yata_core::remediate::fix_preview(fix_id)
                .map(|p| p.label)
                .unwrap_or_else(|| "Apply fix".into())
        } else {
            "Apply fix".into()
        }
        .into(),
    );

    // Show the most serious evidence first, without disturbing ties.
    let mut details: Vec<&Detail> = check.outcome.details.iter().collect();
    details.sort_by_key(|d| std::cmp::Reverse(d.status.rank()));
    let mut items: Vec<DetailItem> = details
        .iter()
        .take(MAX_DETAILS)
        .map(|d| DetailItem {
            label: d.label.clone().into(),
            value: d.value.clone().into(),
            status: status_key(d.status).into(),
            note: d.note.clone().unwrap_or_default().into(),
        })
        .collect();
    if details.len() > MAX_DETAILS {
        items.push(DetailItem {
            label: "…".into(),
            value: format!(
                "{} more findings are listed in the JSON report",
                details.len() - MAX_DETAILS
            )
            .into(),
            status: "info".into(),
            note: "".into(),
        });
    }
    ui.set_sel_details(ModelRc::new(VecModel::from(items)));

    let references: Vec<SharedString> = meta.references.iter().map(|r| (*r).into()).collect();
    ui.set_sel_refs(ModelRc::new(VecModel::from(references)));
    ui.set_sel_tags(meta.tags.join(" · ").into());

    let timeline = timeline_items_for_check(
        meta.id,
        &report.generated_at,
        check,
        &yata_core::activity::ActivityLog::default_log().list(200),
    );
    ui.set_sel_timeline(ModelRc::new(VecModel::from(timeline.clone())));
    ui.set_sel_timeline_note(
        if timeline.is_empty() {
            "No timeline or related events recorded for this finding yet.".to_string()
        } else {
            String::new()
        }
        .into(),
    );
}

fn publish_live(ui: &AppWindow, state: &State) {
    ui.set_cpu_percent(state.cpu_percent as i32);
    ui.set_memory_percent(state.memory_percent as i32);
    ui.set_swap_percent(state.swap_percent as i32);
    ui.set_disk_percent(state.disk_percent as i32);
    ui.set_network_recv(format_bytes_per_sec(state.network_recv_bps).into());
    ui.set_network_sent(format_bytes_per_sec(state.network_sent_bps).into());
    ui.set_net_recv_total(state.network_recv_total_text.clone().into());
    ui.set_net_sent_total(state.network_sent_total_text.clone().into());
    ui.set_disk_read_text(format_bytes_per_sec(state.disk_read_bps).into());
    ui.set_disk_write_text(format_bytes_per_sec(state.disk_write_bps).into());
    ui.set_disk_detail(
        format!(
            "{} GiB used / {} GiB",
            state.disk_used_gib, state.disk_total_gib
        )
        .into(),
    );
    ui.set_host_uptime(state.host_uptime.clone().into());
    ui.set_cpu_freq(state.cpu_freq.clone().into());
    ui.set_cpu_cores(state.cpu_cores.clone().into());
    ui.set_mem_used(state.mem_used_text.clone().into());
    ui.set_mem_total(state.mem_total_text.clone().into());
    ui.set_mem_free(state.mem_free_text.clone().into());
    ui.set_disk_used(state.disk_used_text.clone().into());
    ui.set_disk_total(state.disk_total_text.clone().into());
    ui.set_disk_free(state.disk_free_text.clone().into());
    ui.set_swap_text(state.swap_text.clone().into());

    let self_rss_kib = fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0)
        .saturating_mul(4);
    let self_mem = if self_rss_kib >= 1024 * 1024 {
        format!("{:.1} GiB", self_rss_kib as f64 / 1024.0 / 1024.0)
    } else if self_rss_kib >= 1024 {
        format!("{} MiB", self_rss_kib / 1024)
    } else {
        format!("{self_rss_kib} KiB")
    };
    ui.set_self_process_info(
        format!(
            "PID {} · RSS {} · Active GUI process",
            std::process::id(),
            self_mem
        )
        .into(),
    );

    let net_in: Vec<f64> = state.network_in_history.iter().map(|v| *v as f64).collect();
    let net_out: Vec<f64> = state
        .network_out_history
        .iter()
        .map(|v| *v as f64)
        .collect();
    let net_peak = net_in
        .iter()
        .chain(net_out.iter())
        .fold(0.0f64, |acc, &v| acc.max(v));
    let net_scale = nice_ceil(net_peak).max(1024.0);
    let (in_line, in_area) = series_paths(&net_in, net_scale, 300.0, 100.0);
    let (out_line, _) = series_paths(&net_out, net_scale, 300.0, 100.0);
    ui.set_net_in_line(in_line.into());
    ui.set_net_in_area(in_area.into());
    ui.set_net_out_line(out_line.into());
    ui.set_net_scale_max(format_bytes_per_sec(net_scale as u64).into());
    ui.set_net_scale_mid(format_bytes_per_sec((net_scale / 2.0) as u64).into());

    let disk_read: Vec<f64> = state.disk_read_history.iter().map(|v| *v as f64).collect();
    let disk_write: Vec<f64> = state.disk_write_history.iter().map(|v| *v as f64).collect();
    let disk_peak = disk_read
        .iter()
        .chain(disk_write.iter())
        .fold(0.0f64, |acc, &v| acc.max(v));
    let disk_scale = nice_ceil(disk_peak).max(1024.0);
    let (read_line, read_area) = series_paths(&disk_read, disk_scale, 300.0, 100.0);
    let (write_line, _) = series_paths(&disk_write, disk_scale, 300.0, 100.0);
    ui.set_disk_read_line(read_line.into());
    ui.set_disk_read_area(read_area.into());
    ui.set_disk_write_line(write_line.into());
    ui.set_disk_scale_max(format_bytes_per_sec(disk_scale as u64).into());
    ui.set_disk_scale_mid(format_bytes_per_sec((disk_scale / 2.0) as u64).into());

    let cpu_values: Vec<f64> = state.cpu_history.iter().map(|v| *v as f64).collect();
    let (cpu_line, cpu_area) = series_paths(&cpu_values, 100.0, 300.0, 100.0);
    ui.set_cpu_line(cpu_line.into());
    ui.set_cpu_area(cpu_area.into());
    let mem_values: Vec<f64> = state.memory_history.iter().map(|v| *v as f64).collect();
    let (mem_line, mem_area) = series_paths(&mem_values, 100.0, 300.0, 100.0);
    ui.set_mem_line(mem_line.into());
    ui.set_mem_area(mem_area.into());

    ui.set_cpu_arc(gauge_arc(state.cpu_percent, 60.0, 60.0, 46.0).into());
    ui.set_mem_arc(gauge_arc(state.memory_percent, 60.0, 60.0, 46.0).into());
    ui.set_disk_arc(gauge_arc(state.disk_percent, 60.0, 60.0, 46.0).into());

    let top: Vec<ProcessItem> = state.processes.iter().take(5).cloned().collect();
    ui.set_top_processes(ModelRc::new(VecModel::from(top)));
}

fn refresh_live(ui: &AppWindow, state: &mut State) {
    let now = Instant::now();
    let elapsed = state
        .prev_sample
        .map(|t| now.duration_since(t).as_secs_f64())
        .unwrap_or(2.0)
        .clamp(0.5, 10.0);
    state.prev_sample = Some(now);

    let (processes, next, count) = read_processes(&state.prev_cpu_ticks);
    state.prev_cpu_ticks = next;
    let (total, avail, swap_used, swap_total) = meminfo();
    let used = total.saturating_sub(avail);
    let mem_pct = used
        .saturating_mul(100)
        .checked_div(total)
        .map(|v| v.min(100) as u8)
        .unwrap_or(0);
    let swap_pct = swap_used
        .saturating_mul(100)
        .checked_div(swap_total)
        .map(|v| v.min(100) as u8)
        .unwrap_or(0);

    let (cpu_total, cpu_idle) = read_cpu_times();
    let (prev_total, prev_idle) = state.prev_cpu_stat;
    let cpu_pct = if cpu_total > prev_total && prev_total > 0 {
        let d_total = cpu_total - prev_total;
        let d_idle = cpu_idle.saturating_sub(prev_idle);
        (((d_total.saturating_sub(d_idle)) as f64 / d_total as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u8
    } else {
        cpu_percent_from_load()
    };
    state.prev_cpu_stat = (cpu_total, cpu_idle);

    let (disk_used, disk_total, disk_pct) = disk_usage();
    let disk_free = disk_total.saturating_sub(disk_used);

    let (recv_total, sent_total) = network_bytes();
    let recv_bps =
        (recv_total.saturating_sub(state.prev_network_recv) as f64 / elapsed).round() as u64;
    let sent_bps =
        (sent_total.saturating_sub(state.prev_network_sent) as f64 / elapsed).round() as u64;
    state.prev_network_recv = recv_total;
    state.prev_network_sent = sent_total;
    state.network_recv_total_text = format_bytes_total(recv_total);
    state.network_sent_total_text = format_bytes_total(sent_total);
    let (disk_rd, disk_wr) = diskstats_totals();
    let read_bps = (disk_rd.saturating_sub(state.prev_disk_read) as f64 / elapsed).round() as u64;
    let write_bps = (disk_wr.saturating_sub(state.prev_disk_write) as f64 / elapsed).round() as u64;
    state.prev_disk_read = disk_rd;
    state.prev_disk_write = disk_wr;

    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| text.split_whitespace().next().map(str::to_string))
        .unwrap_or_else(|| "0.00".to_string());
    state.processes = processes;
    state.cpu_percent = cpu_pct;
    state.memory_percent = mem_pct;
    state.swap_percent = swap_pct;
    state.disk_percent = disk_pct;
    state.disk_used_gib = disk_used;
    state.disk_total_gib = disk_total;
    state.network_recv_bps = recv_bps;
    state.network_sent_bps = sent_bps;
    state.disk_read_bps = read_bps;
    state.disk_write_bps = write_bps;

    state.cpu_history.push(cpu_pct);
    state.memory_history.push(mem_pct);
    state.network_in_history.push(recv_bps);
    state.network_out_history.push(sent_bps);
    state.disk_read_history.push(read_bps);
    state.disk_write_history.push(write_bps);
    trim_history(&mut state.cpu_history);
    trim_history(&mut state.memory_history);
    trim_history(&mut state.network_in_history);
    trim_history(&mut state.network_out_history);
    trim_history(&mut state.disk_read_history);
    trim_history(&mut state.disk_write_history);

    state.host_uptime = uptime_text();
    let (freq, cores) = cpu_info();
    state.cpu_freq = freq;
    state.cpu_cores = cores.clone();
    state.mem_used_text = format_gib(used);
    state.mem_total_text = format_gib(total);
    state.mem_free_text = format_gib(avail);
    state.disk_used_text = format!("{disk_used} GiB");
    state.disk_total_text = format!("{disk_total} GiB");
    state.disk_free_text = format!("{disk_free} GiB");
    state.swap_text = format!(
        "{} / {} used",
        format_gib(swap_used),
        format_gib(swap_total)
    );

    state.live_summary = format!(
        "Load {load} · Memory {mem_pct}% · {count} processes · Swap {}",
        format_gib(swap_used)
    );
    ui.set_processes(ModelRc::new(VecModel::from(state.processes.clone())));
    ui.set_live_summary(state.live_summary.clone().into());
    state.resource_items = vec![
        ResourceItem {
            label: "CPU".into(),
            value: format!("{cpu_pct}%").into(),
            detail: format!("{} cores · load {load}", cores).into(),
            tone: if cpu_pct >= 90 {
                "fail"
            } else if cpu_pct >= 75 {
                "warning"
            } else {
                "pass"
            }
            .into(),
        },
        ResourceItem {
            label: "Load average".into(),
            value: load.clone().into(),
            detail: format!("1-minute load: {load}").into(),
            tone: if load.parse::<f64>().unwrap_or(0.0) > 2.0 {
                "warning"
            } else {
                "pass"
            }
            .into(),
        },
        ResourceItem {
            label: "Memory".into(),
            value: format!("{mem_pct}%").into(),
            detail: format!("{} used of {}", format_gib(used), format_gib(total)).into(),
            tone: if mem_pct >= 90 {
                "fail"
            } else if mem_pct >= 75 {
                "warning"
            } else {
                "pass"
            }
            .into(),
        },
        ResourceItem {
            label: "Swap".into(),
            value: format_gib(swap_used).into(),
            detail: format!("{} currently used", format_gib(swap_used)).into(),
            tone: if swap_used > 0 { "warning" } else { "pass" }.into(),
        },
    ];
    ui.set_resource_items(ModelRc::new(VecModel::from(state.resource_items.clone())));
    publish_live(ui, state);
}

const PROTECTION_SPECS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "INT-603",
        "SSH key permissions",
        "File access",
        "Verifies that private SSH keys are readable only by their owner.",
        "Prevents silent theft of SSH credentials.",
    ),
    (
        "EXP-1003",
        "Sensitive configuration permissions",
        "File access",
        "Verifies that credential stores and system configuration files are not world-readable.",
        "Protects secrets and service configuration on disk.",
    ),
    (
        "INT-602",
        "World-writable system paths",
        "File access",
        "Checks system directories for files that any local user can modify.",
        "Stops local users hijacking system binaries or scripts.",
    ),
    (
        "SYS-103",
        "Filesystem link protections",
        "File access",
        "Checks symlink and hardlink restrictions and protected regular files.",
        "Prevents link-based privilege escalation.",
    ),
    (
        "EXP-1001",
        "Kernel attack-surface switches",
        "Kernel",
        "Restricts unprivileged BPF, kernel pointer leaks, dmesg access and ptrace scope via a persistent sysctl drop-in.",
        "Reduces the local privilege-escalation surface.",
    ),
    (
        "SYS-101",
        "Kernel memory protections",
        "Kernel",
        "Checks address-space randomisation, non-executable mappings, stack protection and kernel pointer visibility.",
        "Limits exploitation of memory-corruption flaws.",
    ),
    (
        "ACC-201",
        "Host firewall",
        "Network",
        "Checks whether an active host firewall policy is enforcing rules.",
        "Filters unwanted inbound connections.",
    ),
    (
        "NET-501",
        "Listening service exposure",
        "Network",
        "Reviews services that listen on non-loopback interfaces.",
        "Reduces the remotely reachable attack surface.",
    ),
    (
        "ACC-205",
        "Sudo policy review",
        "Access",
        "Reviews sudoers rules for broad passwordless or unbounded privilege grants.",
        "Limits privilege escalation through sudo.",
    ),
    (
        "UPD-301",
        "Automatic security updates",
        "Updates",
        "Checks whether security updates are applied automatically or promptly.",
        "Shortens exposure to known vulnerabilities.",
    ),
];

fn protection_items(report: Option<&ScanReport>) -> Vec<ProtectionItem> {
    let mut rows = Vec::with_capacity(PROTECTION_SPECS.len());
    for &(id, title, group, description, impact) in PROTECTION_SPECS {
        let status = report
            .and_then(|r| r.checks.iter().find(|c| c.meta.id == id))
            .map(|c| c.outcome.status);
        let (state, label, tone, enabled) = match status {
            Some(Status::Pass) => ("active", "ENABLED & PROTECTING", "pass", true),
            Some(Status::Warning) => ("needs-review", "NEEDS REVIEW", "warning", false),
            Some(Status::Fail) => ("needs-review", "AT RISK", "fail", false),
            Some(Status::Error) => ("needs-review", "CHECK FAILED", "fail", false),
            Some(Status::Info) => ("ready", "READY", "info", false),
            Some(Status::Skipped) => ("disabled", "NOT ACTIVE", "mute", false),
            None => ("ready", "NOT SCANNED", "mute", false),
        };
        let can_apply = !enabled
            && yata_core::remediate::fix_supported(id)
            && (report.is_none() || matches!(state, "needs-review" | "disabled"));
        let can_disable = enabled && yata_core::remediate::disable_supported(id);
        let control_note: String = if can_apply || can_disable {
            String::new()
        } else if report.is_none() {
            "SCAN FIRST".into()
        } else if enabled {
            "READ ONLY".into()
        } else {
            "MANUAL".into()
        };
        rows.push(ProtectionItem {
            id: id.into(),
            title: title.into(),
            group: group.into(),
            description: description.into(),
            impact: impact.into(),
            state: state.into(),
            state_label: label.into(),
            tone: tone.into(),
            enabled,
            locked: !control_note.is_empty(),
            control_note: control_note.into(),
        });
    }
    rows
}

fn publish_protections(ui: &AppWindow, state: &State) {
    let all = protection_items(state.report.as_ref());
    let query = state.protection_filter.to_lowercase();
    let filtered: Vec<ProtectionItem> = if query.is_empty() {
        all.clone()
    } else {
        all.iter()
            .filter(|p| {
                p.id.to_lowercase().contains(&query)
                    || p.title.to_lowercase().contains(&query)
                    || p.group.to_lowercase().contains(&query)
                    || p.description.to_lowercase().contains(&query)
            })
            .cloned()
            .collect()
    };
    ui.set_protections(ModelRc::new(VecModel::from(filtered)));

    let total = all.len();
    let count_state = |wanted: &str| all.iter().filter(|p| p.state == wanted).count();
    let active = count_state("active");
    let ready = count_state("ready");
    let review = count_state("needs-review");
    let disabled = count_state("disabled");
    let pct = if total == 0 {
        0u8
    } else {
        ((active as f64 / total as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u8
    };
    ui.set_protection_coverage(pct as i32);
    ui.set_protection_arc(gauge_arc(pct, 60.0, 60.0, 46.0).into());
    ui.set_protection_active_count(active.to_string().into());
    ui.set_protection_ready_count(ready.to_string().into());
    ui.set_protection_review_count(review.to_string().into());
    ui.set_protection_disabled_count(disabled.to_string().into());
    let share = |n: usize| -> f32 {
        if total == 0 {
            0.0
        } else {
            (n as f32 / total as f32) * 100.0
        }
    };
    ui.set_protection_active_share(share(active));
    ui.set_protection_ready_share(share(ready));
    ui.set_protection_review_share(share(review));
    ui.set_protection_disabled_share(share(disabled));
    ui.set_protection_total_text(total.to_string().into());
    ui.set_protection_checks_text(state.metas.len().to_string().into());
    let (findings, critical) = state
        .report
        .as_ref()
        .map(|r| {
            let counts = &r.summary.counts;
            (counts.warning + counts.fail + counts.error, counts.fail)
        })
        .unwrap_or((0, 0));
    ui.set_protection_findings_text(findings.to_string().into());
    ui.set_protection_critical_text(critical.to_string().into());
    ui.set_protection_scope_text(
        if state.report.is_some() {
            "Coverage is computed from the latest read-only scan."
        } else {
            "Run a scan to evaluate these protection controls."
        }
        .into(),
    );
}

fn state_from_proc_hex(code: &str) -> String {
    match code {
        "01" => "ESTAB".to_string(),
        "02" | "03" | "04" | "05" => "ESTAB".to_string(),
        "06" => "TIME-WAIT".to_string(),
        "07" => "CLOSE".to_string(),
        "08" => "CLOSE-WAIT".to_string(),
        "09" => "LAST-ACK".to_string(),
        "0A" => "LISTEN".to_string(),
        "0B" => "CLOSE".to_string(),
        "0C" => "ESTAB".to_string(),
        _ => "OTHER".to_string(),
    }
}

fn hex_to_ip_port(addr: &str) -> String {
    // addr like "0100007F:1F40"
    let parts: Vec<&str> = addr.split(':').collect();
    if parts.len() != 2 {
        return addr.to_string();
    }
    let ip_hex = parts[0];
    let port_hex = parts[1];
    if ip_hex.contains(':') {
        // IPv6: [::1]:port or ::1:port
        let inner = ip_hex.trim_start_matches('[').trim_end_matches(']');
        let ip = inner.replace(':', "::");
        return format!("{}:{}", ip, port_hex);
    }
    // IPv4: hex encodes 4 bytes
    let bytes: Vec<u8> = (0..4)
        .map(|i| u8::from_str_radix(&ip_hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    let ip = bytes
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".");
    format!("{}:{}", ip, port_hex)
}

fn inode_process_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.chars().all(|c| c.is_ascii_digit()) || name.len() > 6 {
                continue;
            }
            let fd_dir = Path::new("/proc").join(&name).join("fd");
            let Ok(listing) = fs::read_dir(&fd_dir) else {
                continue;
            };
            for fd in listing.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(target_str) = target.to_str() else {
                    continue;
                };
                if target_str.starts_with("socket:[") {
                    if let Some(inode) = target_str.trim_end_matches(']').strip_prefix("socket:[") {
                        map.insert(inode.to_string(), name.clone());
                    }
                }
            }
        }
    }
    map
}

fn scan_connections() -> Vec<ConnectionItem> {
    let mut raw: Vec<(String, String, String, String, String)> = Vec::new();
    let inodes = inode_process_map();
    for (file, is_udp) in [
        ("/proc/net/tcp", false),
        ("/proc/net/tcp6", false),
        ("/proc/net/udp", true),
        ("/proc/net/udp6", true),
    ] {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 10 {
                continue;
            }
            let local_hex = parts[1];
            let remote_hex = parts[2];
            let state_code = parts[3];
            if state_code == "st" {
                continue;
            }
            let proto = if is_udp { "UDP" } else { "TCP" }.to_string();
            let state = state_from_proc_hex(state_code);
            let local = hex_to_ip_port(local_hex);
            let remote = hex_to_ip_port(remote_hex);
            // process from socket inode
            let process = {
                let inode_field = parts[9];
                let inode = inode_field.trim_end_matches(',').to_string();
                inodes
                    .get(&inode)
                    .cloned()
                    .unwrap_or_else(|| "—".to_string())
            };
            raw.push((proto, local, remote, state, process));
        }
    }
    raw.sort_by_key(|(_, _, _, state, _)| match state.as_str() {
        "ESTAB" => 0,
        "LISTEN" => 1,
        "OTHER" => 3,
        _ => 2,
    });
    raw.into_iter()
        .enumerate()
        .map(
            |(index, (proto, local, remote, state, process))| ConnectionItem {
                key: index as i32,
                proto: proto.into(),
                local: local.into(),
                remote: remote.into(),
                state: state.into(),
                process: process.into(),
                selected: false,
            },
        )
        .collect()
}

fn refresh_connections_data(state: &mut State) {
    let previous = state
        .connection_selected
        .and_then(|i| state.connections.get(i).cloned());
    state.connections = scan_connections();
    let mut selected = previous.and_then(|old| {
        state.connections.iter().position(|c| {
            c.proto == old.proto
                && c.local == old.local
                && c.remote == old.remote
                && c.process == old.process
        })
    });
    if selected.is_none() && !state.connections.is_empty() {
        selected = Some(0);
    }
    state.connection_selected = selected;
}

fn connection_assessment(c: &ConnectionItem) -> String {
    let local = c.local.as_str();
    let remote = c.remote.as_str();
    let state = c.state.as_str();
    let is_loopback = |endpoint: &str| {
        endpoint.starts_with("127.")
            || endpoint.starts_with("[::1]")
            || endpoint.starts_with("::1")
            || endpoint.starts_with("localhost")
    };
    let wildcard = |endpoint: &str| {
        endpoint.starts_with("0.0.0.0:")
            || endpoint.starts_with("[::]:")
            || endpoint.starts_with("*:")
    };
    let mut facts: Vec<String> = Vec::new();
    match state {
        "LISTEN" => facts.push("Listening socket waiting for inbound connections.".into()),
        "UNCONN" => facts.push("Bound UDP socket waiting for datagrams.".into()),
        "ESTAB" | "ESTABLISHED" => {
            facts.push("Established connection observed in the current kernel socket table.".into())
        }
        "TIME-WAIT" => {
            facts.push("Recently closed connection waiting for lingering packets to expire.".into())
        }
        "CLOSE-WAIT" | "FIN-WAIT-1" | "FIN-WAIT-2" => facts.push(
            "Connection is closing; the local endpoint has already sent or received a close."
                .into(),
        ),
        _ => facts.push("Socket observed in the current kernel socket table.".into()),
    }
    if is_loopback(local) && is_loopback(remote) {
        facts.push("Traffic stays on the loopback interface and never leaves this machine.".into());
    } else if is_loopback(local) && wildcard(remote) {
        facts.push("Local loopback listener; only processes on this machine can connect.".into());
    } else if wildcard(local) && matches!(state, "LISTEN" | "UNCONN") {
        facts.push("Listener is bound to all network interfaces.".into());
    } else if is_loopback(local) {
        facts.push("Local endpoint is bound to loopback.".into());
    } else if matches!(state, "ESTAB" | "ESTABLISHED") {
        if remote.ends_with(":443") {
            facts.push(
                "Remote peer is on port 443; verify the owning process before drawing conclusions."
                    .into(),
            );
        } else {
            facts.push("Remote peer is outside loopback; verify the owning process and destination before restricting.".into());
        }
    }
    facts.push(
        "Yata Guard only reads socket metadata; it does not inspect packets or block connections."
            .into(),
    );
    facts.join(" ")
}

fn publish_connections(ui: &AppWindow, state: &State) {
    let query = state.connection_filter.to_lowercase();
    let visible: Vec<ConnectionItem> = state
        .connections
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            query.is_empty()
                || c.proto.to_lowercase().contains(&query)
                || c.local.to_lowercase().contains(&query)
                || c.remote.to_lowercase().contains(&query)
                || c.state.to_lowercase().contains(&query)
                || c.process.to_lowercase().contains(&query)
        })
        .map(|(index, c)| {
            let mut item = c.clone();
            item.selected = state.connection_selected == Some(index);
            item
        })
        .collect();
    ui.set_connections(ModelRc::new(VecModel::from(visible)));

    let is_active = |s: &str| s == "ESTAB" || s == "ESTABLISHED";
    let is_listen = |s: &str| s == "LISTEN" || s == "UNCONN";
    let active = state
        .connections
        .iter()
        .filter(|c| is_active(c.state.as_str()))
        .count();
    let listening = state
        .connections
        .iter()
        .filter(|c| is_listen(c.state.as_str()))
        .count();
    ui.set_net_active_count(active.to_string().into());
    ui.set_net_listen_count(listening.to_string().into());
    ui.set_net_total_count(state.connections.len().to_string().into());
    ui.set_net_connection_summary(
        format!(
            "{} total · {} listening · {} established · source: /proc/net",
            state.connections.len(),
            listening,
            active
        )
        .into(),
    );

    if let Some(selected) = state
        .connection_selected
        .and_then(|i| state.connections.get(i))
    {
        ui.set_con_has_selection(true);
        ui.set_con_proto(selected.proto.clone());
        ui.set_con_local(selected.local.clone());
        ui.set_con_remote(selected.remote.clone());
        ui.set_con_state(selected.state.clone());
        ui.set_con_process(selected.process.clone());
        ui.set_con_endpoint(
            format!(
                "{}  {} → {}",
                selected.proto, selected.local, selected.remote
            )
            .into(),
        );
        ui.set_con_assessment(connection_assessment(selected).into());
    } else {
        ui.set_con_has_selection(false);
        ui.set_con_proto("".into());
        ui.set_con_local("".into());
        ui.set_con_remote("".into());
        ui.set_con_state("".into());
        ui.set_con_process("".into());
        ui.set_con_endpoint("".into());
        ui.set_con_assessment("No active or listening sockets were reported by ss.".into());
    }
}

fn publish_settings(ui: &AppWindow, state: &State) {
    ui.set_settings_items(ModelRc::new(VecModel::from(state.settings_items.clone())));
    let total = state.settings_items.len();
    let aligned = state
        .settings_items
        .iter()
        .filter(|item| item.tone == "pass")
        .count();
    ui.set_settings_aligned(aligned.to_string().into());
    ui.set_settings_total(total.to_string().into());
    ui.set_settings_remaining(total.saturating_sub(aligned).to_string().into());
    ui.set_settings_summary(
        format!("{aligned} of {total} sysctl settings aligned with recommended values").into(),
    );
}

fn refresh_activity_data(state: &mut State) {
    let events = yata_core::activity::ActivityLog::default_log().list(2000);
    let mut filtered = yata_core::activity::filter_events(
        &events,
        &state.activity_query,
        &state.activity_kind,
        &state.activity_severity,
        &state.activity_source,
    );
    let cutoff_secs = match state.activity_range.as_str() {
        "24h" => Some(86_400),
        "7d" => Some(7 * 86_400),
        "30d" => Some(30 * 86_400),
        _ => None,
    };
    if let Some(secs) = cutoff_secs {
        let cutoff = yata_core::util::iso8601(yata_core::util::now_epoch() - secs);
        filtered.retain(|event| {
            let timestamp = event.timestamp.trim();
            is_iso8601_utc(timestamp) && timestamp >= cutoff.as_str()
        });
    }

    let total = filtered.len();
    let items: Vec<ActivityItem> = filtered
        .into_iter()
        .take(300)
        .enumerate()
        .map(|(index, event)| {
            let link = match event.kind.as_str() {
                "scan" => "overview",
                "threat" => "threats",
                "quarantine" => "quarantine",
                "startup" => "startup",
                "update" => "updates",
                "fix" => "checks",
                _ => "overview",
            };
            ActivityItem {
                key: index as i32,
                timestamp: event.timestamp.into(),
                kind: event.kind.to_ascii_uppercase().into(),
                severity: event.severity.into(),
                source: event.source.into(),
                summary: event.summary.into(),
                detail: event.detail.into(),
                link: link.into(),
            }
        })
        .collect();

    let shown = items.len();
    state.activity_items = items;
    state.activity_total = shown.to_string();
    state.activity_note = if total == 0 {
        "No activity events match these filters".to_string()
    } else if total > shown {
        format!("Showing newest {shown} of {total} events")
    } else {
        format!("Showing newest {}", plural(shown, "event", "events"))
    };
}

fn publish_activity(ui: &AppWindow, state: &State) {
    ui.set_activity_items(ModelRc::new(VecModel::from(state.activity_items.clone())));
    ui.set_activity_total(state.activity_total.clone().into());
    ui.set_activity_note(state.activity_note.clone().into());
    ui.set_activity_query(state.activity_query.clone().into());
    ui.set_activity_kind(state.activity_kind.clone().into());
    ui.set_activity_severity(state.activity_severity.clone().into());
    ui.set_activity_source(state.activity_source.clone().into());
    ui.set_activity_range(state.activity_range.clone().into());
}

fn refresh_activity_if_view(ui: &AppWindow) {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        if state.view != "activity" {
            return;
        }
        refresh_activity_data(&mut state);
        publish_activity(ui, &state);
    });
}

/// Publish the CVE view: items plus the current filter/group summary.
fn publish_cve(ui: &AppWindow, state: &State) {
    ui.set_cve_items(ModelRc::new(VecModel::from(state.cve_items.clone())));
    ui.set_cve_total(state.cve_total.clone().into());
    ui.set_cve_fixed(state.cve_fixed.clone().into());
    ui.set_cve_triage(state.cve_triage.clone().into());
    ui.set_cve_source(state.cve_source.clone().into());
    ui.set_cve_note(state.cve_note.clone().into());
    ui.set_cve_has_data(state.cve_has_data);
    ui.set_cve_group_summary(state.cve_group_summary.clone().into());
}

fn refresh_all(ui: &AppWindow, state: &mut State) {
    ui.set_scanning(state.scanning());
    refresh_page(ui, state);
    refresh_summary(ui, state);
    ui.set_processes(ModelRc::new(VecModel::from(state.processes.clone())));
    ui.set_startup_items(ModelRc::new(VecModel::from(state.startup_items.clone())));
    let quarantine_items = load_quarantine_items();
    ui.set_quarantine_items(ModelRc::new(VecModel::from(quarantine_items.clone())));
    ui.set_quarantine_total(quarantine_items.len().to_string().into());
    ui.set_quarantine_active(
        quarantine_items
            .iter()
            .filter(|i| i.status == "active")
            .count()
            .to_string()
            .into(),
    );
    ui.set_quarantine_restored(
        quarantine_items
            .iter()
            .filter(|i| i.status == "restored")
            .count()
            .to_string()
            .into(),
    );
    ui.set_update_items(ModelRc::new(VecModel::from(state.update_items.clone())));
    publish_cve(ui, state);
    ui.set_resource_items(ModelRc::new(VecModel::from(state.resource_items.clone())));
    ui.set_live_summary(state.live_summary.clone().into());
    ui.set_system_update_summary(state.system_update_summary.clone().into());
    publish_live(ui, state);

    ui.set_categories(ModelRc::new(VecModel::from(category_items(
        state.report.as_ref(),
    ))));
    publish_protections(ui, state);
    publish_connections(ui, state);
    publish_settings(ui, state);
    refresh_activity_data(state);
    publish_activity(ui, state);
    publish_apps(ui, state);

    let startup_total = state.startup_items.len();
    let startup_enabled = state
        .startup_items
        .iter()
        .filter(|i| i.state == "enabled")
        .count();
    let startup_review = state
        .startup_items
        .iter()
        .filter(|i| i.impact == "high" || i.impact == "medium")
        .count();
    ui.set_startup_total(startup_total.to_string().into());
    ui.set_startup_enabled(startup_enabled.to_string().into());
    ui.set_startup_review(startup_review.to_string().into());

    let updates_total = state.update_items.len();
    let updates_security = state
        .update_items
        .iter()
        .filter(|i| i.status == "security")
        .count();
    ui.set_updates_total_count(updates_total.to_string().into());
    ui.set_updates_security_count(updates_security.to_string().into());
    // The system update path (apt-get/dnf/pacman) exists, and there is
    // something pending for the explicit install to act on.
    ui.set_update_supported(
        yata_core::remediate::system_update_preview().is_some() && updates_total > 0,
    );
    let vuln_update_preview: Vec<UpdateItem> = state.update_items.iter().take(8).cloned().collect();
    let preview_count = vuln_update_preview.len();
    ui.set_vuln_update_items(ModelRc::new(VecModel::from(vuln_update_preview)));
    ui.set_vuln_updates_note(
        if updates_total > preview_count {
            format!(
                "Showing first {} of {} pending updates · full list in System Updates",
                preview_count, updates_total
            )
        } else {
            "Explicit install confirmed; nothing runs without confirmation".to_string()
        }
        .into(),
    );

    let priorities = state
        .report
        .as_ref()
        .map(priority_items)
        .unwrap_or_default();
    ui.set_attention_count(
        if priorities.is_empty() {
            String::new()
        } else {
            format!(
                "{} sorted by severity",
                plural(priorities.len(), "finding", "findings")
            )
        }
        .into(),
    );
    let threat_total = priorities.len();
    let threat_high = priorities
        .iter()
        .filter(|p| p.severity == "Critical" || p.severity == "High")
        .count();
    let threat_categories = priorities
        .iter()
        .map(|p| p.category_key.clone())
        .collect::<HashSet<_>>()
        .len();
    ui.set_threat_total(threat_total.to_string().into());
    ui.set_threat_high(threat_high.to_string().into());
    ui.set_threat_categories(threat_categories.to_string().into());
    let vuln_rows: Vec<PriorityItem> = priorities
        .iter()
        .filter(|p| p.category_key == "exposure" || p.category_key == "updates")
        .cloned()
        .collect();
    ui.set_vuln_findings_count(vuln_rows.len().to_string().into());
    ui.set_vuln_findings(ModelRc::new(VecModel::from(vuln_rows)));
    ui.set_priorities(ModelRc::new(VecModel::from(priorities)));

    let visible = visible_items(state);
    let scope_total = state
        .report
        .as_ref()
        .map(|r| {
            r.checks
                .iter()
                .filter(|c| state.category.is_none_or(|cat| c.meta.category == cat))
                .count()
        })
        .unwrap_or(0);
    ui.set_visible_checks(ModelRc::new(VecModel::from(visible)));
    ui.set_category_count(format!("{} categories · scans read-only", Category::ALL.len()).into());
    ui.set_list_heading(
        if state.report.is_some() {
            "Worst findings first. Select a check to see evidence and the recommended fix."
        } else {
            "Checks appear here after a scan; run one from the top bar."
        }
        .into(),
    );
    ui.set_list_count(
        if state.report.is_some() {
            format!("{scope_total} of {} checks", state.metas.len())
        } else {
            format!("{} checks", state.metas.len())
        }
        .into(),
    );

    refresh_selection(ui, state);
}

fn show_notice(ui: &AppWindow, text: String) {
    ui.set_notice(text.into());
    let weak = ui.as_weak();
    slint::Timer::single_shot(Duration::from_secs(8), move || {
        if let Some(app) = weak.upgrade() {
            app.set_notice("".into());
        }
    });
}

// ---------------------------------------------------------------------------
// Rooted CLI helpers for the explicit fix and update actions
// ---------------------------------------------------------------------------

/// Path of the sibling `yata-cli` that ships next to this executable.
fn cli_sibling_path() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("yata-guard"));
    exe.parent()
        .map(|p| p.join("yata-cli"))
        .unwrap_or_else(|| PathBuf::from("yata-cli"))
}

/// Run the sibling `yata-cli` as root: directly when already root,
/// otherwise via pkexec/sudo. Returns the captured output, or `None`
/// when the elevation helper is missing.
fn run_rooted_cli(subcommand: &str, arg: Option<&str>) -> Option<std::process::Output> {
    let cli_path = cli_sibling_path();
    if yata_core::util::is_root() {
        let mut cmd = std::process::Command::new(&cli_path);
        cmd.arg(subcommand);
        if let Some(a) = arg {
            cmd.arg(a);
        }
        cmd.output().ok()
    } else {
        let run_with = |program: &str| -> Option<std::process::Output> {
            let mut cmd = std::process::Command::new(program);
            cmd.arg(&cli_path).arg(subcommand);
            if let Some(a) = arg {
                cmd.arg(a);
            }
            cmd.output().ok()
        };
        run_with("pkexec").or_else(|| run_with("sudo"))
    }
}

/// Combine the CLI's stdout and stderr for the UI notice.
fn output_text(output: &std::process::Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut text = stdout.trim_end().to_string();
    if !stderr.trim().is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(stderr.trim());
    }
    text.trim().to_string()
}

/// Re-read the pending package update list and refresh the affected UI.
fn refresh_updates_view(ui: &AppWindow) {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let (items, summary) = scan_updates();
        state.update_items = items;
        state.system_update_summary = summary;
        refresh_all(ui, &mut state);
    });
}

// ---------------------------------------------------------------------------
// Scanning on a background thread
// ---------------------------------------------------------------------------

fn start_scan(ui: &AppWindow, state: &mut State) {
    if state.scanning() {
        return;
    }
    state.seq += 1;
    let seq = state.seq;
    let cancel = Arc::new(AtomicBool::new(false));
    state.cancel = Some(cancel.clone());
    let total = state.metas.len();
    let deep_mode = ui.get_deep();

    log_activity(
        "scan",
        "info",
        "Yata Guard",
        &format!(
            "Scan started ({} mode)",
            if deep_mode { "deep" } else { "quick" }
        ),
        "",
    );

    ui.set_scanning(true);
    ui.set_scan_progress(format!("Scanning 0 / {total}").into());
    refresh_page(ui, state);

    let mut ctx = ScanContext::new(
        Duration::from_secs(COMMAND_TIMEOUT_SECS),
        Duration::from_secs(OVERALL_TIMEOUT_SECS),
    );
    ctx.cancel = cancel;
    ctx.set_deep(deep_mode);

    // Shared counter for completed checks; the activity callback reads it so
    // the live label can show "Scanning n / total · ..." while a long check
    // (the threat walk) is still running.
    let done = Arc::new(AtomicUsize::new(0));
    let done_progress = done.clone();
    let done_activity = done.clone();
    let titles: HashMap<&'static str, &'static str> =
        state.metas.iter().map(|m| (m.id, m.title)).collect();
    let weak_ui = ui.as_weak();
    let weak_ui_activity = weak_ui.clone();
    let activity = Arc::new(move |update: ActivityUpdate| {
        let title = titles
            .get(update.check_id)
            .copied()
            .unwrap_or("threat scan");
        let n = done_activity.load(Ordering::Relaxed);
        let line = format!(
            "Scanning {n} / {total} · {title} · {} files",
            yata_core::util::human_bytes(update.bytes)
        );
        let weak = weak_ui_activity.clone();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else { return };
            let active = STATE.with(|s| {
                let st = s.borrow();
                st.seq == seq && st.scanning()
            });
            if active {
                app.set_scan_progress(line.clone().into());
            }
        });
    });
    ctx.activity = Some(activity);

    let weak = ui.as_weak();

    let spawned = std::thread::Builder::new()
        .name("yata-scan".into())
        .spawn(move || {
            let checks = all_checks();
            let progress = |report: CheckReport| {
                let n = done_progress.fetch_add(1, Ordering::Relaxed) + 1;
                let title = report.meta.title.to_string();
                let weak = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak.upgrade() else { return };
                    let active = STATE.with(|s| {
                        let st = s.borrow();
                        st.seq == seq && st.scanning()
                    });
                    if active {
                        app.set_scan_progress(format!("Scanning {n} / {total} · {title}").into());
                    }
                });
            };
            let report = run_scan(&checks, &ctx, Some(&progress));
            let cancelled = ctx.cancelled();
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(app) = weak.upgrade() else { return };
                let outcome = STATE.with(|s| {
                    let mut st = s.borrow_mut();
                    if st.seq != seq {
                        return None;
                    }
                    st.cancel = None;
                    if cancelled {
                        st.threat_prompt = false;
                        st.threat_queue.clear();
                        log_activity(
                            "scan",
                            "warning",
                            "Yata Guard",
                            "Scan stopped by user",
                            "Previous report kept",
                        );
                        return Some((false, None));
                    }
                    st.report = Some(report);
                    if let Some(report) = st.report.as_ref() {
                        let summary = &report.summary;
                        log_activity(
                            "scan",
                            "success",
                            "Yata Guard",
                            &format!(
                                "Scan complete in {} · score {} (grade {})",
                                format_duration(summary.duration_ms),
                                summary.score,
                                summary.grade.label()
                            ),
                            &format!(
                                "{} mode · {} checks · {} failed · {} warning",
                                if deep_mode { "deep" } else { "quick" },
                                report.checks.len(),
                                summary.counts.fail,
                                summary.counts.warning
                            ),
                        );
                    }
                    if st.selected.is_some_and(|sel| sel >= st.metas.len()) {
                        st.selected = None;
                    }
                    // If the operator has not chosen a check yet, open the
                    // most serious finding so the detail panel is useful.
                    if st.selected.is_none() {
                        let report = st.report.as_ref().expect("report just stored");
                        let top = report
                            .checks
                            .iter()
                            .enumerate()
                            .filter(|(_, r)| {
                                matches!(
                                    r.outcome.status,
                                    Status::Fail | Status::Warning | Status::Error
                                )
                            })
                            .max_by_key(|(_, r)| {
                                (r.meta.severity.weight(), r.outcome.status.rank())
                            })
                            .map(|(index, _)| index);
                        st.selected = top;
                    }
                    let candidates = match st.report.as_ref() {
                        Some(report) => collect_threat_candidates(report, &st.allowed_threat_paths),
                        None => Vec::new(),
                    };
                    for candidate in candidates {
                        if !st
                            .threat_queue
                            .iter()
                            .any(|queued| queued.path == candidate.path)
                        {
                            st.threat_queue.push(candidate);
                        }
                    }
                    st.threat_prompt = !st.threat_queue.is_empty();
                    let duration = st
                        .report
                        .as_ref()
                        .map(|r| r.summary.duration_ms)
                        .unwrap_or(0);
                    Some((true, Some(duration)))
                });

                match outcome {
                    Some((true, duration)) => {
                        app.set_close_confirm(false);
                        STATE.with(|s| {
                            let mut state = s.borrow_mut();
                            refresh_all(&app, &mut state);
                        });
                        show_notice(
                            &app,
                            format!(
                                "Scan complete in {}.",
                                format_duration(duration.unwrap_or(0))
                            ),
                        );
                    }
                    Some((false, _)) => {
                        app.set_close_confirm(false);
                        STATE.with(|s| {
                            let mut state = s.borrow_mut();
                            refresh_all(&app, &mut state);
                        });
                        show_notice(&app, "Scan stopped. The previous report was kept.".into());
                    }
                    None => {}
                }
            });
        });

    if let Err(error) = spawned {
        if let Some(flag) = STATE.with(|s| s.borrow_mut().cancel.take()) {
            flag.store(true, Ordering::Relaxed);
        }
        ui.set_scanning(false);
        STATE.with(|s| refresh_page(ui, &s.borrow()));
        show_notice(ui, format!("Could not start the scan thread: {error}"));
    } else {
        ui.set_scan_progress(format!("Scanning 0 / {total}").into());
    }
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

fn shorten_path(path: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME") {
        if let Ok(rest) = path.strip_prefix(PathBuf::from(home)) {
            return format!("~/{}", rest.display());
        }
    }
    path.display().to_string()
}

fn export_report(app: &AppWindow) {
    let snapshot = STATE.with(|s| {
        s.borrow()
            .report
            .as_ref()
            .map(|r| (r.generated_at.clone(), r.to_json_pretty()))
    });
    let Some((generated_at, json)) = snapshot else {
        show_notice(
            app,
            "Run a scan first — there is no report to export yet.".into(),
        );
        return;
    };

    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let dir = base.join("yata-guard").join("reports");
    match write_export(&dir, &generated_at, &json) {
        Ok(path) => show_notice(app, format!("Report saved to {}", shorten_path(&path))),
        Err(error) => show_notice(
            app,
            format!("Could not save report in {}: {error}", shorten_path(&dir)),
        ),
    }
}

/// Write a timestamped report plus `latest.json` into `dir`.
fn write_export(dir: &Path, generated_at: &str, json: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let stamp: String = generated_at
        .trim_end_matches('Z')
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let stamp = if stamp.is_empty() {
        "scan".to_string()
    } else {
        stamp
    };
    let path = dir.join(format!("scan-{stamp}.json"));
    yata_core::util::write_atomic(&path, json)?;
    yata_core::util::write_atomic(&dir.join("latest.json"), json)?;
    Ok(path)
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

fn set_host(ui: &AppWindow, state: &State) {
    let host = &state.host;
    let name = if host.hostname.is_empty() {
        "this machine"
    } else {
        host.hostname.as_str()
    };
    ui.set_host_name(name.into());
    ui.set_host_os(format!("{} · {}", host.os_name, host.arch).into());
    ui.set_host_kernel(format!("kernel {}", host.kernel).into());
    ui.set_host_session(
        if state.root {
            "Administrator"
        } else {
            "Standard user"
        }
        .into(),
    );
    ui.set_version_text(format!("v{VERSION}").into());
}

/// Runs the launch preloader timeline once the window is actually mapped.
///
/// The timers in here are measured from the moment the window becomes visible.
/// Registering them before the window is shown made the whole sequence expire
/// while Slint was still mapping the window, so the user never saw it.
fn start_preloader(ui: &AppWindow) {
    // The real Yata mark traces itself layer by layer, then lifts, drops with
    // a full spin, bounces to a rest with the name written underneath, holds
    // briefly, and fades into the app. All steps are timed single shots; the
    // bounce motion itself is animated by the phase states in app.slint.
    let weak = ui.as_weak();
    let draw_total = PRELOAD_OUTLINE_MS + PRELOAD_FILL_FADE_MS;

    // Phase 1: trace the logo contours bit by bit, filling each layer as soon
    // as its outline closes.
    slint::Timer::single_shot(Duration::from_millis(PRELOAD_DRAW_START), {
        let weak = weak.clone();
        move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            app.set_preload_phase(1);
            apply_preload_frame(&app, 0.0);

            let timer_slot: Rc<RefCell<Option<slint::Timer>>> = Rc::new(RefCell::new(None));
            *timer_slot.borrow_mut() = Some(slint::Timer::default());
            let cb_slot = timer_slot.clone();
            let cb_weak = weak.clone();
            let started = Instant::now();
            let draw_total = draw_total as f32;
            if let Some(timer) = timer_slot.borrow().as_ref() {
                timer.start(
                    slint::TimerMode::Repeated,
                    Duration::from_millis(16),
                    move || {
                        let elapsed = started.elapsed().as_millis() as f32;
                        if let Some(app) = cb_weak.upgrade() {
                            apply_preload_frame(&app, elapsed.min(draw_total));
                        }
                        if elapsed >= draw_total {
                            if let Some(timer) = cb_slot.borrow().as_ref() {
                                timer.stop();
                            }
                        }
                    },
                );
            };
        }
    });

    // Phase 2: the finished mark lifts in anticipation and the written name
    // fades in underneath; the outline strokes hand over to the solid fills.
    let bounce_start = PRELOAD_DRAW_START + draw_total + PRELOAD_HOLD_AFTER_DRAW_MS;
    slint::Timer::single_shot(Duration::from_millis(bounce_start), {
        let weak = weak.clone();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_preload_phase(2);
                app.set_preload_outline_opacity(0.0);
                app.set_preload_text_opacity(1.0);
                app.set_preload_progress(1.0);
            }
        }
    });

    // Phase 3: drop with a full spin; a short-lived repeated timer re-renders
    // the rotation each frame until the mark lands.
    let drop_start = bounce_start + PRELOAD_LIFT_MS;
    slint::Timer::single_shot(Duration::from_millis(drop_start), {
        let weak = weak.clone();
        move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            app.set_preload_phase(3);

            let timer_slot: Rc<RefCell<Option<slint::Timer>>> = Rc::new(RefCell::new(None));
            *timer_slot.borrow_mut() = Some(slint::Timer::default());
            let cb_slot = timer_slot.clone();
            let cb_weak = weak.clone();
            let started = Instant::now();
            if let Some(timer) = timer_slot.borrow().as_ref() {
                timer.start(
                    slint::TimerMode::Repeated,
                    Duration::from_millis(16),
                    move || {
                        let elapsed = started.elapsed().as_millis() as f32;
                        let drop_ms = PRELOAD_DROP_MS as f32;
                        let rotation = if elapsed < drop_ms {
                            let u = elapsed / drop_ms;
                            -360.0 * (1.0 - u * u)
                        } else {
                            0.0
                        };
                        if let Some(app) = cb_weak.upgrade() {
                            app.set_preload_spin(rotation);
                        }
                        if elapsed >= drop_ms {
                            if let Some(timer) = cb_slot.borrow().as_ref() {
                                timer.stop();
                            }
                        }
                    },
                );
            };
        }
    });

    // Landing, two diminishing bounces, then settled / "Protection ready".
    let land = drop_start + PRELOAD_DROP_MS;
    let schedule: [(u64, i32); 5] = [(0, 4), (240, 5), (430, 6), (580, 7), (710, 8)];
    for (delay, phase) in schedule {
        let weak = weak.clone();
        slint::Timer::single_shot(Duration::from_millis(land + delay), move || {
            if let Some(app) = weak.upgrade() {
                app.set_preload_phase(phase);
            }
        });
    }

    // Hold the ready state briefly, then fade the overlay away to the app.
    let ready = land + 710;
    slint::Timer::single_shot(Duration::from_millis(ready + PRELOAD_FADE_DELAY_MS), {
        let weak = weak.clone();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_preload_fading(true);
            }
        }
    });
    slint::Timer::single_shot(
        Duration::from_millis(ready + PRELOAD_FADE_DELAY_MS + PRELOAD_FADE_MS),
        {
            let weak = weak.clone();
            move || {
                if let Some(app) = weak.upgrade() {
                    app.set_preload_visible(false);
                }
            }
        },
    );
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;

    STATE.with(|s| {
        let mut state = s.borrow_mut();
        set_host(&ui, &state);
        refresh_startup_data(&mut state);
        refresh_app_data(&mut state);
        refresh_all(&ui, &mut state);
    });

    {
        let weak = ui.as_weak();
        ui.on_request_scan(move || {
            let Some(app) = weak.upgrade() else { return };
            STATE.with(|s| {
                let mut state = s.borrow_mut();
                start_scan(&app, &mut state);
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_cancel(move || {
            STATE.with(|s| {
                if let Some(flag) = &s.borrow().cancel {
                    flag.store(true, Ordering::SeqCst);
                }
            });
            if let Some(app) = weak.upgrade() {
                app.set_scan_progress("Stopping…".into());
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_navigate(move |key: SharedString| {
            let key = key.to_string();
            STATE.with(|s| {
                let mut state = s.borrow_mut();
                match key.as_str() {
                    "overview" => {
                        state.overview = true;
                        state.view = "overview".to_string();
                        state.category = None;
                    }
                    "all" => {
                        state.overview = false;
                        state.view = "checks".to_string();
                        state.category = None;
                    }
                    "tasks" => {
                        state.overview = false;
                        state.view = "tasks".to_string();
                        state.category = None;
                    }
                    "startup" => {
                        state.overview = false;
                        state.view = "startup".to_string();
                        state.category = None;
                        refresh_startup_data(&mut state);
                    }
                    "apps" => {
                        state.overview = false;
                        state.view = "apps".to_string();
                        state.category = None;
                        refresh_startup_data(&mut state);
                        refresh_app_data(&mut state);
                    }
                    "protections" => {
                        state.overview = false;
                        state.view = "protections".to_string();
                        state.category = None;
                    }
                    "updates" => {
                        state.overview = false;
                        state.view = "updates".to_string();
                        state.category = None;
                        let (items, summary) = scan_updates();
                        state.update_items = items;
                        state.system_update_summary = summary;
                    }
                    "settings" => {
                        state.overview = false;
                        state.view = "settings".to_string();
                        state.category = None;
                        state.settings_items = scan_settings();
                    }
                    "realtime" => {
                        state.overview = false;
                        state.view = "realtime".to_string();
                        state.category = None;
                    }
                    "web" => {
                        state.overview = false;
                        state.view = "web".to_string();
                        state.category = None;
                    }
                    "ransomware" => {
                        state.overview = false;
                        state.view = "ransomware".to_string();
                        state.category = None;
                    }
                    "fim" => {
                        state.overview = false;
                        state.view = "fim".to_string();
                        state.category = None;
                    }
                    "compliance" => {
                        state.overview = false;
                        state.view = "compliance".to_string();
                        state.category = None;
                    }
                    "threats" => {
                        state.overview = false;
                        state.view = "threats".to_string();
                        state.category = None;
                    }
                    "network" => {
                        state.overview = false;
                        state.view = "network".to_string();
                        state.category = None;
                        refresh_connections_data(&mut state);
                    }
                    "vulnerabilities" | "vulnerability" => {
                        state.overview = false;
                        state.view = "vulnerabilities".to_string();
                        state.category = Some(Category::Updates);
                        refresh_cve_data(&mut state);
                    }
                    "quarantine" => {
                        state.overview = false;
                        state.view = "quarantine".to_string();
                        state.category = None;
                    }
                    "activity" => {
                        state.overview = false;
                        state.view = "activity".to_string();
                        state.category = None;
                        refresh_activity_data(&mut state);
                    }
                    other => {
                        state.overview = false;
                        state.view = "checks".to_string();
                        state.category = parse_category_key(other);
                    }
                }
                // The detail panel follows the view: show the worst finding
                // in the newly selected scope instead of leaving a check from
                // another category on screen.
                state.selected = top_visible_index(&state);
            });
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    if state.view == "tasks" {
                        refresh_live(&app, &mut state);
                    }
                    refresh_all(&app, &mut state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_check(move |key: i32| {
            STATE.with(|s| {
                let mut state = s.borrow_mut();
                let key = key.max(0) as usize;
                if key < state.metas.len() {
                    state.selected = Some(key);
                }
            });
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| refresh_selection(&app, &s.borrow()));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_clear_check(move || {
            STATE.with(|s| s.borrow_mut().selected = None);
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| refresh_selection(&app, &s.borrow()));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_show_check_by_id(move |id: SharedString| {
            let id = id.to_string();
            STATE.with(|s| {
                let mut state = s.borrow_mut();
                if let Some(index) = state
                    .metas
                    .iter()
                    .position(|meta| meta.id.eq_ignore_ascii_case(&id))
                {
                    state.selected = Some(index);
                    state.overview = false;
                    state.category = Some(state.metas[index].category);
                }
            });
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_all(&app, &mut state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_refresh_live(move || {
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_live(&app, &mut state);
                    refresh_all(&app, &mut state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_export(move || {
            if let Some(app) = weak.upgrade() {
                export_report(&app);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_window_minimize(move || {
            if let Some(app) = weak.upgrade() {
                app.window().set_minimized(true);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_window_toggle_maximize(move || {
            if let Some(app) = weak.upgrade() {
                USER_WINDOW_ACTION.store(true, Ordering::Relaxed);
                let next = !app.window().is_maximized();
                app.window().set_maximized(next);
                app.set_window_maximized(next);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_window_close(move || {
            STATE.with(|s| {
                if let Some(flag) = &s.borrow().cancel {
                    flag.store(true, Ordering::SeqCst);
                }
            });
            if let Some(app) = weak.upgrade() {
                app.set_close_confirm(false);
                app.window().hide().ok();
                let _ = slint::quit_event_loop();
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_filter_protections(move |query: SharedString| {
            STATE.with(|s| s.borrow_mut().protection_filter = query.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| publish_protections(&app, &s.borrow()));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_filter_connections(move |query: SharedString| {
            STATE.with(|s| s.borrow_mut().connection_filter = query.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| publish_connections(&app, &s.borrow()));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_filter_apps(move |query: SharedString| {
            STATE.with(|s| s.borrow_mut().app_query = query.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| publish_apps(&app, &s.borrow()));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_filter_activity(move |query: SharedString| {
            STATE.with(|s| s.borrow_mut().activity_query = query.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_activity_data(&mut state);
                    publish_activity(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_activity_kind(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().activity_kind = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_activity_data(&mut state);
                    publish_activity(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_activity_severity(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().activity_severity = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_activity_data(&mut state);
                    publish_activity(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_activity_source(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().activity_source = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_activity_data(&mut state);
                    publish_activity(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_activity_range(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().activity_range = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_activity_data(&mut state);
                    publish_activity(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_filter_cve(move |query: SharedString| {
            STATE.with(|s| s.borrow_mut().cve_query = query.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    apply_cve_filters(&mut state);
                    publish_cve(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_cve_severity(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().cve_severity = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    apply_cve_filters(&mut state);
                    publish_cve(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_cve_fix(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().cve_fix = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    apply_cve_filters(&mut state);
                    publish_cve(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_cve_age(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().cve_age = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    apply_cve_filters(&mut state);
                    publish_cve(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_cve_group(move |value: SharedString| {
            STATE.with(|s| s.borrow_mut().cve_group = value.to_string());
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    apply_cve_filters(&mut state);
                    publish_cve(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_activity_refresh(move || {
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_activity_data(&mut state);
                    publish_activity(&app, &state);
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_select_connection(move |key: i32| {
            STATE.with(|s| {
                let mut state = s.borrow_mut();
                let key = key.max(0) as usize;
                if key < state.connections.len() {
                    state.connection_selected = Some(key);
                }
            });
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| publish_connections(&app, &s.borrow()));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.window().on_close_requested(move || {
            let scanning = STATE.with(|s| s.borrow().scanning());
            if scanning {
                if let Some(app) = weak.upgrade() {
                    app.set_close_confirm(true);
                }
                slint::CloseRequestResponse::KeepWindowShown
            } else {
                slint::Timer::single_shot(Duration::from_millis(10), move || {
                    let _ = slint::quit_event_loop();
                });
                slint::CloseRequestResponse::HideWindow
            }
        });
    }
    {
        let weak = ui.as_weak();
        let live_timer = slint::Timer::default();
        live_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(2000),
            move || {
                if let Some(app) = weak.upgrade() {
                    let maximized = app.window().is_maximized();
                    if maximized != app.get_window_maximized() {
                        app.set_window_maximized(maximized);
                    }
                    STATE.with(|s| {
                        let mut state = s.borrow_mut();
                        if state.view == "overview"
                            || state.view == "tasks"
                            || state.view == "network"
                        {
                            refresh_live(&app, &mut state);
                            if state.view == "network" {
                                state.network_ticks = state.network_ticks.wrapping_add(1);
                                if state.network_ticks % 3 == 0 {
                                    refresh_connections_data(&mut state);
                                }
                                publish_connections(&app, &state);
                            }
                        }
                    });
                }
            },
        );
        std::mem::forget(live_timer);
    }
    // Fix review: show the plan for the selected check before execution.
    {
        let weak = ui.as_weak();
        ui.on_request_fix_review(move |id: SharedString| {
            let id = id.to_string();
            if let Some(app) = weak.upgrade() {
                match yata_core::remediate::fix_preview(&id) {
                    Some(preview) => {
                        let label = preview.label.clone();
                        let body = preview.body();
                        app.set_fix_confirm(true);
                        app.set_pending_fix_id(id.clone().into());
                        app.set_pending_fix_title(label.into());
                        app.set_pending_fix_body(body.into());
                    }
                    None => {
                        app.set_notice(format!("No automated fix is available for {id}.").into());
                    }
                }
            }
        });
    }

    // Update review: show the package-manager plan for the explicit install.
    {
        let weak = ui.as_weak();
        ui.on_request_update_review(move || {
            if let Some(app) = weak.upgrade() {
                match yata_core::remediate::system_update_preview() {
                    Some(preview) => {
                        app.set_update_confirm(true);
                        app.set_update_confirm_title("Install pending system updates?".into());
                        app.set_update_confirm_body(preview.body().into());
                    }
                    None => {
                        app.set_notice(
                            "No supported package manager found (apt-get, dnf or pacman).".into(),
                        );
                    }
                }
            }
        });
    }

    // CVE remediation preview: show the package-manager plan for a fixed
    // advisory before the normal update flow is confirmed.
    {
        let weak = ui.as_weak();
        ui.on_request_cve_preview(move |id: SharedString, package: SharedString, installed: SharedString, fixed: SharedString| {
            let id = id.to_string();
            let package = package.to_string();
            let installed = installed.to_string();
            let fixed = fixed.to_string();
            if let Some(app) = weak.upgrade() {
                let mut lines: Vec<String> = vec![
                    format!("Advisory: {id}"),
                    format!("Package: {package}"),
                    format!("Installed → fixed: {installed} → {fixed}"),
                ];
                if let Some(preview) = yata_core::remediate::system_update_preview() {
                    lines.push(format!("Package manager: {}", preview.manager));
                    for command in &preview.commands {
                        lines.push(format!("Command: {command}"));
                    }
                    lines.push(format!("Planned: {}", preview.note));
                } else {
                    lines.push(
                        "No supported package manager found (apt-get, dnf or pacman).".to_string(),
                    );
                }
                lines.push(
                    "This shows the trusted package manager plan for pending system updates. The existing update flow installs all pending package updates, not only this package. No changes have been made yet."
                        .to_string(),
                );
                let body = lines.join("\n");
                app.set_cve_preview(true);
                app.set_cve_preview_title(format!("Remediation preview — {package}").into());
                app.set_cve_preview_body(body.into());
            }
        });
    }

    // Closing the CVE remediation preview.
    {
        let weak = ui.as_weak();
        ui.on_close_cve_preview(move || {
            if let Some(app) = weak.upgrade() {
                app.set_cve_preview(false);
                app.set_cve_preview_body(String::new().into());
            }
        });
    }

    // Confirm the system update flow after closing the CVE preview.
    {
        let weak = ui.as_weak();
        ui.on_request_cve_preview_install(move || {
            if let Some(app) = weak.upgrade() {
                app.set_cve_preview(false);
                app.set_cve_preview_body(String::new().into());
                if let Some(preview) = yata_core::remediate::system_update_preview() {
                    app.set_update_confirm(true);
                    app.set_update_confirm_title("Install pending system updates?".into());
                    app.set_update_confirm_body(preview.body().into());
                } else {
                    app.set_notice(
                        "No supported package manager found (apt-get, dnf or pacman).".into(),
                    );
                }
            }
        });
    }

    // Explicit fix execution. The fix may trigger an administrator
    // authentication prompt, so it runs on a background thread and the
    // result is reported back through the event loop.
    {
        let weak = ui.as_weak();
        ui.on_request_fix(move |id: SharedString| {
            let id = id.to_string();
            if let Some(app) = weak.upgrade() {
                if app.get_action_busy() {
                    app.set_notice("Another action is already running.".into());
                    return;
                }
                app.set_action_busy(true);
            }
            let id_for_thread = id.clone();
            let weak2 = weak.clone();
            std::thread::spawn(move || {
                let output = run_rooted_cli("fix", Some(&id_for_thread));
                let result = output.map(|o| (o.status.code(), output_text(&o)));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak2.upgrade() {
                        app.set_action_busy(false);
                        match result {
                            Some((code, text)) => {
                                if code == Some(0) || code == Some(1) {
                                    log_activity(
                                        "fix",
                                        "success",
                                        "Remediation",
                                        &format!("Applied fix for {id}"),
                                        &text,
                                    );
                                    let notice = if text.trim().is_empty() {
                                        format!("Fix applied for {id}.")
                                    } else {
                                        format!("Fix applied for {id}. {text}")
                                    };
                                    app.set_notice(notice.into());
                                    STATE.with(|st| {
                                        let mut state = st.borrow_mut();
                                        start_scan(&app, &mut state);
                                    });
                                } else {
                                    log_activity(
                                        "fix",
                                        "critical",
                                        "Remediation",
                                        &format!("Fix failed for {id}"),
                                        &text,
                                    );
                                    let notice = if text.trim().is_empty() {
                                        format!("Fix failed for {id}.")
                                    } else {
                                        format!("Fix failed for {id}. {text}")
                                    };
                                    app.set_notice(notice.into());
                                }
                            }
                            None => {
                                log_activity(
                                    "fix",
                                    "critical",
                                    "Remediation",
                                    &format!("Fix failed for {id}"),
                                    "Could not start yata-cli (pkexec/sudo missing?).",
                                );
                                app.set_notice(
                                    "Could not start yata-cli (pkexec/sudo missing?).".into(),
                                );
                            }
                        }
                        refresh_activity_if_view(&app);
                    }
                });
            });
        });
    }

    // Protection switch review: show the enable/disable plan before execution.
    {
        let weak = ui.as_weak();
        ui.on_request_protection_toggle_review(move |id: SharedString, enable: bool| {
            let id = id.to_string();
            if let Some(app) = weak.upgrade() {
                let preview = if enable {
                    match yata_core::remediate::fix_preview(&id) {
                        Some(preview) => Some(preview),
                        None => {
                            app.set_notice(
                                format!("No automated fix is available for {id}.").into(),
                            );
                            None
                        }
                    }
                } else {
                    match yata_core::remediate::disable_preview(&id) {
                        Some(preview) => Some(preview),
                        None => {
                            app.set_notice(
                                format!("Disabling protection control {id} is not supported.")
                                    .into(),
                            );
                            None
                        }
                    }
                };
                if let Some(preview) = preview {
                    let title = preview.label.clone();
                    let body = preview.body();
                    app.set_pending_protection_id(id.into());
                    app.set_pending_protection_enable(enable);
                    app.set_pending_protection_title(title.into());
                    app.set_pending_protection_body(body.into());
                    app.set_protection_confirm(true);
                }
            }
        });
    }

    // Explicit disable/revert execution. Runs on a background thread because
    // it may trigger an administrator authentication prompt.
    {
        let weak = ui.as_weak();
        ui.on_request_disable(move |id: SharedString| {
            let id = id.to_string();
            if let Some(app) = weak.upgrade() {
                if app.get_action_busy() {
                    app.set_notice("Another action is already running.".into());
                    return;
                }
                app.set_action_busy(true);
            }
            let id_for_thread = id.clone();
            let weak2 = weak.clone();
            std::thread::spawn(move || {
                let output = run_rooted_cli("disable", Some(&id_for_thread));
                let result = output.map(|o| (o.status.code(), output_text(&o)));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak2.upgrade() {
                        app.set_action_busy(false);
                        match result {
                            Some((code, text)) => {
                                if code == Some(0) || code == Some(1) {
                                    log_activity(
                                        "fix",
                                        "warning",
                                        "Protections",
                                        &format!("Disabled protection control {id}"),
                                        &text,
                                    );
                                    let notice = if text.trim().is_empty() {
                                        format!("Disabled protection control {id}.")
                                    } else {
                                        format!("Disabled protection control {id}. {text}")
                                    };
                                    app.set_notice(notice.into());
                                    STATE.with(|st| {
                                        let mut state = st.borrow_mut();
                                        start_scan(&app, &mut state);
                                    });
                                } else {
                                    log_activity(
                                        "fix",
                                        "critical",
                                        "Protections",
                                        &format!("Failed to disable protection control {id}"),
                                        &text,
                                    );
                                    let notice = if text.trim().is_empty() {
                                        format!("Failed to disable protection control {id}.")
                                    } else {
                                        format!("Failed to disable protection control {id}. {text}")
                                    };
                                    app.set_notice(notice.into());
                                }
                            }
                            None => {
                                log_activity(
                                    "fix",
                                    "critical",
                                    "Protections",
                                    &format!("Failed to disable protection control {id}"),
                                    "Could not start yata-cli (pkexec/sudo missing?).",
                                );
                                app.set_notice(
                                    "Could not start yata-cli (pkexec/sudo missing?).".into(),
                                );
                            }
                        }
                        refresh_activity_if_view(&app);
                    }
                });
            });
        });
    }

    // Explicit system update execution (distribution package manager).
    {
        let weak = ui.as_weak();
        ui.on_request_update(move || {
            if let Some(app) = weak.upgrade() {
                if app.get_action_busy() {
                    app.set_notice("Another action is already running.".into());
                    return;
                }
                if !app.get_update_supported() {
                    app.set_notice(
                        "No pending updates to install or no supported package manager.".into(),
                    );
                    return;
                }
                app.set_action_busy(true);
                app.set_updating(true);
            }
            let weak2 = weak.clone();
            std::thread::spawn(move || {
                let output = run_rooted_cli("update", None);
                let result = output.map(|o| (o.status.code(), output_text(&o)));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak2.upgrade() {
                        app.set_action_busy(false);
                        app.set_updating(false);
                        match result {
                            Some((code, text)) => {
                                if code == Some(0) || code == Some(1) {
                                    log_activity(
                                        "update",
                                        "success",
                                        "Updates",
                                        "Installed pending system updates",
                                        &text,
                                    );
                                    let notice = if text.trim().is_empty() {
                                        "System updates installed.".to_string()
                                    } else {
                                        text
                                    };
                                    app.set_notice(notice.into());
                                    refresh_updates_view(&app);
                                } else {
                                    log_activity(
                                        "update",
                                        "critical",
                                        "Updates",
                                        "System update install failed",
                                        &text,
                                    );
                                    let notice = if text.trim().is_empty() {
                                        "System update failed.".to_string()
                                    } else {
                                        format!("System update failed. {text}")
                                    };
                                    app.set_notice(notice.into());
                                }
                            }
                            None => {
                                log_activity(
                                    "update",
                                    "critical",
                                    "Updates",
                                    "System update install failed",
                                    "Could not start yata-cli (pkexec/sudo missing?).",
                                );
                                app.set_notice(
                                    "Could not start yata-cli (pkexec/sudo missing?).".into(),
                                );
                            }
                        }
                        refresh_activity_if_view(&app);
                    }
                });
            });
        });
    }

    // Startup toggle review: show exactly what will change before applying.
    {
        let weak = ui.as_weak();
        ui.on_request_startup_toggle_review(move |id: SharedString, enable: bool| {
            let id = id.to_string();
            let entry = STATE.with(|s| {
                let mut state = s.borrow_mut();
                if let Some(entry) = state.startup_entries.iter().find(|e| e.id == id).cloned() {
                    return Some(entry);
                }
                refresh_startup_data(&mut state);
                state.startup_entries.iter().find(|e| e.id == id).cloned()
            });
            if let Some(app) = weak.upgrade() {
                match entry {
                    Some(entry) => {
                        app.set_pending_startup_id(id.into());
                        app.set_pending_startup_enable(enable);
                        app.set_pending_startup_title(
                            format!(
                                "{} \"{}\" at startup?",
                                if enable { "Enable" } else { "Disable" },
                                entry.name
                            )
                            .into(),
                        );
                        app.set_pending_startup_body(
                            yata_core::startup::toggle_preview(&entry, enable).into(),
                        );
                        app.set_startup_confirm(true);
                    }
                    None => {
                        app.set_notice(
                            "That startup entry is no longer present; refreshing the list.".into(),
                        );
                        STATE.with(|s| {
                            let mut state = s.borrow_mut();
                            refresh_startup_data(&mut state);
                            refresh_app_data(&mut state);
                            refresh_all(&app, &mut state);
                        });
                    }
                }
            }
        });
    }

    // Quarantine restore/delete review: show exactly what will change.
    {
        let weak = ui.as_weak();
        ui.on_request_quarantine_restore(move |id: SharedString| {
            let id = id.to_string();
            let path = yata_core::quarantine::default_store()
                .list()
                .ok()
                .and_then(|items| {
                    items
                        .into_iter()
                        .find(|i| i.id == id)
                        .map(|i| i.path)
                })
                .unwrap_or_else(|| id.clone());
            if let Some(app) = weak.upgrade() {
                app.set_pending_quarantine_id(id.clone().into());
                app.set_pending_quarantine_delete(false);
                app.set_pending_quarantine_title(format!("Restore \"{}\"?", path).into());
                app.set_pending_quarantine_body(
                    "The stored copy is moved back to the original path only if that path no longer exists. If the original path still exists, the restore is refused and nothing changes.".into(),
                );
                app.set_quarantine_confirm(true);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_quarantine_delete(move |id: SharedString| {
            let id = id.to_string();
            let path = yata_core::quarantine::default_store()
                .list()
                .ok()
                .and_then(|items| {
                    items
                        .into_iter()
                        .find(|i| i.id == id)
                        .map(|i| i.path)
                })
                .unwrap_or_else(|| id.clone());
            if let Some(app) = weak.upgrade() {
                app.set_pending_quarantine_id(id.clone().into());
                app.set_pending_quarantine_delete(true);
                app.set_pending_quarantine_title(format!("Permanently delete \"{}\"?", path).into());
                app.set_pending_quarantine_body(
                    "This removes the stored copy and its record from the quarantine store. This cannot be undone.".into(),
                );
                app.set_quarantine_confirm(true);
            }
        });
    }
    // Quarantine refresh: reload the store into the GUI.
    {
        let weak = ui.as_weak();
        ui.on_request_quarantine_refresh(move || {
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_all(&app, &mut state);
                });
            }
        });
    }
    // Quarantine restore/delete execution. Restore is re-evaluated (it is
    // only moved back if the original path no longer exists); delete is
    // permanent and already required the confirmation dialog.
    {
        let weak = ui.as_weak();
        ui.on_request_quarantine_apply(move || {
            if let Some(app) = weak.upgrade() {
                if app.get_action_busy() {
                    app.set_notice("Another action is already running.".into());
                    return;
                }
                let id = app.get_pending_quarantine_id().to_string();
                let do_delete = app.get_pending_quarantine_delete();
                app.set_action_busy(true);
                let weak2 = weak.clone();
                std::thread::spawn(move || {
                    let store = yata_core::quarantine::default_store();
                    let result = if do_delete {
                        store.delete(&id)
                    } else {
                        store.restore(&id)
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak2.upgrade() {
                            app.set_action_busy(false);
                            match result {
                                Ok(true) => {
                                    let text = if do_delete { "Deleted." } else { "Restored." };
                                    app.set_notice(
                                        format!("{text} The quarantine store was refreshed.")
                                            .into(),
                                    );
                                    STATE.with(|s| {
                                        let mut state = s.borrow_mut();
                                        refresh_all(&app, &mut state);
                                    });
                                }
                                Ok(false) => {
                                    app.set_notice("That item is no longer active.".into());
                                }
                                Err(message) => {
                                    app.set_notice(
                                        format!("Quarantine action failed. {message}").into(),
                                    );
                                }
                            }
                        }
                    });
                });
            }
        });
    }

    // Threat decision prompt: explicit quarantine, allow-for-session or defer.
    {
        let weak = ui.as_weak();
        ui.on_request_threat_quarantine(move || {
            let Some(app) = weak.upgrade() else { return };
            if app.get_action_busy() {
                app.set_notice("Another action is already running.".into());
                return;
            }
            let candidate = STATE.with(|s| s.borrow().threat_queue.first().cloned());
            let Some(candidate) = candidate else {
                STATE.with(|s| publish_threat_prompt(&app, &s.borrow()));
                return;
            };
            let path = candidate.path;
            let reason = candidate.reason;
            app.set_action_busy(true);
            let weak2 = weak.clone();
            std::thread::spawn(move || {
                let result = yata_core::quarantine::default_store().quarantine(&path, &reason);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak2.upgrade() else { return };
                    app.set_action_busy(false);
                    match result {
                        Ok(item) => {
                            let quarantined = item.path;
                            STATE.with(|s| {
                                let mut state = s.borrow_mut();
                                state
                                    .threat_queue
                                    .retain(|queued| queued.path != quarantined);
                                state.threat_prompt = !state.threat_queue.is_empty();
                                refresh_all(&app, &mut state);
                            });
                            show_notice(
                                &app,
                                format!(
                                    "Quarantined {}. The file was moved into the quarantine store.",
                                    shorten_path(Path::new(&quarantined))
                                ),
                            );
                        }
                        Err(message) => {
                            show_notice(
                                &app,
                                format!(
                                    "Could not quarantine {}. {message}",
                                    shorten_path(Path::new(&path))
                                ),
                            );
                            STATE.with(|s| publish_threat_prompt(&app, &s.borrow()));
                        }
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_threat_allow(move || {
            let Some(app) = weak.upgrade() else { return };
            if app.get_action_busy() {
                app.set_notice("Another action is already running.".into());
                return;
            }
            let allowed = STATE.with(|s| {
                let mut state = s.borrow_mut();
                let candidate = state.threat_queue.first().cloned();
                if let Some(candidate) = &candidate {
                    state.allowed_threat_paths.insert(candidate.path.clone());
                    state.threat_queue.remove(0);
                    log_activity(
                        "threat",
                        "warning",
                        "Threat Investigation",
                        &format!("Allowed {} to run after detection review", candidate.path),
                        &candidate.reason,
                    );
                }
                state.threat_prompt = !state.threat_queue.is_empty();
                refresh_all(&app, &mut state);
                candidate.map(|c| c.path)
            });
            if let Some(path) = allowed {
                show_notice(
                    &app,
                    format!(
                        "Allowed {} to run for this session; it will not be prompted again.",
                        shorten_path(Path::new(&path))
                    ),
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_request_threat_defer(move || {
            let Some(app) = weak.upgrade() else { return };
            if app.get_action_busy() {
                app.set_notice("Another action is already running.".into());
                return;
            }
            let had_candidates = STATE.with(|s| {
                let mut state = s.borrow_mut();
                let deferred = std::mem::take(&mut state.threat_queue);
                state.threat_prompt = false;
                for candidate in &deferred {
                    log_activity(
                        "threat",
                        "warning",
                        "Threat Investigation",
                        &format!("Deferred detection decision for {}", candidate.path),
                        &candidate.reason,
                    );
                }
                refresh_all(&app, &mut state);
                !deferred.is_empty()
            });
            if had_candidates {
                show_notice(
                    &app,
                    "Decided later: no action was taken and the file was not allowed to run."
                        .into(),
                );
            }
        });
    }

    // Restore the toggle visuals if the user cancels the review dialog.
    {
        let weak = ui.as_weak();
        ui.on_request_startup_refresh(move || {
            if let Some(app) = weak.upgrade() {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    refresh_startup_data(&mut state);
                    refresh_all(&app, &mut state);
                });
            }
        });
    }

    // Startup toggle execution. Only user-writable files are touched, so no
    // administrator authentication is needed; it still runs on a background
    // thread so the UI stays responsive.
    {
        let weak = ui.as_weak();
        ui.on_request_startup_apply(move || {
            let Some(app) = weak.upgrade() else { return };
            if app.get_action_busy() {
                app.set_notice("Another action is already running.".into());
                return;
            }
            let id = app.get_pending_startup_id().to_string();
            let enable = app.get_pending_startup_enable();
            let entry_name = STATE.with(|s| {
                s.borrow()
                    .startup_entries
                    .iter()
                    .find(|entry| entry.id == id)
                    .map(|entry| entry.name.clone())
                    .unwrap_or_else(|| id.clone())
            });
            app.set_action_busy(true);
            let weak2 = weak.clone();
            std::thread::spawn(move || {
                let result = yata_core::startup::set_startup_enabled(&id, enable);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak2.upgrade() {
                        app.set_action_busy(false);
                        match result {
                            Ok(message) => {
                                let action = if enable { "Enabled" } else { "Disabled" };
                                log_activity(
                                    "startup",
                                    "success",
                                    "Startup Apps",
                                    &format!("{action} {entry_name} at startup"),
                                    &message,
                                );
                                let prefix = if enable { "Enabled:" } else { "Disabled:" };
                                app.set_notice(format!("{prefix} {message}").into());
                                STATE.with(|s| {
                                    let mut state = s.borrow_mut();
                                    refresh_startup_data(&mut state);
                                    refresh_app_data(&mut state);
                                    refresh_all(&app, &mut state);
                                });
                            }
                            Err(message) => {
                                let action = if enable { "enable" } else { "disable" };
                                log_activity(
                                    "startup",
                                    "critical",
                                    "Startup Apps",
                                    &format!("Failed to {action} {entry_name} at startup"),
                                    &message,
                                );
                                app.set_notice(format!("Startup change failed. {message}").into());
                                refresh_activity_if_view(&app);
                                STATE.with(|s| {
                                    let mut state = s.borrow_mut();
                                    refresh_app_data(&mut state);
                                    if state.view == "apps" {
                                        publish_apps(&app, &state);
                                    }
                                });
                            }
                        }
                    }
                });
            });
        });
    }

    // Optional start view, handy for screenshots and demos:
    // YATA_GUARD_VIEW=all or a category key such as `access`.
    if let Ok(view) = std::env::var("YATA_GUARD_VIEW") {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            match view.as_str() {
                "all" => {
                    state.overview = false;
                    state.view = "checks".to_string();
                    state.category = None;
                }
                "overview" => {
                    state.overview = true;
                    state.view = "overview".to_string();
                    state.category = None;
                }
                "tasks" => {
                    state.overview = false;
                    state.view = "tasks".to_string();
                    state.category = None;
                    let (processes, next, count) = read_processes(&state.prev_cpu_ticks);
                    state.prev_cpu_ticks = next;
                    state.processes = processes;
                    state.live_summary = format!("{count} processes · manual refresh");
                    let (total, avail, swap, _) = meminfo();
                    let used = total.saturating_sub(avail);
                    let pct = total.checked_div(100).map_or(0, |_| {
                        used.saturating_mul(100).checked_div(total).unwrap_or(0)
                    });
                    state.resource_items = vec![
                        ResourceItem {
                            label: "CPU".into(),
                            value: format!("{}%", cpu_percent_from_load()).into(),
                            detail: "Sampled once for this view".into(),
                            tone: "pass".into(),
                        },
                        ResourceItem {
                            label: "Memory".into(),
                            value: format!("{pct}%").into(),
                            detail: format!("{} MiB used of {} MiB", used / 1024, total / 1024)
                                .into(),
                            tone: "pass".into(),
                        },
                        ResourceItem {
                            label: "Swap".into(),
                            value: format!("{} MiB", swap / 1024).into(),
                            detail: "currently used".into(),
                            tone: if swap == 0 { "pass" } else { "warning" }.into(),
                        },
                    ];
                }
                "startup" => {
                    state.overview = false;
                    state.view = "startup".to_string();
                    state.category = None;
                    refresh_startup_data(&mut state);
                }
                "apps" => {
                    state.overview = false;
                    state.view = "apps".to_string();
                    state.category = None;
                    refresh_startup_data(&mut state);
                    refresh_app_data(&mut state);
                }
                "updates" => {
                    state.overview = false;
                    state.view = "updates".to_string();
                    state.category = None;
                    let (items, summary) = scan_updates();
                    state.update_items = items;
                    state.system_update_summary = summary;
                }
                "settings" => {
                    state.overview = false;
                    state.view = "settings".to_string();
                    state.category = None;
                    state.settings_items = scan_settings();
                }
                "protections" => {
                    state.overview = false;
                    state.view = "protections".to_string();
                    state.category = None;
                }
                "threats" => {
                    state.overview = false;
                    state.view = "threats".to_string();
                    state.category = None;
                }
                "network" => {
                    state.overview = false;
                    state.view = "network".to_string();
                    state.category = None;
                    refresh_connections_data(&mut state);
                }
                "vulnerabilities" => {
                    state.overview = false;
                    state.view = "vulnerabilities".to_string();
                    state.category = Some(Category::Updates);
                    refresh_cve_data(&mut state);
                }
                "quarantine" => {
                    state.overview = false;
                    state.view = "quarantine".to_string();
                    state.category = None;
                }
                "activity" => {
                    state.overview = false;
                    state.view = "activity".to_string();
                    state.category = None;
                    refresh_activity_data(&mut state);
                }
                other => {
                    if let Some(category) = parse_category_key(other) {
                        state.overview = false;
                        state.view = "checks".to_string();
                        state.category = Some(category);
                    }
                }
            }
        });
    }

    // Seed telemetry once so the dashboard has a real baseline before the
    // throttled live sampler starts firing.
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        refresh_live(&ui, &mut state);
        refresh_all(&ui, &mut state);
    });
    ui.set_window_maximized(ui.window().is_maximized());

    // Some X11 window managers auto-maximize new windows when they first
    // gain focus (the focus may arrive well after mapping). Restore the
    // designed window size on that first focus, unless the user has already
    // used our own maximize/restore control.
    {
        let weak = ui.as_weak();
        let restore_timer = slint::Timer::default();
        restore_timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_millis(200),
            move || {
                if let Some(app) = weak.upgrade() {
                    if app.window().is_maximized() {
                        app.window().set_maximized(false);
                    }
                    app.set_window_maximized(app.window().is_maximized());
                }
            },
        );
        std::mem::forget(restore_timer);
    }
    {
        let weak = ui.as_weak();
        let mut restored_first_maximize = false;
        let watch_timer = slint::Timer::default();
        watch_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(250),
            move || {
                if restored_first_maximize || USER_WINDOW_ACTION.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(app) = weak.upgrade() {
                    if app.window().is_maximized() {
                        restored_first_maximize = true;
                        app.window().set_maximized(false);
                        app.set_window_maximized(false);
                    }
                }
            },
        );
        std::mem::forget(watch_timer);
    }

    // Kick off a first scan immediately so the window is useful on launch.
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        start_scan(&ui, &mut state);
    });

    // Schedule the preloader from inside the running event loop. The timeline
    // must only start once Slint has mapped the window, otherwise the whole
    // animation can elapse behind window creation and never be seen.
    {
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::ZERO, move || {
            if let Some(app) = weak.upgrade() {
                start_preloader(&app);
            }
        });
    }

    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preload_timeline_traces_then_fills_each_layer() {
        let layers = preload_logo::LAYERS;
        assert_eq!(layers.len(), 5);
        assert_eq!(layers[0].name, "slate");
        assert_eq!(layers[4].name, "cyan");

        // Early in the timeline the slate outline is partial and nothing has
        // filled yet.
        let early_ms = 120.0;
        let slate_progress = preload_layer_progress(early_ms, &layers[0]);
        assert!(slate_progress > 0.0 && slate_progress < 1.0);
        let partial = preload_logo::outline_path(&layers[0], slate_progress);
        let full = preload_logo::fill_path(&layers[0]);
        assert!(!partial.is_empty());
        assert!(partial.len() < full.len());
        assert_eq!(preload_layer_fill(early_ms, &layers[0]), 0.0);
        assert_eq!(preload_layer_progress(early_ms, &layers[4]), 0.0);

        // Once a layer's outline closes its fill begins fading in, and the
        // next layer is already tracing.
        let slate_end_ms = layers[0].end * PRELOAD_OUTLINE_MS as f32;
        assert_eq!(preload_layer_progress(slate_end_ms, &layers[0]), 1.0);
        assert_eq!(preload_layer_fill(slate_end_ms, &layers[0]), 0.0);
        assert!(preload_layer_progress(slate_end_ms + 10.0, &layers[1]) > 0.0);
        assert!(
            preload_layer_fill(slate_end_ms + PRELOAD_FILL_FADE_MS as f32 * 0.5, &layers[0]) >= 0.5
        );

        // By the end of the drawing window every layer is fully traced and
        // opaque.
        let done_ms = (PRELOAD_OUTLINE_MS + PRELOAD_FILL_FADE_MS) as f32;
        for layer in layers {
            assert_eq!(preload_layer_progress(done_ms, layer), 1.0);
            assert_eq!(preload_layer_fill(done_ms, layer), 1.0);
        }
    }

    #[test]
    fn ring_arc_shapes() {
        assert!(ring_arc(0).is_empty());
        assert_eq!(
            ring_arc(100),
            "M 90 14 A 76 76 0 1 1 90 166 A 76 76 0 1 1 90 14"
        );
        assert!(ring_arc(89).starts_with("M 90 14 A 76 76 0 1 1"));
        assert!(ring_arc(25).starts_with("M 90 14 A 76 76 0 0 1"));
    }

    fn sample_state() -> State {
        let checks = all_checks();
        let reports: Vec<CheckReport> = checks
            .iter()
            .map(|check| {
                let meta = check.meta();
                let status = match meta.id {
                    "PST-406" => Status::Fail,
                    "ACC-201" | "SYS-102" => Status::Warning,
                    _ => Status::Pass,
                };
                CheckReport {
                    meta,
                    outcome: yata_core::model::CheckOutcome {
                        status,
                        summary: String::new(),
                        details: Vec::new(),
                        remediation: None,
                    },
                    duration_ms: 0,
                }
            })
            .collect();
        let summary = yata_core::model::Summary::compute(&reports, 1, false);
        let mut state = State::new();
        state.report = Some(ScanReport {
            tool: "Yata Guard",
            version: yata_core::VERSION,
            generated_at: "2026-01-01T00:00:00Z".into(),
            host: HostInfo::detect(),
            summary,
            checks: reports,
        });
        state
    }

    #[test]
    fn top_visible_index_follows_scope_and_worst_first_order() {
        let mut state = State::new();
        assert_eq!(top_visible_index(&state), None);

        state = sample_state();
        let id_at = |state: &State, index: Option<usize>| {
            index.map(|i| state.report.as_ref().unwrap().checks[i].meta.id)
        };
        assert_eq!(id_at(&state, top_visible_index(&state)), Some("PST-406"));
        state.category = Some(Category::System);
        assert_eq!(id_at(&state, top_visible_index(&state)), Some("SYS-102"));
        state.category = Some(Category::Access);
        assert_eq!(id_at(&state, top_visible_index(&state)), Some("ACC-201"));
        state.category = Some(Category::Diagnostics);
        assert_eq!(id_at(&state, top_visible_index(&state)), Some("DIA-701"));
    }

    #[test]
    fn export_writes_stamped_and_latest() {
        let dir = std::env::temp_dir().join(format!("yata-gui-export-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = write_export(&dir, "2026-12-22T02:46:15Z", "{\"ok\":true}").unwrap();
        assert_eq!(path.file_name().unwrap(), "scan-2026-12-22T02-46-15.json");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"ok\":true}");
        assert_eq!(
            std::fs::read_to_string(dir.join("latest.json")).unwrap(),
            "{\"ok\":true}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn threat_candidates_dedupe_filter_and_skip_allowed() {
        let mut state = sample_state();
        let report = state.report.as_mut().expect("sample report");
        let check = report
            .checks
            .iter_mut()
            .find(|check| check.meta.id == "MAL-807")
            .expect("MAL-807 in sample report");
        check.outcome.status = Status::Fail;
        check.outcome.details = vec![
            Detail::new("Worm · /tmp/bad", "Worm.Signature: matched")
                .with_status(Status::Fail)
                .with_note("high-confidence threat indicator")
                .with_path("/tmp/bad"),
            Detail::new("Worm · /tmp/bad", "duplicate finding")
                .with_status(Status::Warning)
                .with_path("/tmp/bad"),
            Detail::new("/home/user/.payload", "hidden executable")
                .with_status(Status::Warning)
                .with_path("/home/user/.payload"),
            Detail::new("Allowed", "allowed finding")
                .with_status(Status::Warning)
                .with_path("/tmp/allowed"),
            Detail::new("Info", "informational")
                .with_status(Status::Info)
                .with_path("/tmp/info"),
            Detail::new("Preload", "aggregate").with_status(Status::Fail),
        ];
        let mut allowed = HashSet::new();
        allowed.insert("/tmp/allowed".to_string());
        let candidates = threat_candidates_from_report(report, &allowed);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].path, "/tmp/bad");
        assert!(candidates[0].reason.contains("Worm.Signature: matched"));
        assert!(candidates[0].reason.contains("high-confidence"));
        assert_eq!(candidates[1].path, "/home/user/.payload");
        assert_eq!(candidates[1].reason, "hidden executable");
    }

    fn cve_test_date(days_ago: i64) -> String {
        yata_core::util::iso8601(yata_core::util::now_epoch() - days_ago * 86400)
    }

    fn cve_test_finding(
        id: &str,
        severity: &str,
        date: &str,
        package: &str,
        fixed_version: &str,
    ) -> yata_core::cve::CveFinding {
        yata_core::cve::CveFinding {
            id: id.to_string(),
            severity: severity.to_string(),
            public_date: date.to_string(),
            description: format!("Advisory {id} affecting {package}"),
            url: String::new(),
            usns: Vec::new(),
            package: package.to_string(),
            installed_version: "1.0".to_string(),
            fixed_version: fixed_version.to_string(),
            status: if fixed_version.is_empty() {
                "needs_fix"
            } else {
                "fixed"
            }
            .to_string(),
        }
    }

    #[test]
    fn cve_filter_findings_applies_query_severity_fix_and_age() {
        let findings = vec![
            cve_test_finding("CVE-1", "Critical", &cve_test_date(5), "zlib", "1.2"),
            cve_test_finding("CVE-2", "High", &cve_test_date(100), "openssl", ""),
            cve_test_finding("CVE-3", "Medium", &cve_test_date(400), "zlib", "3.0"),
        ];

        // The query matches the package name.
        let filtered = filter_cve_findings(findings.clone(), "zlib", "all", "all", "all");
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|f| f.package == "zlib"));

        // The severity filter selects Critical only.
        let filtered = filter_cve_findings(findings.clone(), "", "Critical", "all", "all");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "CVE-1");

        // The fix filter "fixed" keeps the findings with a fixed version.
        let filtered = filter_cve_findings(findings.clone(), "", "all", "fixed", "all");
        assert_eq!(filtered.len(), 2);
        // The fix filter "triage" keeps only CVE-2.
        let filtered = filter_cve_findings(findings.clone(), "", "all", "triage", "all");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "CVE-2");

        // The age filter "30d" keeps only the 5-day-old finding.
        let filtered = filter_cve_findings(findings.clone(), "", "all", "all", "30d");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "CVE-1");
        // The age filter "1y" keeps the 5-day and 100-day findings.
        let filtered = filter_cve_findings(findings.clone(), "", "all", "all", "1y");
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn cve_sort_findings_orders_by_group() {
        let mut by_severity = vec![
            cve_test_finding("CVE-3", "Low", &cve_test_date(400), "zlib", ""),
            cve_test_finding("CVE-1", "Critical", &cve_test_date(5), "zlib", "1.2"),
            cve_test_finding("CVE-2", "High", &cve_test_date(5), "openssl", ""),
        ];
        sort_cve_findings(&mut by_severity, "severity");
        let ids: Vec<&str> = by_severity.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-1", "CVE-2", "CVE-3"]);

        let mut by_package = vec![
            cve_test_finding("CVE-9", "Low", &cve_test_date(5), "zlib", ""),
            cve_test_finding("CVE-2", "High", &cve_test_date(5), "openssl", ""),
            cve_test_finding("CVE-1", "Critical", &cve_test_date(5), "zlib", "1.2"),
        ];
        sort_cve_findings(&mut by_package, "package");
        let ids: Vec<&str> = by_package.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-2", "CVE-1", "CVE-9"]);

        let mut by_age = vec![
            cve_test_finding("CVE-3", "Low", &cve_test_date(400), "zlib", ""),
            cve_test_finding("CVE-1", "Critical", &cve_test_date(5), "zlib", "1.2"),
            cve_test_finding("CVE-2", "High", &cve_test_date(100), "openssl", ""),
        ];
        sort_cve_findings(&mut by_age, "age");
        let ids: Vec<&str> = by_age.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-1", "CVE-2", "CVE-3"]);
    }

    #[test]
    fn cve_group_summary_reports_counts() {
        let findings = vec![
            cve_test_finding("CVE-1", "Critical", &cve_test_date(10), "zlib", "1.2"),
            cve_test_finding("CVE-2", "High", &cve_test_date(45), "openssl", ""),
            cve_test_finding("CVE-3", "Critical", &cve_test_date(100), "zlib", ""),
            cve_test_finding("CVE-4", "Low", &cve_test_date(400), "bash", ""),
            cve_test_finding("CVE-5", "Medium", "", "pkg-x", ""),
        ];

        let summary = cve_group_summary(&findings, "severity");
        assert!(summary.starts_with("Grouped by severity —"));
        assert!(summary.contains("Critical: 2"));
        assert!(summary.contains("High: 1"));
        assert!(summary.contains("Medium: 1"));
        assert!(!summary.contains("Low: 0"));

        let summary = cve_group_summary(&findings, "package");
        assert!(summary.starts_with("Grouped by package —"));
        assert!(summary.contains("zlib (2)"));
        assert!(summary.contains("openssl (1)"));
        assert!(summary.contains("bash (1)"));
        assert!(summary.contains("pkg-x (1)"));

        let summary = cve_group_summary(&findings, "age");
        assert!(summary.starts_with("Grouped by age —"));
        assert!(summary.contains("1 · 1 · 1 · 1 · 1"));

        assert_eq!(
            cve_group_summary(&[], "severity"),
            "Grouped by severity — no matching advisories"
        );
    }
}
