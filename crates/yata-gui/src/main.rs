//! Yata Guard desktop application.
//!
//! The UI thread only renders state. A background thread runs the same
//! [`yata_core::engine`] scan the CLI uses and sends progress and the final
//! report back through Slint's event loop. Every check is read-only; fixes
//! run only through explicit, administrator-authenticated user actions.

slint::include_modules!();

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use slint::{ModelRc, SharedString, VecModel};
use yata_core::model::{Category, CheckMeta, CheckReport, Detail, Grade, ScanReport, Status};
use yata_core::{all_checks, run_scan, HostInfo, ScanContext, VERSION};

const MAX_DETAILS: usize = 80;
const COMMAND_TIMEOUT_SECS: u64 = 5;
const OVERALL_TIMEOUT_SECS: u64 = 120;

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
    update_items: Vec<UpdateItem>,
    resource_items: Vec<ResourceItem>,
    live_summary: String,
    system_update_summary: String,
    prev_cpu_ticks: HashMap<i32, u64>,
    cpu_history: Vec<u8>,
    memory_history: Vec<u8>,
    network_history: Vec<u8>,
    cpu_percent: u8,
    memory_percent: u8,
    swap_percent: u8,
    disk_percent: u8,
    disk_used_gib: u64,
    disk_total_gib: u64,
    network_sent_bps: u64,
    network_recv_bps: u64,
    prev_network_recv: u64,
    prev_network_sent: u64,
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
            update_items: Vec::new(),
            resource_items: Vec::new(),
            live_summary: "Refreshing live resources…".to_string(),
            system_update_summary: "Checking package updates…".to_string(),
            prev_cpu_ticks: HashMap::new(),
            cpu_history: vec![0; 32],
            memory_history: vec![0; 32],
            network_history: vec![0; 32],
            cpu_percent: 0,
            memory_percent: 0,
            swap_percent: 0,
            disk_percent: 0,
            disk_used_gib: 0,
            disk_total_gib: 0,
            network_sent_bps: 0,
            network_recv_bps: 0,
            prev_network_recv: 0,
            prev_network_sent: 0,
        }
    }

    fn scanning(&self) -> bool {
        self.cancel.is_some()
    }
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
        format!("{:.2} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 {
        format!("{count} {one}")
    } else {
        format!("{count} {many}")
    }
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
    let Ok(out) = std::process::Command::new("df")
        .args(["-Pk", "-"])
        .arg("/")
        .env("LC_ALL", "C")
        .output()
    else {
        return (0, 0, 0);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut line = text.lines().nth(1);
    if line.is_none() {
        line = text
            .lines()
            .find(|l| l.starts_with("/") || l.contains("overlay"));
    }
    let Some(line) = line else {
        return (0, 0, 0);
    };
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() < 5 {
        return (0, 0, 0);
    }
    let total = fields
        .get(1)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        / 1024
        / 1024;
    let used = fields
        .get(2)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        / 1024
        / 1024;
    let pct = fields
        .get(4)
        .and_then(|v| v.trim_end_matches('%').parse::<u8>().ok())
        .unwrap_or(0);
    (used, total, pct)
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

fn history_path(values: &[u8], width: f32, height: f32) -> String {
    if values.is_empty() {
        return String::new();
    }
    let step = if values.len() > 1 {
        width / (values.len() - 1) as f32
    } else {
        width
    };
    values
        .iter()
        .enumerate()
        .map(|(i, value)| {
            let x = i as f32 * step;
            let y = height - ((*value as f32 / 100.0).clamp(0.0, 1.0) * height);
            format!("{} {:.1} {:.1}", if i == 0 { "M" } else { "L" }, x, y)
        })
        .collect::<Vec<_>>()
        .join(" ")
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

fn meminfo() -> (u64, u64, u64) {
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
    (total, avail, swap_total.saturating_sub(swap_free))
}

fn read_processes(prev: &HashMap<i32, u64>) -> (Vec<ProcessItem>, HashMap<i32, u64>, u64) {
    let mut next = HashMap::new();
    let mut processes = Vec::new();
    let (_, _, _) = meminfo();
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
            processes.push(ProcessItem {
                pid: pid.to_string().into(),
                name: comm.chars().take(40).collect::<String>().into(),
                user: user.into(),
                cpu: format!("{cpu} ticks").into(),
                memory: format!("{} MiB", rss_kib / 1024).into(),
                status: state.into(),
            });
        }
    }
    processes.sort_by(|a, b| b.memory.cmp(&a.memory));
    processes.truncate(120);
    let count = processes.len() as u64;
    (processes, next, count)
}

fn scan_startup_items() -> Vec<StartupItem> {
    let mut items = Vec::new();
    let mut dirs = vec![PathBuf::from("/etc/xdg/autostart")];
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join(".config/autostart"));
    }
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(80) {
            let path = entry.path();
            if path.extension().and_then(|v| v.to_str()) != Some("desktop") {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap_or_default();
            let name = text
                .lines()
                .find(|l| l.starts_with("Name="))
                .and_then(|l| l.split_once('=').map(|(_, v)| v.to_string()))
                .unwrap_or_else(|| {
                    path.file_name()
                        .and_then(|v| v.to_str())
                        .unwrap_or("Startup app")
                        .to_string()
                });
            let hidden = text.lines().any(|l| {
                l.eq_ignore_ascii_case("Hidden=true")
                    || l.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
            });
            items.push(StartupItem {
                name: name.clone().into(),
                source: path.display().to_string().into(),
                state: if hidden { "disabled" } else { "enabled" }.into(),
                impact: if name.to_lowercase().contains("telemetry")
                    || name.to_lowercase().contains("update")
                {
                    "low"
                } else {
                    "medium"
                }
                .into(),
            });
        }
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    items
}

fn scan_updates() -> (Vec<UpdateItem>, String) {
    let mut items = Vec::new();
    if let Ok(out) = std::process::Command::new("apt-get")
        .args(["--just-print", "upgrade"])
        .env("LC_ALL", "C")
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines().filter(|l| l.starts_with("Inst ")).take(80) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let name = parts[1];
                let current = parts
                    .get(2)
                    .unwrap_or(&"unknown")
                    .trim_matches(|c| c == '[' || c == ']');
                let available = parts
                    .get(3)
                    .unwrap_or(&"unknown")
                    .trim_matches(|c| c == '[' || c == ']');
                items.push(UpdateItem {
                    name: name.into(),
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

fn refresh_page(ui: &AppWindow, state: &State) {
    let scanning = state.scanning();
    let (title, subtitle, view, active_category) = if state.view == "tasks" {
        (
            "Applications".to_string(),
            "Running applications, process health and resource use".to_string(),
            "tasks",
            "",
        )
    } else if state.view == "threats" {
        (
            "Threats".to_string(),
            "Recent suspicious findings and unresolved detections".to_string(),
            "threats",
            "",
        )
    } else if state.view == "network" {
        (
            "Network Security".to_string(),
            "Local services, listeners and network exposure".to_string(),
            "network",
            "",
        )
    } else if state.view == "vulnerabilities" {
        (
            "Vulnerabilities".to_string(),
            "Exposure, package and configuration findings".to_string(),
            "vulnerabilities",
            "",
        )
    } else if state.view == "quarantine" {
        (
            "Quarantine".to_string(),
            "Isolated suspicious files and recovery controls".to_string(),
            "quarantine",
            "",
        )
    } else if state.view == "startup" {
        (
            "Startup Apps".to_string(),
            "Review apps and services that run during login or boot".to_string(),
            "startup",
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
            "System Settings".to_string(),
            "Misconfiguration and kernel hardening review".to_string(),
            "settings",
            "",
        )
    } else if state.overview {
        let subtitle = if scanning {
            "Scanning this machine with read-only checks…".to_string()
        } else if let Some(report) = &state.report {
            let summary = &report.summary;
            format!(
                "Last scan {} · {} · {} · {} mode",
                report.generated_at,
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
        ("Security overview".to_string(), subtitle, "overview", "")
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
    ui.set_checks_trailing(format!("{} / {}", counts.pass, counts.total()).into());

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

fn clear_selection(ui: &AppWindow) {
    ui.set_sel_id("".into());
    ui.set_sel_details(ModelRc::new(VecModel::from(Vec::<DetailItem>::new())));
    ui.set_sel_refs(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
    ui.set_sel_tags("".into());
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
}

fn refresh_live(ui: &AppWindow, state: &mut State) {
    let (mut processes, next, count) = read_processes(&state.prev_cpu_ticks);
    state.prev_cpu_ticks = next;
    let (total, avail, swap_used) = meminfo();
    let used = total.saturating_sub(avail);
    let mem_pct = total.checked_div(100).map_or(0, |_| {
        used.saturating_mul(100).checked_div(total).unwrap_or(0)
    }) as u8;
    let cpu_pct = cpu_percent_from_load();
    let swap_pct = if total == 0 {
        0
    } else {
        (swap_used.saturating_mul(100) / 1024).clamp(0, 100) as u8
    };
    let (disk_used, disk_total, disk_pct) = disk_usage();
    let (recv_total, sent_total) = network_bytes();
    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| text.split_whitespace().next().map(str::to_string))
        .unwrap_or_else(|| "0.00".to_string());
    processes.sort_by(|a, b| b.memory.cmp(&a.memory));
    state.processes = processes;
    state.cpu_percent = cpu_pct;
    state.memory_percent = mem_pct;
    state.swap_percent = swap_pct;
    state.disk_percent = disk_pct;
    state.disk_used_gib = disk_used;
    state.disk_total_gib = disk_total;
    state.cpu_history.push(cpu_pct);
    state.memory_history.push(mem_pct);
    let recv_delta = recv_total.saturating_sub(state.prev_network_recv);
    let sent_delta = sent_total.saturating_sub(state.prev_network_sent);
    state.prev_network_recv = recv_total;
    state.prev_network_sent = sent_total;
    state.network_recv_bps = recv_delta;
    state.network_sent_bps = sent_delta;
    let network_value =
        ((recv_delta as f64 / (1024.0 * 1024.0)).clamp(0.0, 10.0) * 10.0).round() as u8;
    state.network_history.push(network_value);
    if state.cpu_history.len() > 32 {
        state.cpu_history.remove(0);
    }
    if state.memory_history.len() > 32 {
        state.memory_history.remove(0);
    }
    if state.network_history.len() > 32 {
        state.network_history.remove(0);
    }
    state.live_summary = format!(
        "Load {load} · Memory {mem_pct}% · {count} processes · Swap {} MiB",
        swap_used / 1024
    );
    ui.set_processes(ModelRc::new(VecModel::from(state.processes.clone())));
    ui.set_live_summary(state.live_summary.clone().into());
    let cpu_detail = format!("1-minute load: {load}");
    let mem_detail = format!("{} MiB used of {} MiB", used / 1024, total / 1024);
    let swap_detail = format!("{} MiB currently used", swap_used / 1024);
    state.resource_items = vec![
        ResourceItem {
            label: "Load average".into(),
            value: load.clone().into(),
            detail: cpu_detail.into(),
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
            detail: mem_detail.into(),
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
            value: format!("{} MiB", swap_used / 1024).into(),
            detail: swap_detail.into(),
            tone: if swap_used > 0 { "warning" } else { "pass" }.into(),
        },
    ];
    ui.set_resource_items(ModelRc::new(VecModel::from(state.resource_items.clone())));
}

fn refresh_all(ui: &AppWindow, state: &State) {
    ui.set_scanning(state.scanning());
    refresh_page(ui, state);
    refresh_summary(ui, state);
    ui.set_processes(ModelRc::new(VecModel::from(state.processes.clone())));
    ui.set_startup_items(ModelRc::new(VecModel::from(state.startup_items.clone())));
    ui.set_update_items(ModelRc::new(VecModel::from(state.update_items.clone())));
    ui.set_resource_items(ModelRc::new(VecModel::from(state.resource_items.clone())));
    ui.set_live_summary(state.live_summary.clone().into());
    ui.set_system_update_summary(state.system_update_summary.clone().into());
    ui.set_cpu_percent(state.cpu_percent as i32);
    ui.set_memory_percent(state.memory_percent as i32);
    ui.set_disk_percent(state.disk_percent as i32);
    ui.set_swap_percent(state.swap_percent as i32);
    ui.set_cpu_chart_path(history_path(&state.cpu_history, 420.0, 80.0).into());
    ui.set_memory_chart_path(history_path(&state.memory_history, 420.0, 80.0).into());
    ui.set_network_chart_path(history_path(&state.network_history, 420.0, 80.0).into());
    ui.set_network_recv(format_bytes_per_sec(state.network_recv_bps).into());
    ui.set_network_sent(format_bytes_per_sec(state.network_sent_bps).into());
    ui.set_disk_detail(
        format!(
            "{} GiB used / {} GiB",
            state.disk_used_gib, state.disk_total_gib
        )
        .into(),
    );

    ui.set_categories(ModelRc::new(VecModel::from(category_items(
        state.report.as_ref(),
    ))));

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

    ui.set_scanning(true);
    ui.set_scan_progress(format!("Scanning 0 / {total}").into());
    refresh_page(ui, state);

    let mut ctx = ScanContext::new(
        Duration::from_secs(COMMAND_TIMEOUT_SECS),
        Duration::from_secs(OVERALL_TIMEOUT_SECS),
    );
    ctx.cancel = cancel;
    let weak = ui.as_weak();

    let spawned = std::thread::Builder::new()
        .name("yata-scan".into())
        .spawn(move || {
            let checks = all_checks();
            let done = AtomicUsize::new(0);
            let progress = |report: CheckReport| {
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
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
                        return Some((false, None));
                    }
                    st.report = Some(report);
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
                    let duration = st
                        .report
                        .as_ref()
                        .map(|r| r.summary.duration_ms)
                        .unwrap_or(0);
                    Some((true, Some(duration)))
                });

                match outcome {
                    Some((true, duration)) => {
                        STATE.with(|s| refresh_all(&app, &s.borrow()));
                        show_notice(
                            &app,
                            format!(
                                "Scan complete in {}.",
                                format_duration(duration.unwrap_or(0))
                            ),
                        );
                    }
                    Some((false, _)) => {
                        STATE.with(|s| refresh_all(&app, &s.borrow()));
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

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;

    STATE.with(|s| {
        let state = s.borrow();
        set_host(&ui, &state);
        refresh_all(&ui, &state);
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
                        state.startup_items = scan_startup_items();
                        state.resource_items = scan_settings();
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
                        state.resource_items = scan_settings();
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
                    }
                    "vulnerabilities" | "vulnerability" => {
                        state.overview = false;
                        state.view = "vulnerabilities".to_string();
                        state.category = Some(Category::Updates);
                    }
                    "quarantine" => {
                        state.overview = false;
                        state.view = "quarantine".to_string();
                        state.category = None;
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
                    refresh_all(&app, &state);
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
                STATE.with(|s| refresh_all(&app, &s.borrow()));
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
                    refresh_all(&app, &state);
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
        ui.on_request_fix(move |id: SharedString| {
            let id = id.to_string();
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("yata-guard"));
            let cli_path = exe.parent().map(|p| p.join("yata-cli")).unwrap_or_else(|| PathBuf::from("yata-cli"));
            let status = std::process::Command::new("pkexec")
                .arg(&cli_path)
                .arg("fix")
                .arg(&id)
                .status()
                .or_else(|_| {
                    std::process::Command::new("sudo")
                        .arg(&cli_path)
                        .arg("fix")
                        .arg(&id)
                        .status()
                });
            if let Some(app) = weak.upgrade() {
                match status {
                    Ok(s) if s.success() => {
                        app.set_notice(format!("Fixed {id} successfully. Rescanning...").into());
                        STATE.with(|st| {
                            let mut state = st.borrow_mut();
                            start_scan(&app, &mut state);
                        });
                    }
                    _ => {
                        app.set_notice(format!("Failed to apply fix for {id} (authentication cancelled or failed).").into());
                    }
                }
            }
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
                    let (total, avail, swap) = meminfo();
                    let used = total.saturating_sub(avail);
                    let pct = total.checked_div(100).map_or(0, |_| {
                        used.saturating_mul(100).checked_div(total).unwrap_or(0)
                    });
                    state.resource_items = vec![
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
                    state.startup_items = scan_startup_items();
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
                    state.resource_items = scan_settings();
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
                }
                "vulnerabilities" => {
                    state.overview = false;
                    state.view = "vulnerabilities".to_string();
                    state.category = Some(Category::Updates);
                }
                "quarantine" => {
                    state.overview = false;
                    state.view = "quarantine".to_string();
                    state.category = None;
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

    // Kick off a first scan immediately so the window is useful on launch.
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        start_scan(&ui, &mut state);
    });

    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
