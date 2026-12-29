//! The read-only environment handed to each check, plus host detection.

use crate::model::Severity;
use crate::util::{self, CmdOutput};
use serde::Serialize;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Facts about the machine, gathered once per scan.
#[derive(Clone, Debug, Serialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os_name: String,
    pub os_id: String,
    pub os_version: String,
    pub os_like: String,
    pub family: String,
    pub kernel: String,
    pub arch: String,
    pub desktop: String,
    pub init: String,
    pub package_manager: String,
    pub uptime_secs: u64,
    pub is_wsl: bool,
    pub cpu_model: String,
    pub cpu_threads: usize,
    pub mem_total_kb: u64,
}

impl HostInfo {
    pub fn detect() -> Self {
        let os_release = parse_os_release(&util::read_text("/etc/os-release").unwrap_or_default());
        let os_id = os_release.get("ID").cloned().unwrap_or_default();
        let os_like = os_release.get("ID_LIKE").cloned().unwrap_or_default();
        let family = detect_family(&os_id, &os_like);
        let package_manager = detect_package_manager(&family);
        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .or_else(|_| std::env::var("DESKTOP_SESSION"))
            .unwrap_or_else(|_| "Unknown".into());
        let init = util::read_trim("/proc/1/comm").unwrap_or_else(|| "unknown".into());
        let version_text = util::read_text("/proc/version").unwrap_or_default();
        let is_wsl = version_text.contains("Microsoft")
            || version_text.contains("WSL")
            || std::env::var_os("WSL_DISTRO_NAME").is_some();
        let uptime_secs = util::read_text("/proc/uptime")
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
            })
            .map(|v| v as u64)
            .unwrap_or(0);
        let cpu_model = util::read_text("/proc/cpuinfo")
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("model name"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_string())
            })
            .unwrap_or_else(|| "Unknown CPU".into());
        let mem_total_kb = util::read_text("/proc/meminfo")
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("MemTotal:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse().ok())
            })
            .unwrap_or(0);

        Self {
            hostname: util::read_trim("/proc/sys/kernel/hostname")
                .unwrap_or_else(|| "unknown".into()),
            os_name: os_release
                .get("PRETTY_NAME")
                .cloned()
                .unwrap_or_else(|| "Unknown Linux".into()),
            os_version: os_release.get("VERSION_ID").cloned().unwrap_or_default(),
            os_id,
            os_like,
            family,
            kernel: util::read_trim("/proc/sys/kernel/osrelease")
                .unwrap_or_else(|| "unknown".into()),
            arch: std::env::consts::ARCH.to_string(),
            desktop,
            init,
            package_manager,
            uptime_secs,
            is_wsl,
            cpu_model,
            cpu_threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            mem_total_kb,
        }
    }
}

/// Parse `KEY=value` files with shell-style quotes stripped.
pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(k.trim().to_string(), v);
        }
    }
    map
}

fn detect_family(id: &str, like: &str) -> String {
    let hay = format!("{id} {like}").to_lowercase();
    for (needle, family) in [
        ("debian", "debian"),
        ("ubuntu", "debian"),
        ("mint", "debian"),
        ("zorin", "debian"),
        ("rhel", "rpm"),
        ("fedora", "rpm"),
        ("centos", "rpm"),
        ("suse", "suse"),
        ("arch", "arch"),
        ("manjaro", "arch"),
        ("alpine", "alpine"),
    ] {
        if hay.split_whitespace().any(|w| w == needle) {
            return family.to_string();
        }
    }
    "unknown".to_string()
}

fn detect_package_manager(family: &str) -> String {
    let candidates: &[&str] = match family {
        "debian" => &["apt-get", "apt"],
        "rpm" => &["dnf", "yum"],
        "suse" => &["zypper"],
        "arch" => &["pacman"],
        "alpine" => &["apk"],
        _ => &["apt-get", "dnf", "pacman", "zypper", "apk"],
    };
    candidates
        .iter()
        .find(|b| util::have(b))
        .map(|b| b.to_string())
        .unwrap_or_else(|| "unknown".into())
}

thread_local! {
    static CHECK_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Installed by the engine around each check so [`ScanContext::expired`] can
/// enforce a per-check budget without locking.
pub fn with_check_deadline<R>(deadline: Instant, f: impl FnOnce() -> R) -> R {
    let previous = CHECK_DEADLINE.with(|cell| cell.replace(Some(deadline)));
    let result = f();
    CHECK_DEADLINE.with(|cell| cell.set(previous));
    result
}

pub fn check_deadline_passed() -> bool {
    CHECK_DEADLINE.with(|cell| cell.get().is_some_and(|d| Instant::now() >= d))
}

/// Live progress detail emitted by long-running checks such as the file walk.
#[derive(Clone, Debug)]
pub struct ActivityUpdate {
    pub check_id: &'static str,
    pub files: usize,
    pub bytes: u64,
    pub current: String,
}

/// Thread-safe callback for throttled in-check activity updates.
pub type ActivityFn = Arc<dyn Fn(ActivityUpdate) + Send + Sync>;

/// Everything a check is allowed to touch. All operations are read-only.
pub struct ScanContext {
    pub host: HostInfo,
    pub root: bool,
    pub verbose: bool,
    pub deep: bool,
    pub cancel: Arc<AtomicBool>,
    pub overall_deadline: Instant,
    pub command_timeout: Duration,
    pub check_timeout: Duration,
    pub homes: Vec<(String, PathBuf)>,
    pub activity: Option<ActivityFn>,
}

impl ScanContext {
    pub fn new(command_timeout: Duration, overall_timeout: Duration) -> Self {
        let host = HostInfo::detect();
        let root = util::is_root();
        Self {
            host,
            root,
            verbose: false,
            deep: false,
            cancel: Arc::new(AtomicBool::new(false)),
            overall_deadline: Instant::now() + overall_timeout,
            command_timeout,
            check_timeout: Duration::from_secs(10),
            homes: collect_homes(root),
            activity: None,
        }
    }

    /// Report throttled live activity from a running check. The current path is
    /// shortened to at most ~120 characters before leaving the core.
    pub fn report_activity(
        &self,
        check_id: &'static str,
        files: usize,
        bytes: u64,
        current: &Path,
    ) {
        let Some(callback) = &self.activity else {
            return;
        };
        let raw = current.to_string_lossy();
        let current = if raw.chars().count() > 120 {
            let mut out: String = raw.chars().take(119).collect();
            out.push('…');
            out
        } else {
            raw.into_owned()
        };
        callback(ActivityUpdate {
            check_id,
            files,
            bytes,
            current,
        });
    }

    /// Select the scan profile. Quick mode is the default; Deep mode grants
    /// the content inspection check a larger per-check budget while keeping
    /// the overall scan deadline and cancellation controls intact.
    pub fn set_deep(&mut self, deep: bool) {
        self.deep = deep;
        self.check_timeout = Duration::from_secs(if deep { 50 } else { 10 });
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// True when the caller asked to stop, the global scan budget ran out, or
    /// this check's own budget ran out.
    pub fn expired(&self) -> bool {
        self.cancelled() || Instant::now() >= self.overall_deadline || check_deadline_passed()
    }

    pub fn remaining(&self) -> Duration {
        self.overall_deadline
            .saturating_duration_since(Instant::now())
    }

    /// Timeout to use for an external command right now.
    pub fn command_budget(&self) -> Duration {
        self.command_timeout
            .min(self.remaining())
            .max(Duration::from_millis(50))
    }

    pub fn cmd(&self, program: &str, args: &[&str]) -> CmdOutput {
        self.cmd_timeout(program, args, self.command_timeout)
    }

    pub fn cmd_timeout(&self, program: &str, args: &[&str], timeout: Duration) -> CmdOutput {
        let budget = timeout.min(self.remaining()).max(Duration::from_millis(50));
        util::run(program, args, budget, &self.cancel)
    }

    /// Run a check only if root, otherwise a consistent skipped outcome.
    pub fn needs_root(&self, what: &str) -> Option<crate::model::CheckOutcome> {
        if self.root {
            None
        } else {
            Some(
                crate::model::CheckOutcome::skipped(format!(
                    "Requires administrator rights to {what}"
                ))
                .with_remediation(
                    "Run `yata-cli scan --elevated` or start Yata Guard with administrator approval.",
                ),
            )
        }
    }
}

fn collect_homes(root: bool) -> Vec<(String, PathBuf)> {
    let mut homes: Vec<(String, PathBuf)> = Vec::new();
    let mut push = |user: String, path: PathBuf| {
        if !homes.iter().any(|(_, p)| p == &path) {
            homes.push((user, path));
        }
    };
    if let Ok(home) = std::env::var("HOME") {
        push(String::new(), PathBuf::from(home));
    }
    if root {
        // When elevated through pkexec/sudo, also inspect the desktop user.
        for var in ["PKEXEC_UID", "SUDO_UID"] {
            if let Ok(uid) = std::env::var(var) {
                if let Some((name, home)) = passwd_home_for_uid(&uid) {
                    push(name, home);
                }
            }
        }
    }
    homes
}

/// Minimal `/etc/passwd` lookup used to find the invoking user's home.
fn passwd_home_for_uid(uid: &str) -> Option<(String, PathBuf)> {
    let text = util::read_text("/etc/passwd")?;
    for line in text.lines() {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pass = fields.next()?;
        let id = fields.next()?;
        let _gid = fields.next()?;
        let _gecos = fields.next()?;
        let home = fields.next()?;
        if id == uid && !home.is_empty() {
            return Some((name.to_string(), PathBuf::from(home)));
        }
    }
    None
}

/// Severity ordering helper for checks that aggregate findings.
pub fn worse(a: Severity, b: Severity) -> Severity {
    let rank = |s: Severity| match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Info => 0,
    };
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_parsing() {
        let map = parse_os_release(
            "NAME=\"Zorin OS\"\nVERSION_ID=\"18.2\"\nID=zorin\nID_LIKE=\"ubuntu debian\"\n# comment\n",
        );
        assert_eq!(map.get("ID").unwrap(), "zorin");
        assert_eq!(map.get("VERSION_ID").unwrap(), "18.2");
        assert_eq!(detect_family("zorin", "ubuntu debian"), "debian");
        assert_eq!(detect_family("fedora", "rhel"), "rpm");
    }
}
