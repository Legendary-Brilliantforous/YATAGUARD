//! Small, allocation-conscious helpers: bounded file reads, `/proc` access,
//! command execution with hard timeouts, and time formatting without chrono.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Never read more than this from a single config file.
pub const CONFIG_CAP: usize = 512 * 1024;
pub const SMALL_CAP: usize = 64 * 1024;

pub fn read_capped(path: impl AsRef<Path>, cap: usize) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(cap.min(8192));
    file.take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub fn read_text(path: impl AsRef<Path>) -> Option<String> {
    read_capped(path, CONFIG_CAP)
}

pub fn read_trim(path: impl AsRef<Path>) -> Option<String> {
    read_text(path).map(|s| s.trim().to_string())
}

pub fn read_lines(path: impl AsRef<Path>) -> Vec<String> {
    read_text(path)
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

pub fn exists(path: impl AsRef<Path>) -> bool {
    path.as_ref().exists()
}

/// Root filesystem usage in MiB: `(used, total, percent)`.
pub fn disk_usage() -> (u64, u64, u8) {
    // Equivalent to `df -Pk /`: statfs on the root mount.
    let root = Path::new("/");
    let st = match rustix::fs::statfs(root) {
        Ok(st) => st,
        Err(_) => return (0, 0, 0),
    };
    let total_bytes = st.f_blocks * st.f_frsize as u64;
    let free_bytes = st.f_bfree * st.f_frsize as u64;
    let total = total_bytes / 1024 / 1024;
    let used = total.saturating_sub(free_bytes / 1024 / 1024);
    let pct = used
        .saturating_mul(100)
        .checked_div(total)
        .map(|v| v.min(100) as u8)
        .unwrap_or(0);
    (used, total, pct)
}

/// Read a sysctl by dotted name, e.g. `kernel.yama.ptrace_scope`.
pub fn sysctl(key: &str) -> Option<String> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    read_trim(path)
}

pub fn sysctl_int(key: &str) -> Option<i64> {
    sysctl(key)?.parse().ok()
}

pub fn is_root() -> bool {
    rustix::process::geteuid().as_raw() == 0
}

/// Look up an executable in PATH plus the usual sbin locations, so the result
/// does not depend on whether the GUI inherited a desktop session PATH.
pub fn which(bin: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for extra in [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        let p = PathBuf::from(extra);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    for dir in dirs {
        let candidate = dir.join(bin);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && meta.mode() & 0o111 != 0 {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn have(bin: &str) -> bool {
    which(bin).is_some()
}

#[derive(Clone, Debug)]
pub struct FileFacts {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub mtime: i64,
}

pub fn facts(path: impl AsRef<Path>) -> Option<FileFacts> {
    // Follow symlinks so permissions describe the target that is actually used.
    let meta = fs::metadata(path.as_ref()).ok()?;
    let is_symlink = fs::symlink_metadata(path.as_ref())
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    Some(FileFacts {
        mode: meta.mode(),
        uid: meta.uid(),
        gid: meta.gid(),
        size: meta.size(),
        is_dir: meta.is_dir(),
        is_symlink,
        mtime: meta.mtime(),
    })
}

/// Like [`facts`] but never follows symlinks; for link-aware scans.
pub fn facts_nofollow(path: impl AsRef<Path>) -> Option<FileFacts> {
    let meta = fs::symlink_metadata(path.as_ref()).ok()?;
    Some(FileFacts {
        mode: meta.mode(),
        uid: meta.uid(),
        gid: meta.gid(),
        size: meta.size(),
        is_dir: meta.is_dir(),
        is_symlink: meta.file_type().is_symlink(),
        mtime: meta.mtime(),
    })
}

pub fn is_world_writable(mode: u32) -> bool {
    mode & 0o002 != 0
}

pub fn is_group_writable(mode: u32) -> bool {
    mode & 0o020 != 0
}

pub fn is_world_readable(mode: u32) -> bool {
    mode & 0o004 != 0
}

/// `-rwxr-x---` style rendering including setuid/setgid/sticky bits.
pub fn mode_string(mode: u32) -> String {
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o010000 => 'p',
        0o020000 => 'c',
        0o060000 => 'b',
        0o140000 => 's',
        _ => '-',
    };
    let mut out = String::with_capacity(10);
    out.push(kind);
    let triples = [
        (0o400, 0o200, 0o100),
        (0o040, 0o020, 0o010),
        (0o004, 0o002, 0o001),
    ];
    for (i, (r, w, x)) in triples.iter().enumerate() {
        out.push(if mode & r != 0 { 'r' } else { '-' });
        out.push(if mode & w != 0 { 'w' } else { '-' });
        let special = match i {
            0 => mode & 0o4000 != 0,
            1 => mode & 0o2000 != 0,
            _ => mode & 0o1000 != 0,
        };
        let exec = mode & x != 0;
        out.push(match (special, exec) {
            (true, true) => {
                if i == 2 {
                    't'
                } else {
                    's'
                }
            }
            (true, false) => {
                if i == 2 {
                    'T'
                } else {
                    'S'
                }
            }
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    out
}

/// Days since a file was modified, using the wall clock.
pub fn age_days(mtime: i64) -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    ((now - mtime).max(0)) / 86_400
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Convert epoch seconds to `YYYY-MM-DDTHH:MM:SSZ` (UTC) without a date crate.
pub fn iso8601(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3600;
    let minute = (secs % 3600) / 60;
    let second = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_iso() -> String {
    iso8601(now_epoch())
}

pub fn percent(part: u64, total: u64) -> u8 {
    if total == 0 {
        0
    } else {
        ((part as f64 / total as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u8
    }
}

/// Result of an external command. Output is capped so a chatty tool cannot
/// balloon the scan's memory use.
#[derive(Clone, Debug, Default)]
pub struct CmdOutput {
    pub program: String,
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub error: Option<String>,
}

impl CmdOutput {
    pub fn ok(&self) -> bool {
        self.error.is_none() && !self.timed_out && self.status == Some(0)
    }

    pub fn out(&self) -> &str {
        self.stdout.trim()
    }

    pub fn err(&self) -> &str {
        self.stderr.trim()
    }

    /// One-line diagnostic for the UI.
    pub fn describe(&self) -> String {
        if let Some(err) = &self.error {
            return format!("could not run {}: {err}", self.program);
        }
        if self.timed_out {
            return format!("{} timed out", self.program);
        }
        let text = if !self.stdout.trim().is_empty() {
            self.stdout.trim()
        } else {
            self.stderr.trim()
        };
        if text.is_empty() {
            format!("{} exited with {:?}", self.program, self.status)
        } else {
            text.lines().next().unwrap_or_default().to_string()
        }
    }
}

/// Run a command with a hard timeout. Used only for read-only system tools.
pub fn run(program: &str, args: &[&str], timeout: Duration, cancel: &AtomicBool) -> CmdOutput {
    let mut out = CmdOutput {
        program: program.to_string(),
        ..Default::default()
    };
    let mut child = match Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("NO_COLOR", "1")
        .env("SYSTEMD_PAGER", "cat")
        .env("PAGER", "cat")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            out.error = Some(e.to_string());
            return out;
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || read_limited(stdout, 512 * 1024));
    let stderr_reader = std::thread::spawn(move || read_limited(stderr, 128 * 1024));

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                out.status = status.code();
                break;
            }
            Ok(None) => {}
            Err(e) => {
                out.error = Some(e.to_string());
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
        if Instant::now() >= deadline || cancel.load(Ordering::Relaxed) {
            out.timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    out.stdout = stdout_reader.join().unwrap_or_default();
    out.stderr = stderr_reader.join().unwrap_or_default();
    out
}

fn read_limited(pipe: Option<impl Read>, cap: usize) -> String {
    let Some(mut pipe) = pipe else {
        return String::new();
    };
    let mut kept = Vec::with_capacity(cap.min(16 * 1024));
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let room = cap - kept.len();
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
                // Keep draining past the cap so the child never blocks on a
                // full pipe.
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Convenience: run and return trimmed stdout only on success.
pub fn run_ok(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let cancel = AtomicBool::new(false);
    let output = run(program, args, timeout, &cancel);
    if output.ok() {
        Some(output.stdout.trim().to_string())
    } else {
        None
    }
}

/// Write a report atomically enough for a desktop app: temp file then rename.
pub fn write_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_epoch() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_704_067_200), "2024-01-01T00:00:00Z");
        assert_eq!(iso8601(1_735_689_600), "2025-01-01T00:00:00Z");
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(0o100644), "-rw-r--r--");
        assert_eq!(mode_string(0o040755), "drwxr-xr-x");
        assert_eq!(mode_string(0o104755), "-rwsr-xr-x");
        assert_eq!(mode_string(0o041777), "drwxrwxrwt");
    }

    #[test]
    fn bytes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn percentages() {
        assert_eq!(percent(50, 100), 50);
        assert_eq!(percent(0, 0), 0);
    }
}
