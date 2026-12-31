//! Startup entry inspection and explicit enable/disable toggles.
//!
//! Scans list what runs at login; changing it is a separate, user-initiated
//! action. Only user-writable locations are touched — system autostart
//! entries are disabled with an override file in the user's own autostart
//! directory, and user services go through `systemctl --user`. Nothing is
//! uninstalled or deleted, so every toggle is reversible.

use crate::util;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// One startup entry shown in the GUI Startup Apps screen.
#[derive(Clone, Debug)]
pub struct StartupEntry {
    /// Stable identifier used for toggles, e.g. `xdg-user:<file>`,
    /// `xdg-sys:<file>` or `unit:<name>`.
    pub id: String,
    pub name: String,
    pub source: String,
    /// `autostart` (XDG .desktop) or `service` (systemd user unit).
    pub kind: String,
    pub enabled: bool,
    /// `low` or `medium`, matching the review hint in the GUI.
    pub impact: String,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

/// An entry autostarts unless the file hides it or turns autostart off.
fn desktop_autostart_enabled(text: &str) -> bool {
    !text.lines().any(|line| {
        let line = line.trim();
        line.eq_ignore_ascii_case("Hidden=true")
            || line.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
            || line.eq_ignore_ascii_case("X-GNOME-Autostart-enabled = false")
    })
}

/// A user override that only hides a system entry (`Hidden=true`, no `Exec`).
fn desktop_is_mask(text: &str) -> bool {
    let mut hidden = false;
    let mut has_exec = false;
    for line in text.lines() {
        let line = line.trim();
        if line.eq_ignore_ascii_case("Hidden=true") {
            hidden = true;
        }
        if line.starts_with("Exec=") {
            has_exec = true;
        }
    }
    hidden && !has_exec
}

fn desktop_display_name(text: &str, fallback: &str) -> String {
    text.lines()
        .find(|l| l.starts_with("Name="))
        .and_then(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn impact_for(name: &str, kind: &str) -> String {
    let lower = name.to_lowercase();
    if kind == "service" {
        return "medium".to_string();
    }
    if lower.contains("telemetry") || lower.contains("update") || lower.contains("report") {
        "low".to_string()
    } else {
        "medium".to_string()
    }
}

fn push_desktop_entries(
    dir: &Path,
    prefix: &str,
    skip_files: &HashSet<String>,
    entries: &mut Vec<StartupEntry>,
) {
    let Ok(reader) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = reader
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|v| v.to_str()) == Some("desktop"))
        .collect();
    files.sort();
    for path in files.into_iter().take(80) {
        let Some(file_name) = path.file_name().and_then(|v| v.to_str()) else {
            continue;
        };
        if skip_files.contains(file_name) {
            continue;
        }
        let text = util::read_text(&path).unwrap_or_default();
        if text.trim().is_empty() {
            continue;
        }
        let name = desktop_display_name(&text, file_name);
        entries.push(StartupEntry {
            id: format!("{prefix}:{file_name}"),
            name,
            source: path.display().to_string(),
            kind: "autostart".to_string(),
            enabled: desktop_autostart_enabled(&text),
            impact: impact_for(file_name, "autostart"),
        });
    }
}

/// List system and user XDG autostart entries from the given directories.
///
/// A user override with only `Hidden=true` disables the matching system entry.
fn collect_autostart_entries(
    system_autostart: &Path,
    user_autostart: Option<&Path>,
) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    let mut masked: HashSet<String> = HashSet::new();
    if let Some(dir) = user_autostart {
        if let Ok(reader) = std::fs::read_dir(dir) {
            for path in reader.flatten().map(|e| e.path()) {
                if path.extension().and_then(|v| v.to_str()) != Some("desktop") {
                    continue;
                }
                if let Some(text) = util::read_text(&path) {
                    if desktop_is_mask(&text) {
                        if let Some(name) = path.file_name().and_then(|v| v.to_str()) {
                            masked.insert(name.to_string());
                        }
                    }
                }
            }
        }
    }

    push_desktop_entries(system_autostart, "xdg-sys", &HashSet::new(), &mut entries);
    // System entries masked by the user are reported as disabled while keeping
    // their system id and source, so enabling removes the mask again.
    for entry in &mut entries {
        if let Some(file) = entry.id.strip_prefix("xdg-sys:") {
            if masked.contains(file) {
                entry.enabled = false;
            }
        }
    }
    // Skip the mask file itself in the user scan so it does not appear twice.
    push_desktop_entries(
        user_autostart.unwrap_or(Path::new("/nonexistent")),
        "xdg-user",
        &masked,
        &mut entries,
    );
    entries
}

/// Collect every startup entry visible to the current user: XDG autostart
/// entries (user and system) and enabled systemd user services.
pub fn list_startup_entries() -> Vec<StartupEntry> {
    let home = home_dir();
    let user_autostart = home.as_ref().map(|h| h.join(".config/autostart"));
    let system_autostart = PathBuf::from("/etc/xdg/autostart");
    let mut entries = collect_autostart_entries(&system_autostart, user_autostart.as_deref());

    if let Some(home) = &home {
        let unit_dir = home.join(".config/systemd/user");
        let wants = unit_dir.join("default.target.wants");
        if let Ok(reader) = std::fs::read_dir(&unit_dir) {
            let mut units: Vec<PathBuf> = reader
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|v| v.to_str()) == Some("service"))
                .collect();
            units.sort();
            for path in units.into_iter().take(80) {
                let Some(file_name) = path.file_name().and_then(|v| v.to_str()) else {
                    continue;
                };
                let text = util::read_text(&path).unwrap_or_default();
                let name = desktop_display_name(&text, file_name);
                let enabled = wants.join(file_name).symlink_metadata().is_ok();
                entries.push(StartupEntry {
                    id: format!("unit:{file_name}"),
                    name,
                    source: path.display().to_string(),
                    kind: "service".to_string(),
                    enabled,
                    impact: impact_for(file_name, "service"),
                });
            }
        }
    }

    entries.sort_by_key(|entry| entry.name.to_lowercase());
    entries
}

/// Review text for the confirmation dialog shown before a toggle runs.
pub fn toggle_preview(entry: &StartupEntry, enable: bool) -> String {
    let action = if enable { "Enable" } else { "Disable" };
    let outcome = if enable {
        "launches again at login"
    } else {
        "stays installed but no longer launches at login"
    };
    if entry.id.starts_with("xdg-user:") {
        let key = if enable { "true" } else { "false" };
        return format!(
            "{action} \"{name}\" by editing {source}: set X-GNOME-Autostart-enabled={key} (and clear any Hidden flag). The app {outcome}. Nothing is uninstalled and no administrator rights are required.",
            name = entry.name,
            source = entry.source,
        );
    }
    if let Some(file) = entry.id.strip_prefix("xdg-sys:") {
        return if enable {
            format!(
                "Enable \"{name}\" by removing the override file ~/.config/autostart/{file} if it exists; the system autostart entry then launches again at login. Nothing in /etc is modified and no administrator rights are required.",
                name = entry.name,
            )
        } else {
            format!(
                "Disable \"{name}\" by creating the override file ~/.config/autostart/{file} with Hidden=true; the system autostart entry then {outcome}. Nothing in /etc is modified and no administrator rights are required.",
                name = entry.name,
                outcome = outcome,
            )
        };
    }
    if let Some(unit) = entry.id.strip_prefix("unit:") {
        let sub = if enable { "enable" } else { "disable" };
        return format!(
            "{action} \"{name}\" by running `systemctl --user {sub} {unit}`; the user service then {outcome}. Nothing is uninstalled and no administrator rights are required.",
            name = entry.name,
        );
    }
    format!("{action} \"{}\" at startup.", entry.name)
}

/// Rewrite a desktop-entry body so autostart is enabled or disabled.
///
/// Disabling inserts (or replaces) `X-GNOME-Autostart-enabled=false` right
/// after the `[Desktop Entry]` header. Enabling replaces it with `true` and
/// drops any `Hidden=true` line that would keep the entry hidden. Unrelated
/// lines are preserved so the change stays reviewable and reversible.
fn set_desktop_autostart_enabled(text: &str, enable: bool) -> String {
    let want = if enable {
        "X-GNOME-Autostart-enabled=true"
    } else {
        "X-GNOME-Autostart-enabled=false"
    };
    let mut out: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if enable && trimmed.eq_ignore_ascii_case("Hidden=true") {
            continue;
        }
        if trimmed.starts_with("X-GNOME-Autostart-enabled=") {
            if !replaced {
                out.push(want.to_string());
                replaced = true;
            }
            continue;
        }
        out.push(line.to_string());
        if !replaced && trimmed.eq_ignore_ascii_case("[Desktop Entry]") {
            out.push(want.to_string());
            replaced = true;
        }
    }
    if !replaced {
        out.push(want.to_string());
    }
    let mut content = out.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    content
}

const MASK_HEADER: &str = "# Created by Yata Guard to keep this system autostart entry off.\n";

fn user_autostart_path(home: &Path, file: &str) -> Result<PathBuf, String> {
    if file.is_empty() || file.contains('/') || file.contains("..") {
        return Err("Invalid user autostart entry name.".to_string());
    }
    Ok(home.join(".config/autostart").join(file))
}

fn set_user_autostart_enabled(home: &Path, file: &str, enable: bool) -> Result<String, String> {
    let verb = if enable { "Enabled" } else { "Disabled" };
    let path = user_autostart_path(home, file)?;
    if !path.exists() {
        return Err(format!("{} no longer exists.", path.display()));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    let updated = set_desktop_autostart_enabled(&text, enable);
    if updated == text {
        return Ok(format!(
            "{} is already {} for login.",
            path.display(),
            if enable { "enabled" } else { "disabled" }
        ));
    }
    util::write_atomic(&path, &updated)
        .map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    Ok(format!(
        "{} {} for login.",
        path.display(),
        verb.to_lowercase()
    ))
}

/// Apply an enable/disable toggle for one startup entry. Only user-writable
/// locations are touched; returns a human-readable result message.
pub fn set_startup_enabled(id: &str, enable: bool) -> Result<String, String> {
    let verb = if enable { "Enabled" } else { "Disabled" };
    if let Some(file) = id.strip_prefix("xdg-user:") {
        let home = home_dir().ok_or("Home directory not found.")?;
        return set_user_autostart_enabled(&home, file, enable);
    }
    if let Some(file) = id.strip_prefix("xdg-sys:") {
        if file.contains('/') || file.contains("..") {
            return Err("Invalid system autostart entry name.".to_string());
        }
        let home = home_dir().ok_or("Home directory not found.")?;
        let mask = home.join(".config/autostart").join(file);
        if enable {
            if mask.exists() {
                std::fs::remove_file(&mask)
                    .map_err(|e| format!("Could not remove {}: {e}", mask.display()))?;
                return Ok(format!(
                    "Removed the override {}; the system entry runs at login again.",
                    mask.display()
                ));
            }
            return Ok("The system entry is already enabled for login.".to_string());
        }
        if mask.exists() {
            return Ok(format!(
                "{} is already disabled via {}.",
                file,
                mask.display()
            ));
        }
        let system = PathBuf::from("/etc/xdg/autostart").join(file);
        let name = std::fs::read_to_string(&system)
            .map(|text| desktop_display_name(&text, file))
            .unwrap_or_else(|_| file.to_string());
        let content =
            format!("{MASK_HEADER}[Desktop Entry]\nType=Application\nName={name}\nHidden=true\n");
        util::write_atomic(&mask, &content)
            .map_err(|e| format!("Could not write {}: {e}", mask.display()))?;
        return Ok(format!(
            "Created the override {}; the system entry no longer launches at login.",
            mask.display()
        ));
    }
    if let Some(unit) = id.strip_prefix("unit:") {
        if !util::have("systemctl") {
            return Err("systemctl is not available on this machine.".to_string());
        }
        let sub = if enable { "enable" } else { "disable" };
        let out = util::run(
            "systemctl",
            &["--user", sub, unit],
            Duration::from_secs(10),
            &AtomicBool::new(false),
        );
        if out.ok() {
            return Ok(format!("{unit} {} for login.", verb.to_lowercase()));
        }
        return Err(format!("systemctl --user {sub} failed: {}", out.describe()));
    }
    Err(format!("Unknown startup entry: {id}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_disable_inserts_flag_after_header() {
        let text = "[Desktop Entry]\nType=Application\nName=Sync\nExec=/usr/bin/sync-app\n";
        let updated = set_desktop_autostart_enabled(text, false);
        assert_eq!(
            updated,
            "[Desktop Entry]\nX-GNOME-Autostart-enabled=false\nType=Application\nName=Sync\nExec=/usr/bin/sync-app\n"
        );
        // Idempotent.
        assert_eq!(set_desktop_autostart_enabled(&updated, false), updated);
        assert!(!desktop_autostart_enabled(&updated));
    }

    #[test]
    fn desktop_enable_replaces_flag_and_drops_hidden() {
        let text = "[Desktop Entry]\nType=Application\nName=Sync\nExec=/usr/bin/sync-app\nX-GNOME-Autostart-enabled=false\nHidden=true\n";
        let updated = set_desktop_autostart_enabled(text, true);
        assert!(updated.contains("X-GNOME-Autostart-enabled=true"));
        assert!(!updated.contains("Hidden=true"));
        assert!(!updated.contains("false"));
        assert!(desktop_autostart_enabled(&updated));
    }

    #[test]
    fn desktop_enable_appends_flag_when_missing() {
        let text = "Type=Application\nName=Sync\nExec=/usr/bin/sync-app\n";
        let updated = set_desktop_autostart_enabled(text, true);
        assert!(updated.contains("X-GNOME-Autostart-enabled=true"));
    }

    #[test]
    fn mask_files_are_recognized() {
        let mask = "[Desktop Entry]\nType=Application\nName=Vendor Updater\nHidden=true\n";
        assert!(desktop_is_mask(mask));
        let real = "[Desktop Entry]\nType=Application\nName=Vendor Updater\nExec=/usr/bin/vendor\nHidden=true\n";
        assert!(!desktop_is_mask(real));
    }

    #[test]
    fn previews_describe_the_exact_change() {
        let entry = StartupEntry {
            id: "xdg-user:sync.desktop".to_string(),
            name: "Sync".to_string(),
            source: "/home/u/.config/autostart/sync.desktop".to_string(),
            kind: "autostart".to_string(),
            enabled: true,
            impact: "medium".to_string(),
        };
        let disable = toggle_preview(&entry, false);
        assert!(disable.contains("X-GNOME-Autostart-enabled=false"));
        assert!(disable.contains("no longer launches at login"));
        let enable = toggle_preview(&entry, true);
        assert!(enable.contains("X-GNOME-Autostart-enabled=true"));

        let unit = StartupEntry {
            id: "unit:backup.service".to_string(),
            name: "Backup".to_string(),
            source: "/home/u/.config/systemd/user/backup.service".to_string(),
            kind: "service".to_string(),
            enabled: true,
            impact: "medium".to_string(),
        };
        assert!(toggle_preview(&unit, false).contains("systemctl --user disable backup.service"));
    }

    fn temp_startup_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("yata-startup-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn user_toggle_resolves_file_name_under_home() {
        let home = temp_startup_dir("user-toggle");
        let autostart = home.join(".config/autostart");
        std::fs::create_dir_all(&autostart).unwrap();
        let path = autostart.join("sync.desktop");
        let original = "[Desktop Entry]\nType=Application\nName=Sync\nExec=/usr/bin/sync-app\n";
        std::fs::write(&path, original).unwrap();

        let disabled = set_user_autostart_enabled(&home, "sync.desktop", false).unwrap();
        assert!(disabled.contains("disabled"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("X-GNOME-Autostart-enabled=false"));
        assert!(!desktop_autostart_enabled(&text));

        let enabled = set_user_autostart_enabled(&home, "sync.desktop", true).unwrap();
        assert!(enabled.contains("enabled"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("X-GNOME-Autostart-enabled=true"));
        assert!(desktop_autostart_enabled(&text));

        assert!(set_user_autostart_enabled(&home, "../evil.desktop", false).is_err());
        assert!(set_user_autostart_enabled(&home, "/tmp/evil.desktop", false).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn masked_system_entry_is_listed_once_as_disabled() {
        let root = temp_startup_dir("masked");
        let system = root.join("system");
        let user = root.join("user");
        std::fs::create_dir_all(&system).unwrap();
        std::fs::create_dir_all(&user).unwrap();
        let system_file = system.join("atspi.desktop");
        std::fs::write(
            &system_file,
            "[Desktop Entry]\nType=Application\nName=AT-SPI\nExec=/usr/bin/atspi\n",
        )
        .unwrap();
        std::fs::write(
            user.join("atspi.desktop"),
            "[Desktop Entry]\nType=Application\nName=AT-SPI\nHidden=true\n",
        )
        .unwrap();

        let entries = collect_autostart_entries(&system, Some(&user));
        let matching: Vec<_> = entries
            .iter()
            .filter(|entry| entry.id.contains("atspi.desktop"))
            .collect();
        assert_eq!(matching.len(), 1);
        let entry = matching[0];
        assert_eq!(entry.id, "xdg-sys:atspi.desktop");
        assert_eq!(entry.source, system_file.display().to_string());
        assert!(!entry.enabled);
        let _ = std::fs::remove_dir_all(&root);
    }
}
