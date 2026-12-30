//! Read-only application inventory for the Application Control view.
//!
//! Lists installed `.desktop` applications and links each one to an existing
//! XDG autostart policy entry when one is present. Entries without a matching
//! autostart policy expose no control handle; unknown applications are never
//! labelled malicious or suspicious.

use crate::startup::{list_startup_entries, StartupEntry};
use crate::util;
use std::collections::HashMap;
use std::path::PathBuf;

/// Maximum number of `.desktop` files read from a single applications directory.
const MAX_FILES_PER_DIR: usize = 250;
/// Maximum number of applications returned in the inventory.
const MAX_APPS: usize = 250;
/// Maximum length of the displayed `Exec` command.
const MAX_EXEC_CHARS: usize = 160;

/// One installed application shown in the Application Control view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEntry {
    /// Stable identifier, `app:<desktop_file>`.
    pub id: String,
    /// Display name from `Name=` (falls back to the file stem).
    pub name: String,
    /// Cleaned `Exec=` command, with desktop field codes removed.
    pub exec: String,
    /// Desktop file name, e.g. `firefox.desktop`.
    pub desktop_file: String,
    /// `user` or `system` applications directory scope.
    pub scope: String,
    /// `enabled`, `disabled` or `none` for the matching autostart entry.
    pub autostart: String,
    /// Existing startup policy id when a matching autostart entry exists.
    pub policy_id: String,
    /// Neutral explanatory text for the view.
    pub note: String,
}

/// Parsed fields of a `.desktop` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopInfo {
    pub name: String,
    pub exec: String,
}

fn desktop_stem(file_name: &str) -> String {
    file_name
        .strip_suffix(".desktop")
        .unwrap_or(file_name)
        .to_string()
}

/// Remove desktop field codes (`%U`, `%u`, `%F`, `%f`, `%i`, `%c`, `%k`, ...)
/// from an `Exec=` value and trim it to a display-friendly length.
pub fn clean_exec(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            // Drop the field-code letter as well; a trailing '%' is just dropped.
            let _ = chars.next();
            continue;
        }
        out.push(c);
    }
    out.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_EXEC_CHARS)
        .collect()
}

/// Parse a `.desktop` file's `[Desktop Entry]` section.
///
/// Returns `None` for hidden/no-display entries, non-application types, or
/// entries without a usable `Exec=`. All key parsing is ignored outside the
/// main `[Desktop Entry]` section, and localized keys such as `Name[de]=` are
/// ignored.
pub fn parse_desktop(text: &str, file_name: &str) -> Option<DesktopInfo> {
    let mut in_entry = false;
    let mut saw_type = false;
    let mut type_ok = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut hidden = false;
    let mut no_display = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_entry = line.eq_ignore_ascii_case("[Desktop Entry]");
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.contains('[') {
            continue;
        }
        match key {
            "Type" => {
                saw_type = true;
                type_ok = value.eq_ignore_ascii_case("Application");
            }
            "Name" => {
                if !value.is_empty() {
                    name = Some(value.to_string());
                }
            }
            "Exec" => {
                if !value.is_empty() {
                    exec = Some(value.to_string());
                }
            }
            "Hidden" => hidden = value.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if hidden || no_display {
        return None;
    }
    if saw_type && !type_ok {
        return None;
    }
    let exec = clean_exec(exec.as_deref()?);
    if exec.is_empty() {
        return None;
    }
    let name = name.unwrap_or_else(|| desktop_stem(file_name));
    Some(DesktopInfo { name, exec })
}

/// Find the existing XDG autostart policy entry matching a desktop file name.
///
/// Only `kind == "autostart"` entries are considered, and the part of the id
/// after the first ':' must equal the desktop file name exactly.
pub fn match_autostart(file_name: &str, startup: &[StartupEntry]) -> Option<(String, bool)> {
    startup.iter().find_map(|entry| {
        if entry.kind != "autostart" {
            return None;
        }
        let (_, tail) = entry.id.split_once(':')?;
        (tail == file_name).then(|| (entry.id.clone(), entry.enabled))
    })
}

/// Build an inventory entry from parsed desktop data and an optional matching
/// startup policy `(policy_id, enabled)`.
pub fn build_app_entry(
    desktop_file: &str,
    info: &DesktopInfo,
    scope: &str,
    policy: Option<(String, bool)>,
) -> AppEntry {
    let (autostart, policy_id, note) = match policy {
        Some((policy_id, enabled)) => {
            let state = if enabled { "enabled" } else { "disabled" };
            (
                state.to_string(),
                policy_id,
                format!("Autostart policy entry: {state}"),
            )
        }
        None => (
            "none".to_string(),
            String::new(),
            "No autostart policy entry; no control is available.".to_string(),
        ),
    };
    AppEntry {
        id: format!("app:{desktop_file}"),
        name: info.name.clone(),
        exec: info.exec.clone(),
        desktop_file: desktop_file.to_string(),
        scope: scope.to_string(),
        autostart,
        policy_id,
        note,
    }
}

fn user_apps_dir() -> Option<PathBuf> {
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME") {
        let path = PathBuf::from(data_home);
        if !path.as_os_str().is_empty() {
            return Some(path.join("applications"));
        }
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share/applications"))
}

/// List installed applications from the XDG system and user applications
/// directories. User entries override system entries with the same desktop
/// file name.
pub fn list_applications() -> Vec<AppEntry> {
    let startup = list_startup_entries();

    // Process lower-precedence system directories first, then the user's
    // directory, so later entries overwrite earlier ones in the map.
    let mut dirs: Vec<(PathBuf, &'static str)> = vec![
        (PathBuf::from("/usr/share/applications"), "system"),
        (PathBuf::from("/usr/local/share/applications"), "system"),
    ];
    if let Some(user_dir) = user_apps_dir() {
        dirs.push((user_dir, "user"));
    }

    let mut apps: HashMap<String, AppEntry> = HashMap::new();
    for (dir, scope) in dirs {
        let Ok(reader) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = reader
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("desktop"))
            .collect();
        files.sort();
        for path in files.into_iter().take(MAX_FILES_PER_DIR) {
            let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(text) = util::read_text(&path) else {
                continue;
            };
            let Some(info) = parse_desktop(&text, file_name) else {
                continue;
            };
            let policy = match_autostart(file_name, &startup);
            let entry = build_app_entry(file_name, &info, scope, policy);
            apps.insert(file_name.to_string(), entry);
        }
    }

    let mut list: Vec<AppEntry> = apps.into_values().collect();
    list.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.desktop_file.cmp(&b.desktop_file))
    });
    list.truncate(MAX_APPS);
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup_entry(id: &str, kind: &str, enabled: bool) -> StartupEntry {
        StartupEntry {
            id: id.to_string(),
            name: "Example".to_string(),
            source: "/example".to_string(),
            kind: kind.to_string(),
            enabled,
            impact: "medium".to_string(),
        }
    }

    #[test]
    fn parse_desktop_reads_name_exec_type_and_ignores_localized_keys() {
        let text = "[Desktop Entry]\nType=Application\nName=Firefox\nName[de]=Feuerfuchs\nExec=/usr/bin/firefox %U\nComment=Browser\n[Desktop Action new]\nName=New Window\nExec=/usr/bin/firefox --new-window\n";
        let info = parse_desktop(text, "firefox.desktop").expect("valid application");
        assert_eq!(info.name, "Firefox");
        assert_eq!(info.exec, "/usr/bin/firefox");
    }

    #[test]
    fn parse_desktop_rejects_non_application_hidden_and_nodisplay() {
        let service = "[Desktop Entry]\nType=Service\nName=Daemon\nExec=/usr/bin/daemon\n";
        assert!(parse_desktop(service, "daemon.desktop").is_none());

        let hidden =
            "[Desktop Entry]\nType=Application\nName=Hidden\nExec=/usr/bin/hidden\nHidden=true\n";
        assert!(parse_desktop(hidden, "hidden.desktop").is_none());

        let nodisplay = "[Desktop Entry]\nType=Application\nName=Helper\nExec=/usr/bin/helper\nNoDisplay=true\n";
        assert!(parse_desktop(nodisplay, "helper.desktop").is_none());
    }

    #[test]
    fn parse_desktop_accepts_missing_type_with_exec_and_falls_back_to_stem() {
        let text = "[Desktop Entry]\nExec=/usr/bin/my-tool %F\nNoDisplay=false\n";
        let info = parse_desktop(text, "my-tool.desktop").expect("accepted without Type");
        assert_eq!(info.name, "my-tool");
        assert_eq!(info.exec, "/usr/bin/my-tool");

        let no_exec = "[Desktop Entry]\nType=Application\nName=No Exec\n";
        assert!(parse_desktop(no_exec, "no-exec.desktop").is_none());
    }

    #[test]
    fn clean_exec_strips_field_codes_and_truncates() {
        assert_eq!(
            clean_exec("/usr/bin/app %U --flag %f %i %c %k"),
            "/usr/bin/app --flag"
        );
        assert_eq!(clean_exec("/opt/My App/app %F"), "/opt/My App/app");
        let long = format!("/usr/bin/app {}", "x".repeat(300));
        assert_eq!(clean_exec(&long).chars().count(), MAX_EXEC_CHARS);
    }

    #[test]
    fn match_autostart_matches_user_and_system_autostart_only() {
        let entries = vec![
            startup_entry("xdg-sys:foo.desktop", "autostart", true),
            startup_entry("xdg-user:bar.desktop", "autostart", false),
            startup_entry("unit:foo.desktop", "service", false),
        ];
        assert_eq!(
            match_autostart("foo.desktop", &entries),
            Some(("xdg-sys:foo.desktop".to_string(), true))
        );
        assert_eq!(
            match_autostart("bar.desktop", &entries),
            Some(("xdg-user:bar.desktop".to_string(), false))
        );
        // Services and non-matching names are ignored.
        assert_eq!(match_autostart("baz.desktop", &entries), None);
        let only_service = vec![startup_entry("unit:foo.desktop", "service", true)];
        assert_eq!(match_autostart("foo.desktop", &only_service), None);
    }

    #[test]
    fn app_entry_notes_are_neutral_and_only_offer_existing_policy() {
        let info = DesktopInfo {
            name: "Sample".to_string(),
            exec: "/usr/bin/sample".to_string(),
        };

        let controlled = build_app_entry(
            "sample.desktop",
            &info,
            "system",
            Some(("xdg-sys:sample.desktop".to_string(), false)),
        );
        assert_eq!(controlled.id, "app:sample.desktop");
        assert_eq!(controlled.autostart, "disabled");
        assert_eq!(controlled.policy_id, "xdg-sys:sample.desktop");
        assert_eq!(controlled.note, "Autostart policy entry: disabled");

        let enabled = build_app_entry(
            "sample.desktop",
            &info,
            "user",
            Some(("xdg-user:sample.desktop".to_string(), true)),
        );
        assert_eq!(enabled.autostart, "enabled");
        assert_eq!(enabled.note, "Autostart policy entry: enabled");

        let uncontrolled = build_app_entry("sample.desktop", &info, "system", None);
        assert_eq!(uncontrolled.autostart, "none");
        assert_eq!(uncontrolled.policy_id, "");
        assert!(uncontrolled.note.contains("No autostart policy"));

        for entry in [&controlled, &enabled, &uncontrolled] {
            let lower = entry.note.to_lowercase();
            assert!(!lower.contains("malicious"));
            assert!(!lower.contains("suspicious"));
        }
    }
}
