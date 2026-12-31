//! Browser security, profile presence, extension auditing and hardening checks.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::path::Path;
use walkdir::WalkDir;

crate::declare_check!(
    BrowserProtection,
    run_browser_protection,
    CheckMeta {
        id: "MAL-804",
        title: "Browser security and hardening",
        category: Category::Malware,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Web browsers are primary vectors for malware, phishing, and credential theft via malicious extensions or unhardened profile settings.",
        remediation: "Audit installed browser extensions in Chrome/Firefox, remove unknown or unpackaged extensions, and enable secure DNS and tracking protection in browser settings.",
        references: &["https://attack.mitre.org/techniques/T1176/"],
        tags: &["browser", "extensions", "hardening", "privacy"],
    }
);

fn run_browser_protection(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut audited = 0usize;

    for (_, home) in &ctx.homes {
        // 1. Firefox audit
        let firefox_dir = home.join(".mozilla/firefox");
        if firefox_dir.is_dir() {
            audited += 1;
            audit_firefox(&firefox_dir, &mut details, &mut tally);
        }

        // 2. Google Chrome audit
        let chrome_dir = home.join(".config/google-chrome");
        if chrome_dir.is_dir() {
            audited += 1;
            audit_chromium_browser("Google Chrome", &chrome_dir, &mut details, &mut tally);
        }

        // 3. Chromium audit
        let chromium_dir = home.join(".config/chromium");
        if chromium_dir.is_dir() {
            audited += 1;
            audit_chromium_browser("Chromium", &chromium_dir, &mut details, &mut tally);
        }
    }

    if audited == 0 {
        tally.record(Status::Info);
        details.push(
            Detail::new("Browser profiles", "no standard browser profile directories found")
                .with_status(Status::Info)
                .with_note("Observed fact: No profile paths found under user home directories. Assessment: Browsers may not be installed or use non-standard paths."),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: if tally.fail > 0 {
            format!("{} browser security risk(s) identified", tally.fail)
        } else if tally.warn > 0 {
            format!("{} browser hardening recommendation(s)", tally.warn)
        } else {
            "Browser profiles and hardening settings verified".into()
        },
        details,
        remediation: None,
    }
}

fn audit_firefox(firefox_dir: &Path, details: &mut Vec<Detail>, tally: &mut Tally) {
    let profiles_ini = firefox_dir.join("profiles.ini");
    if profiles_ini.exists() {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Firefox profile store", firefox_dir.display().to_string())
                .with_status(Status::Pass)
                .with_note("Observed fact: profiles.ini present. Assessment: Valid Firefox profile store structure."),
        );
    }

    // Scan profile directories for prefs.js and extensions
    for entry in WalkDir::new(firefox_dir)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == "prefs.js") {
            if let Some(content) = util::read_capped(path, 1024 * 1024) {
                parse_firefox_prefs(&content, details, tally);
            }
        }
    }
}

fn parse_firefox_prefs(content: &str, details: &mut Vec<Detail>, tally: &mut Tally) {
    let mut trr_secure = false;
    let mut tracking_protection = false;
    let mut master_password = false;

    for line in content.lines() {
        if line.contains("network.trr.mode") {
            if line.contains('2') || line.contains('3') {
                trr_secure = true;
            }
        }
        if line.contains("privacy.trackingprotection.enabled") && line.contains("true") {
            tracking_protection = true;
        }
        if line.contains("signon.privateMasterPassword") && line.contains("true") {
            master_password = true;
        }
    }

    if trr_secure {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Firefox Secure DNS (DoH)", "enabled")
                .with_status(Status::Pass)
                .with_note("Observed fact: network.trr.mode configured for secure DNS. Assessment: DNS queries are encrypted."),
        );
    } else {
        tally.record(Status::Warning);
        details.push(
            Detail::new("Firefox Secure DNS (DoH)", "not enforced")
                .with_status(Status::Warning)
                .with_note("Observed fact: network.trr.mode is default/disabled. Assessment: Consider enabling DNS over HTTPS in Firefox settings."),
        );
    }

    if tracking_protection {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Firefox Tracking Protection", "enabled")
                .with_status(Status::Pass)
                .with_note("Observed fact: Enhanced Tracking Protection active. Assessment: Blocks known trackers and malicious scripts."),
        );
    } else {
        tally.record(Status::Warning);
        details.push(
            Detail::new("Firefox Tracking Protection", "disabled or default")
                .with_status(Status::Warning)
                .with_note("Observed fact: Tracking protection not explicitly enabled in prefs. Assessment: Enable strict tracking protection for enhanced privacy."),
        );
    }

    if master_password {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Firefox Master Password", "enabled")
                .with_status(Status::Pass)
                .with_note("Observed fact: Master password protects saved logins. Assessment: Stored credentials are encrypted at rest."),
        );
    }
}

fn audit_chromium_browser(
    name: &str,
    browser_dir: &Path,
    details: &mut Vec<Detail>,
    tally: &mut Tally,
) {
    tally.record(Status::Pass);
    details.push(
        Detail::new(
            format!("{name} profile store"),
            browser_dir.display().to_string(),
        )
        .with_status(Status::Pass)
        .with_note(format!(
            "Observed fact: {name} profile directory present. Assessment: Valid profile path."
        )),
    );

    for profile_name in ["Default", "Profile 1", "Profile 2", "Profile 3"] {
        let ext_dir = browser_dir.join(profile_name).join("Extensions");
        if ext_dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&ext_dir) {
                for entry in entries.flatten() {
                    let ext_id_path = entry.path();
                    if ext_id_path.is_dir() {
                        if let Ok(versions) = std::fs::read_dir(&ext_id_path) {
                            for ver_entry in versions.flatten() {
                                let manifest_path = ver_entry.path().join("manifest.json");
                                if manifest_path.exists() {
                                    if let Some(manifest_text) =
                                        util::read_capped(&manifest_path, 256 * 1024)
                                    {
                                        audit_extension_manifest(
                                            name,
                                            &manifest_text,
                                            details,
                                            tally,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn audit_extension_manifest(
    browser: &str,
    manifest: &str,
    details: &mut Vec<Detail>,
    tally: &mut Tally,
) {
    let lower = manifest.to_ascii_lowercase();
    let mut risky = false;
    let mut reasons = Vec::new();

    if lower.contains("<all_urls>") {
        risky = true;
        reasons.push("requests <all_urls> permission");
    }
    if lower.contains("debugger") {
        risky = true;
        reasons.push("requests debugger permission");
    }
    if lower.contains("webrequestblocking") {
        risky = true;
        reasons.push("uses webRequestBlocking");
    }
    if lower.contains("nativemessaging") {
        risky = true;
        reasons.push("uses native messaging");
    }

    if risky {
        tally.record(Status::Warning);
        details.push(
            Detail::new(format!("{browser} extension audit"), format!("suspicious capabilities: {}", reasons.join(", ")))
                .with_status(Status::Warning)
                .with_note(format!("Observed fact: Extension manifest contains high-privilege permissions ({0}). Assessment: Review extension legitimacy to prevent data theft or proxy abuse.", reasons.join(", "))),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_firefox_prefs() {
        let prefs = "
            user_pref(\"network.trr.mode\", 2);
            user_pref(\"privacy.trackingprotection.enabled\", true);
            user_pref(\"signon.privateMasterPassword\", true);
        ";
        let mut details = Vec::new();
        let mut tally = Tally::default();
        parse_firefox_prefs(prefs, &mut details, &mut tally);
        assert!(details.iter().any(|d| d.label.contains("Secure DNS")));
        assert!(details
            .iter()
            .any(|d| d.label.contains("Tracking Protection")));
        assert!(details.iter().any(|d| d.label.contains("Master Password")));
    }

    #[test]
    fn test_audit_extension_manifest() {
        let manifest = r#"{"name": "Test Ext", "permissions": ["<all_urls>", "debugger"]}"#;
        let mut details = Vec::new();
        let mut tally = Tally::default();
        audit_extension_manifest("Google Chrome", manifest, &mut details, &mut tally);
        assert_eq!(tally.warn, 1);
        assert!(details[0]
            .note
            .as_deref()
            .unwrap_or("")
            .contains("Observed fact"));
        assert!(details[0]
            .note
            .as_deref()
            .unwrap_or("")
            .contains("Assessment"));
    }
}
