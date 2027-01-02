//! Additional CLI command groups backed by the yata-core platform modules:
//! firewall, web protection, ransomware recovery, FIM, compliance, signed
//! feeds, sample staging, schedules, SIEM export, local API and webhooks.

use clap::Subcommand;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use yata_core::firewall::{self, FirewallDirection, FirewallProtocol, FirewallRule};
use yata_core::model::{CheckOutcome, CheckReport, Counts, Grade, Status, Summary};
use yata_core::service::{self, ServicePaths, ServiceRequest};

fn write_stdout(text: &str) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(text.as_bytes());
    let _ = lock.flush();
}

fn emit_json(value: serde_json::Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(&value)
        .map_err(|e| format!("could not serialize JSON output: {e}"))?;
    write_stdout(&format!("{text}\n"));
    Ok(())
}

fn yesno(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn append_audit_line(path: &Path, message: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("could not create audit directory {}: {e}", parent.display())
            })?;
        }
    }
    let clean = message.replace(['\n', '\r'], " ");
    let line = format!("{} {}\n", yata_core::util::now_iso(), clean);
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("could not open audit log {}: {e}", path.display()))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("could not write audit log {}: {e}", path.display()))?;
    Ok(())
}

fn env_override(key: &str) -> Option<PathBuf> {
    match std::env::var(key) {
        Ok(value) if !value.trim().is_empty() => Some(PathBuf::from(value)),
        _ => None,
    }
}

fn current_uid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|meta| meta.uid())
}

fn existing_dir_for(path: &Path) -> Option<PathBuf> {
    let mut cur = path.to_path_buf();
    loop {
        match fs::metadata(&cur) {
            Ok(meta) if meta.is_dir() => return Some(cur),
            Ok(_) | Err(_) => {
                let parent = cur.parent()?.to_path_buf();
                if parent == cur {
                    return None;
                }
                if parent.as_os_str().is_empty() {
                    cur = PathBuf::from(".");
                } else {
                    cur = parent;
                }
            }
        }
    }
}

fn user_can_write(path: &Path) -> bool {
    let euid = current_uid().unwrap_or(u32::MAX);
    let Some(dir) = existing_dir_for(path) else {
        return false;
    };
    let Ok(dir_meta) = fs::metadata(&dir) else {
        return false;
    };
    let dir_mode = dir_meta.mode();
    let dir_ok = (dir_meta.uid() == euid && (dir_mode & 0o200) != 0) || (dir_mode & 0o002) != 0;
    if !dir_ok {
        return false;
    }
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => {
            let mode = meta.mode();
            (meta.uid() == euid && (mode & 0o200) != 0) || (mode & 0o002) != 0
        }
        _ => true,
    }
}

fn reexec_current() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    super::reexec_root_args(&refs)
}

fn elevate_if_needed(targets: &[PathBuf]) -> Option<Result<i32, String>> {
    if yata_core::util::is_root() {
        return None;
    }
    if targets.iter().all(|path| user_can_write(path)) {
        return None;
    }
    Some(reexec_current())
}

fn web_blocklist_path(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_WEB_BLOCKLIST")
        .unwrap_or_else(|| paths.policy_dir.join("web-blocklist.txt"))
}

fn web_hosts_path() -> PathBuf {
    env_override("YATA_GUARD_HOSTS_FILE").unwrap_or_else(|| PathBuf::from("/etc/hosts"))
}

fn web_audit_path(paths: &ServicePaths) -> PathBuf {
    paths.state_dir.join("web-audit.jsonl")
}

fn ransomware_policy_path(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_RANSOMWARE_POLICY")
        .unwrap_or_else(|| paths.policy_dir.join("ransomware.json"))
}

fn ransomware_store_path(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_RANSOMWARE_STORE")
        .unwrap_or_else(|| paths.state_dir.join("ransomware"))
}

fn fim_config_path(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_FIM_CONFIG").unwrap_or_else(|| paths.policy_dir.join("fim.json"))
}

fn fim_store_path(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_FIM_STORE").unwrap_or_else(|| paths.state_dir.join("fim"))
}

fn default_feed_pack(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_FEED_PACK").unwrap_or_else(|| paths.state_dir.join("reputation-pack"))
}

fn default_trusted_feed_key(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_TRUSTED_FEED_KEY")
        .unwrap_or_else(|| paths.policy_dir.join("trusted-feed.pub"))
}

fn default_update_pack(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_UPDATE_PACK").unwrap_or_else(|| paths.state_dir.join("update-pack"))
}

fn default_trusted_update_key(paths: &ServicePaths) -> PathBuf {
    env_override("YATA_GUARD_TRUSTED_UPDATE_KEY")
        .unwrap_or_else(|| paths.policy_dir.join("trusted-update.pub"))
}

fn hex_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

// ---------------------------------------------------------------------------
// Firewall
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum FirewallAction {
    /// Show firewall policy and kernel status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List current network connections
    Connections {
        #[arg(long)]
        json: bool,
    },
    /// Print the generated nftables script without applying it
    Preview,
    /// List configured firewall rules
    Rules {
        #[arg(long)]
        json: bool,
    },
    /// Add or replace a firewall rule
    AddRule {
        #[arg(value_name = "ID")]
        id_pos: Option<String>,
        #[arg(long = "id", value_name = "ID")]
        id_opt: Option<String>,
        #[arg(long, default_value = "block")]
        action: String,
        #[arg(long, default_value = "both")]
        direction: String,
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "any")]
        protocol: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        app: Option<String>,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        apply: bool,
    },
    /// Remove a firewall rule by id
    RemoveRule {
        #[arg(value_name = "ID")]
        id_pos: Option<String>,
        #[arg(long = "id", value_name = "ID")]
        id_opt: Option<String>,
        #[arg(long)]
        apply: bool,
    },
    /// Enable the firewall policy
    Enable {
        #[arg(long)]
        apply: bool,
    },
    /// Disable the firewall policy
    Disable {
        #[arg(long)]
        apply: bool,
    },
    /// Apply the saved firewall policy to the kernel
    Apply,
    /// Remove Yata Guard's firewall table from the kernel
    Rollback,
    /// Scan active connections against configured block rules
    ScanConnections {
        #[arg(long)]
        json: bool,
    },
}

fn parse_firewall_action(raw: &str) -> Result<firewall::FirewallAction, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "block" => Ok(firewall::FirewallAction::Block),
        "allow" => Ok(firewall::FirewallAction::Allow),
        other => Err(format!(
            "unknown firewall action `{other}`; choose block or allow"
        )),
    }
}

fn parse_firewall_direction(raw: &str) -> Result<FirewallDirection, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "inbound" => Ok(FirewallDirection::Inbound),
        "outbound" => Ok(FirewallDirection::Outbound),
        "both" => Ok(FirewallDirection::Both),
        other => Err(format!(
            "unknown firewall direction `{other}`; choose inbound, outbound or both"
        )),
    }
}

fn parse_firewall_protocol(raw: &str) -> Result<FirewallProtocol, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "any" => Ok(FirewallProtocol::Any),
        "tcp" => Ok(FirewallProtocol::Tcp),
        "udp" => Ok(FirewallProtocol::Udp),
        other => Err(format!(
            "unknown firewall protocol `{other}`; choose any, tcp or udp"
        )),
    }
}

fn firewall_action_label(action: firewall::FirewallAction) -> &'static str {
    match action {
        firewall::FirewallAction::Block => "block",
        firewall::FirewallAction::Allow => "allow",
    }
}

fn firewall_direction_label(direction: FirewallDirection) -> &'static str {
    match direction {
        FirewallDirection::Inbound => "inbound",
        FirewallDirection::Outbound => "outbound",
        FirewallDirection::Both => "both",
    }
}

fn firewall_protocol_label(protocol: FirewallProtocol) -> &'static str {
    match protocol {
        FirewallProtocol::Any => "any",
        FirewallProtocol::Tcp => "tcp",
        FirewallProtocol::Udp => "udp",
    }
}

fn print_firewall_rules_human(policy: &firewall::FirewallPolicy) {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Firewall policy: {}  default-inbound-deny={}  rules={}",
        if policy.enabled {
            "enabled"
        } else {
            "disabled"
        },
        yesno(policy.default_inbound_deny),
        policy.rules.len()
    );
    if policy.rules.is_empty() {
        let _ = writeln!(out, "No firewall rules configured.");
    } else {
        let _ = writeln!(
            out,
            "{:<20} {:<6} {:<8} {:<24} {:<6} {:<6} APP",
            "ID", "ACTION", "DIR", "TARGET", "PROTO", "PORT"
        );
        for rule in &policy.rules {
            let port = rule
                .port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "{:<20} {:<6} {:<8} {:<24} {:<6} {:<6} {}",
                rule.id,
                firewall_action_label(rule.action),
                firewall_direction_label(rule.direction),
                rule.target,
                firewall_protocol_label(rule.protocol),
                port,
                rule.app.as_deref().unwrap_or("-")
            );
            if !rule.note.is_empty() {
                let _ = writeln!(out, "  note: {}", rule.note);
            }
        }
    }
    write_stdout(&out);
}

pub fn run_firewall(action: FirewallAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    let policy_path = firewall::default_policy_path();
    let audit_path = paths.state_dir.join("firewall-audit.jsonl");

    match action {
        FirewallAction::Status { json } => {
            let status = firewall::firewall_status(&policy_path);
            if json {
                emit_json(serde_json::json!(status))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Yata Guard firewall status");
                let _ = writeln!(out, "  Policy: {}", status.policy_path);
                let _ = writeln!(
                    out,
                    "  Enabled: {}  Applied: {}  Rules: {}",
                    yesno(status.enabled),
                    yesno(status.applied),
                    status.rule_count
                );
                let _ = writeln!(
                    out,
                    "  nftables library available: {}",
                    yesno(status.available)
                );
                let _ = writeln!(out, "  Message: {}", status.message);
                write_stdout(&out);
            }
            Ok(0)
        }
        FirewallAction::Connections { json } => {
            let connections = firewall::list_connections();
            if json {
                emit_json(serde_json::json!(&connections))?;
            } else {
                let mut out = String::new();
                if connections.is_empty() {
                    let _ = writeln!(out, "No network connections found.");
                } else {
                    let _ = writeln!(
                        out,
                        "{:<5} {:<24} {:<24} {:<12} {:<7} PROCESS",
                        "PROTO", "LOCAL", "REMOTE", "STATE", "PID"
                    );
                    for conn in &connections {
                        let pid = conn
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let _ = writeln!(
                            out,
                            "{:<5} {:<24} {:<24} {:<12} {:<7} {}",
                            conn.protocol,
                            conn.local_addr,
                            conn.remote_addr,
                            conn.state,
                            pid,
                            conn.process.as_deref().unwrap_or("-")
                        );
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        FirewallAction::Preview => {
            let policy = firewall::load_policy(&policy_path);
            let mut script = firewall::nft_script(&policy)?;
            if !script.ends_with('\n') {
                script.push('\n');
            }
            write_stdout(&script);
            Ok(0)
        }
        FirewallAction::Rules { json } => {
            let policy = firewall::load_policy(&policy_path);
            if json {
                emit_json(serde_json::json!(&policy.rules))?;
            } else {
                print_firewall_rules_human(&policy);
            }
            Ok(0)
        }
        FirewallAction::AddRule {
            id_pos,
            id_opt,
            action,
            direction,
            target,
            protocol,
            port,
            app,
            note,
            apply,
        } => {
            let id = id_opt
                .or(id_pos)
                .ok_or_else(|| "firewall rule id is required (--id ID)".to_string())?;
            let rule = FirewallRule {
                id: id.clone(),
                action: parse_firewall_action(&action)?,
                direction: parse_firewall_direction(&direction)?,
                target,
                protocol: parse_firewall_protocol(&protocol)?,
                port,
                app,
                note,
            };
            rule.validate()?;
            if apply && !yata_core::util::is_root() {
                return reexec_current();
            }
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&policy_path)) {
                return result;
            }
            let mut policy = firewall::load_policy(&policy_path);
            policy.upsert_rule(rule);
            firewall::save_policy(&policy_path, &policy)?;
            let mut out = format!("Saved firewall rule '{id}' to {}.\n", policy_path.display());
            if apply {
                let message = firewall::apply_and_record(&policy_path, &audit_path)?;
                let _ = writeln!(out, "{message}");
            }
            write_stdout(&out);
            Ok(0)
        }
        FirewallAction::RemoveRule {
            id_pos,
            id_opt,
            apply,
        } => {
            let id = id_opt
                .or(id_pos)
                .ok_or_else(|| "firewall rule id is required (--id ID)".to_string())?;
            if apply && !yata_core::util::is_root() {
                return reexec_current();
            }
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&policy_path)) {
                return result;
            }
            let mut policy = firewall::load_policy(&policy_path);
            if !policy.remove_rule(&id) {
                return Err(format!("firewall rule '{id}' was not found in the policy"));
            }
            firewall::save_policy(&policy_path, &policy)?;
            let mut out = format!("Removed firewall rule '{id}'.\n");
            if apply {
                let message = firewall::apply_and_record(&policy_path, &audit_path)?;
                let _ = writeln!(out, "{message}");
            }
            write_stdout(&out);
            Ok(0)
        }
        FirewallAction::Enable { apply } => {
            if apply && !yata_core::util::is_root() {
                return reexec_current();
            }
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&policy_path)) {
                return result;
            }
            let mut policy = firewall::load_policy(&policy_path);
            policy.enabled = true;
            firewall::save_policy(&policy_path, &policy)?;
            let mut out = format!("Firewall policy enabled in {}.\n", policy_path.display());
            if apply {
                let message = firewall::apply_and_record(&policy_path, &audit_path)?;
                let _ = writeln!(out, "{message}");
            }
            write_stdout(&out);
            Ok(0)
        }
        FirewallAction::Disable { apply } => {
            if apply && !yata_core::util::is_root() {
                return reexec_current();
            }
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&policy_path)) {
                return result;
            }
            let mut policy = firewall::load_policy(&policy_path);
            policy.enabled = false;
            let mut out = String::new();
            if apply {
                let message = firewall::rollback_policy()?;
                firewall::save_policy(&policy_path, &policy)?;
                append_audit_line(
                    &audit_path,
                    &format!(
                        "firewall disable enabled=false rules={} {message}",
                        policy.rules.len()
                    ),
                )?;
                let _ = writeln!(out, "{message}");
            } else {
                firewall::save_policy(&policy_path, &policy)?;
            }
            let _ = writeln!(
                out,
                "Firewall policy disabled in {}.",
                policy_path.display()
            );
            write_stdout(&out);
            Ok(0)
        }
        FirewallAction::Apply => {
            if !yata_core::util::is_root() {
                return reexec_current();
            }
            let message = firewall::apply_and_record(&policy_path, &audit_path)?;
            write_stdout(&format!("{message}\n"));
            Ok(0)
        }
        FirewallAction::Rollback => {
            if !yata_core::util::is_root() {
                return reexec_current();
            }
            let message = firewall::rollback_policy()?;
            append_audit_line(&audit_path, &format!("firewall rollback {message}"))?;
            write_stdout(&format!("{message}\n"));
            Ok(0)
        }
        FirewallAction::ScanConnections { json } => {
            let policy = firewall::load_policy(&policy_path);
            let matches = firewall::scan_connections(&policy);
            if json {
                let rows: Vec<serde_json::Value> = matches
                    .iter()
                    .map(|(conn, rule_id)| {
                        serde_json::json!({"connection": conn, "rule_id": rule_id})
                    })
                    .collect();
                emit_json(serde_json::Value::Array(rows))?;
            } else {
                let mut out = String::new();
                if matches.is_empty() {
                    let _ = writeln!(
                        out,
                        "No active connections matched configured blocking rules."
                    );
                } else {
                    for (conn, rule_id) in &matches {
                        let pid = conn
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let _ = writeln!(
                            out,
                            "{} {} -> {} [{}] pid={} process={} rule={}",
                            conn.protocol,
                            conn.local_addr,
                            conn.remote_addr,
                            conn.state,
                            pid,
                            conn.process.as_deref().unwrap_or("-"),
                            rule_id
                        );
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Web protection
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum WebAction {
    /// Show web blocklist and hosts integration status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List blocklist entries
    List {
        #[arg(long)]
        json: bool,
    },
    /// Check whether a URL or host is blocked
    Check {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Import a blocklist file into the stored blocklist
    Import {
        #[arg(value_name = "FILE")]
        file_pos: Option<PathBuf>,
        #[arg(long = "file", value_name = "FILE")]
        file_opt: Option<PathBuf>,
        #[arg(long)]
        replace: bool,
    },
    /// Apply the stored blocklist to the hosts file
    Apply {
        #[arg(long, alias = "hosts")]
        file: Option<PathBuf>,
    },
    /// Remove the managed blocklist section from the hosts file
    Rollback {
        #[arg(long, alias = "hosts")]
        file: Option<PathBuf>,
    },
    /// Inspect a downloaded file for threats
    ScanDownload {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Audit browser profiles for hijack settings
    Hijacks {
        #[arg(long = "home", value_name = "DIR")]
        homes: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn load_web_blocklist(path: &Path) -> Result<yata_core::web::WebBlocklist, String> {
    if !path.exists() {
        return Ok(yata_core::web::WebBlocklist::new());
    }
    yata_core::web::WebBlocklist::load_file(path)
        .map_err(|e| format!("could not load web blocklist {}: {e}", path.display()))
}

fn write_private_or_public(path: &Path, contents: &str, mode: u32) -> Result<(), String> {
    yata_core::util::write_atomic(path, contents)
        .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("could not set permissions on {}: {e}", path.display()))
}

pub fn run_web(action: WebAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    let blocklist_path = web_blocklist_path(&paths);
    let hosts_path = web_hosts_path();
    let audit_path = web_audit_path(&paths);

    match action {
        WebAction::Status { json } => {
            let list = load_web_blocklist(&blocklist_path)?;
            let hosts_text = yata_core::util::read_text(&hosts_path).unwrap_or_default();
            let managed = hosts_text.contains(yata_core::web::HOSTS_BEGIN_MARKER);
            if json {
                emit_json(serde_json::json!({
                    "blocklist_path": blocklist_path.display().to_string(),
                    "rules": list.len(),
                    "hosts_path": hosts_path.display().to_string(),
                    "hosts_managed": managed,
                    "audit_path": audit_path.display().to_string()
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Yata Guard web protection");
                let _ = writeln!(
                    out,
                    "  Blocklist: {} ({} rules)",
                    blocklist_path.display(),
                    list.len()
                );
                let _ = writeln!(
                    out,
                    "  Hosts file: {} (managed section: {})",
                    hosts_path.display(),
                    yesno(managed)
                );
                let _ = writeln!(out, "  Audit log: {}", audit_path.display());
                write_stdout(&out);
            }
            Ok(0)
        }
        WebAction::List { json } => {
            let list = load_web_blocklist(&blocklist_path)?;
            if json {
                emit_json(serde_json::json!(list.rules()))?;
            } else {
                let mut out = String::new();
                if list.is_empty() {
                    let _ = writeln!(out, "No web blocklist rules configured.");
                } else {
                    let _ = writeln!(out, "{:<40} {:<20} NOTE", "HOST", "CATEGORY");
                    for rule in list.rules() {
                        let _ =
                            writeln!(out, "{:<40} {:<20} {}", rule.host, rule.category, rule.note);
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        WebAction::Check { target, json } => {
            let list = load_web_blocklist(&blocklist_path)?;
            let matched = if target.contains("://") {
                list.check_url(&target)
            } else {
                list.check_host(&target)
            };
            if json {
                emit_json(serde_json::json!({
                    "target": target,
                    "blocked": matched.is_some(),
                    "rule": matched
                }))?;
            } else if let Some(rule) = matched {
                let mut out = String::new();
                let _ = writeln!(out, "BLOCKED {} (category: {})", rule.host, rule.category);
                if !rule.note.is_empty() {
                    let _ = writeln!(out, "  Note: {}", rule.note);
                }
                write_stdout(&out);
            } else {
                write_stdout(&format!("Not blocked: {target}\n"));
            }
            Ok(0)
        }
        WebAction::Import {
            file_pos,
            file_opt,
            replace,
        } => {
            let source = file_opt
                .or(file_pos)
                .ok_or_else(|| "blocklist input file is required (--file FILE)".to_string())?;
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&blocklist_path)) {
                return result;
            }
            let incoming = yata_core::web::WebBlocklist::load_file(&source)
                .map_err(|e| format!("could not read blocklist {}: {e}", source.display()))?;
            let combined = if replace {
                incoming
            } else {
                let mut current = load_web_blocklist(&blocklist_path)?;
                current.merge(&incoming);
                current
            };
            let text = combined.format_hosts_file();
            write_private_or_public(&blocklist_path, &text, 0o644)?;
            write_stdout(&format!(
                "Imported {} rule(s) into {}.\n",
                combined.len(),
                blocklist_path.display()
            ));
            Ok(0)
        }
        WebAction::Apply { file } => {
            let target = file.unwrap_or(hosts_path);
            if !yata_core::util::is_root()
                && (!user_can_write(&target) || !user_can_write(&audit_path))
            {
                return reexec_current();
            }
            let list = load_web_blocklist(&blocklist_path)?;
            let existing = match fs::read_to_string(&target) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => {
                    return Err(format!(
                        "could not read hosts file {}: {e}",
                        target.display()
                    ))
                }
            };
            let updated = yata_core::web::apply_hosts_blocklist(&existing, &list);
            write_private_or_public(&target, &updated, 0o644)?;
            append_audit_line(
                &audit_path,
                &format!("web apply hosts={} rules={}", target.display(), list.len()),
            )?;
            write_stdout(&format!(
                "Applied {} blocklist rule(s) to {}.\n",
                list.len(),
                target.display()
            ));
            Ok(0)
        }
        WebAction::Rollback { file } => {
            let target = file.unwrap_or(hosts_path);
            if !yata_core::util::is_root()
                && (!user_can_write(&target) || !user_can_write(&audit_path))
            {
                return reexec_current();
            }
            let existing = match fs::read_to_string(&target) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => {
                    return Err(format!(
                        "could not read hosts file {}: {e}",
                        target.display()
                    ))
                }
            };
            let empty = yata_core::web::WebBlocklist::new();
            let updated = yata_core::web::apply_hosts_blocklist(&existing, &empty);
            write_private_or_public(&target, &updated, 0o644)?;
            append_audit_line(
                &audit_path,
                &format!("web rollback hosts={}", target.display()),
            )?;
            write_stdout(&format!(
                "Removed managed blocklist entries from {}.\n",
                target.display()
            ));
            Ok(0)
        }
        WebAction::ScanDownload { path, json } => {
            let verdict = yata_core::web::scan_download(&path);
            if json {
                emit_json(serde_json::json!({
                    "path": verdict.path,
                    "safe": verdict.safe,
                    "verdict": verdict.verdict,
                    "hits": verdict.hits
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "Verdict: {}  Safe: {}",
                    verdict.verdict,
                    yesno(verdict.safe)
                );
                let _ = writeln!(out, "Path: {}", verdict.path);
                if verdict.hits.is_empty() {
                    let _ = writeln!(out, "No threats detected.");
                } else {
                    for hit in &verdict.hits {
                        let _ = writeln!(
                            out,
                            "  [{}] {} {}: {}",
                            hit.severity.label().to_ascii_lowercase(),
                            hit.rule,
                            hit.class.label(),
                            hit.note
                        );
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        WebAction::Hijacks { homes, json } => {
            let selected: Vec<PathBuf> = if homes.is_empty() {
                let mut found = Vec::new();
                if let Some(home) = std::env::var_os("HOME") {
                    if !home.is_empty() {
                        found.push(PathBuf::from(home));
                    }
                }
                if let Ok(entries) = fs::read_dir("/home") {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            found.push(path);
                        }
                    }
                }
                let mut seen = HashSet::new();
                found
                    .into_iter()
                    .filter(|p| seen.insert(p.clone()))
                    .collect()
            } else {
                let mut seen = HashSet::new();
                homes
                    .into_iter()
                    .filter(|p| seen.insert(p.clone()))
                    .collect()
            };
            let findings = yata_core::web::detect_hijacks(&selected);
            if json {
                emit_json(serde_json::json!(&findings))?;
            } else {
                let mut out = String::new();
                if findings.is_empty() {
                    let _ = writeln!(out, "No browser hijack indicators found.");
                } else {
                    for finding in &findings {
                        let _ = writeln!(
                            out,
                            "[{}] {} {}: current={:?} expected={:?}",
                            finding.severity,
                            finding.browser,
                            finding.setting,
                            finding.current,
                            finding.expected
                        );
                        if !finding.note.is_empty() {
                            let _ = writeln!(out, "  {}", finding.note);
                        }
                        if !finding.fix_hint.is_empty() {
                            let _ = writeln!(out, "  Fix: {}", finding.fix_hint);
                        }
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Ransomware recovery
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum CanaryAction {
    /// Create canary files in existing protected directories
    Create {
        #[arg(long)]
        json: bool,
    },
    /// Check canary files against the recorded manifest
    Check {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum RansomwareAction {
    /// Show ransomware protection policy, canaries and backups
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Configure protected directories and initialize the backup store
    Init {
        #[arg(long = "dir", value_name = "PATH")]
        dirs: Vec<String>,
    },
    /// Create or verify ransomware canary files
    Canaries {
        #[command(subcommand)]
        action: CanaryAction,
    },
    /// Back up files or directories (defaults to configured protected dirs)
    Backup {
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
        #[arg(long, default_value = "manual")]
        reason: String,
        #[arg(long)]
        json: bool,
    },
    /// List retained backup entries
    #[command(alias = "list")]
    Backups {
        #[arg(long)]
        json: bool,
    },
    /// Restore one backup by id
    Restore { id: String },
    /// Restore missing originals from the latest backups
    RestoreAll,
    /// Prune old backup entries
    Prune {
        #[arg(long)]
        max: Option<usize>,
    },
}

pub fn run_ransomware(action: RansomwareAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    let policy_path = ransomware_policy_path(&paths);
    let store_path = ransomware_store_path(&paths);

    match action {
        RansomwareAction::Status { json } => {
            let policy = yata_core::ransomware::RansomwarePolicy::load(&policy_path)?;
            let store = yata_core::ransomware::RansomwareStore::new(store_path.clone());
            let canaries = store.check_canaries(&policy);
            let backups = store.list_backups().unwrap_or_default();
            if json {
                emit_json(serde_json::json!({
                    "policy_path": policy_path.display().to_string(),
                    "store_path": store_path.display().to_string(),
                    "policy": &policy,
                    "canaries": &canaries,
                    "backups": backups.len()
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Yata Guard ransomware protection");
                let _ = writeln!(out, "  Policy: {}", policy_path.display());
                let _ = writeln!(out, "  Store: {}", store_path.display());
                let dirs = policy.expand_dirs();
                if dirs.is_empty() {
                    let _ = writeln!(out, "  Protected dirs: (none)");
                } else {
                    let _ = writeln!(
                        out,
                        "  Protected dirs: {}",
                        dirs.iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                let _ = writeln!(
                    out,
                    "  Canaries: {} checked, {} missing, {} modified ({})",
                    canaries.checked,
                    canaries.missing.len(),
                    canaries.modified.len(),
                    if canaries.ok {
                        "ok"
                    } else {
                        "attention needed"
                    }
                );
                let _ = writeln!(out, "  Backups retained: {}", backups.len());
                write_stdout(&out);
            }
            Ok(0)
        }
        RansomwareAction::Init { dirs } => {
            if let Some(result) = elevate_if_needed(&[policy_path.clone(), store_path.clone()]) {
                return result;
            }
            let mut policy = if policy_path.exists() {
                yata_core::ransomware::RansomwarePolicy::load(&policy_path)?
            } else {
                yata_core::ransomware::RansomwarePolicy::default()
            };
            if !dirs.is_empty() {
                policy.protected_dirs = dirs;
            }
            policy.save(&policy_path)?;
            let store = yata_core::ransomware::RansomwareStore::new(store_path.clone());
            store.ensure_dir()?;
            write_stdout(&format!(
                "Saved ransomware policy to {} ({} protected dir(s)).\nStore: {}\n",
                policy_path.display(),
                policy.protected_dirs.len(),
                store_path.display()
            ));
            Ok(0)
        }
        RansomwareAction::Canaries { action } => {
            let policy = yata_core::ransomware::RansomwarePolicy::load(&policy_path)?;
            let store = yata_core::ransomware::RansomwareStore::new(store_path.clone());
            match action {
                CanaryAction::Create { json } => {
                    let mut targets = vec![store_path.clone()];
                    for dir in policy.expand_dirs() {
                        if dir.exists() {
                            targets.push(dir);
                        }
                    }
                    if let Some(result) = elevate_if_needed(&targets) {
                        return result;
                    }
                    let created = store.create_canaries(&policy)?;
                    if json {
                        emit_json(serde_json::json!({
                            "count": created.len(),
                            "canaries": &created
                        }))?;
                    } else {
                        let mut out = String::new();
                        if created.is_empty() {
                            let _ = writeln!(
                                out,
                                "No canary files created (no existing protected directories)."
                            );
                        } else {
                            for canary in &created {
                                let _ = writeln!(
                                    out,
                                    "{}  checksum={}  created={}",
                                    canary.path, canary.checksum, canary.created_at
                                );
                            }
                        }
                        write_stdout(&out);
                    }
                    Ok(0)
                }
                CanaryAction::Check { json } => {
                    let status = store.check_canaries(&policy);
                    if json {
                        emit_json(serde_json::json!(status))?;
                    } else {
                        let mut out = String::new();
                        let _ = writeln!(
                            out,
                            "Canary check: {} ({} checked, {} missing, {} modified)",
                            if status.ok { "ok" } else { "attention needed" },
                            status.checked,
                            status.missing.len(),
                            status.modified.len()
                        );
                        for path in &status.missing {
                            let _ = writeln!(out, "  missing: {path}");
                        }
                        for path in &status.modified {
                            let _ = writeln!(out, "  modified: {path}");
                        }
                        write_stdout(&out);
                    }
                    Ok(0)
                }
            }
        }
        RansomwareAction::Backup {
            paths: requested_paths,
            reason,
            json,
        } => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&store_path)) {
                return result;
            }
            let policy = yata_core::ransomware::RansomwarePolicy::load(&policy_path)?;
            let store = yata_core::ransomware::RansomwareStore::new(store_path);
            store.ensure_dir()?;
            let selected: Vec<PathBuf> = if requested_paths.is_empty() {
                policy
                    .expand_dirs()
                    .into_iter()
                    .filter(|path| path.is_dir())
                    .collect()
            } else {
                requested_paths
            };
            let mut created: Vec<yata_core::ransomware::BackupEntry> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for path in selected {
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(e) => {
                        errors.push(format!("{}: {e}", path.display()));
                        continue;
                    }
                };
                if meta.file_type().is_dir() {
                    match store.backup_tree(std::slice::from_ref(&path), &policy, &reason) {
                        Ok(mut entries) => created.append(&mut entries),
                        Err(e) => errors.push(e),
                    }
                } else {
                    match store.backup_file(
                        &path,
                        &reason,
                        policy.max_backup_bytes_per_file,
                        policy.max_backup_files,
                    ) {
                        Ok(entry) => created.push(entry),
                        Err(e) => errors.push(e),
                    }
                }
            }
            store.record_audit(&format!(
                "manual backup: {} file(s) backed up, {} error(s)",
                created.len(),
                errors.len()
            ));
            if json {
                emit_json(serde_json::json!({
                    "entries": &created,
                    "errors": &errors
                }))?;
            } else {
                let mut out = String::new();
                if created.is_empty() && errors.is_empty() {
                    let _ = writeln!(out, "No files were backed up.");
                }
                for entry in &created {
                    let _ = writeln!(
                        out,
                        "Backed up {} -> {} (id={}, {} bytes)",
                        entry.original_path, entry.backup_path, entry.id, entry.size
                    );
                }
                write_stdout(&out);
                for error in &errors {
                    eprintln!("backup error: {error}");
                }
            }
            Ok(0)
        }
        RansomwareAction::Backups { json } => {
            let store = yata_core::ransomware::RansomwareStore::new(store_path);
            let entries = store.list_backups()?;
            if json {
                emit_json(serde_json::json!(&entries))?;
            } else {
                let mut out = String::new();
                if entries.is_empty() {
                    let _ = writeln!(out, "No ransomware backups stored.");
                } else {
                    for entry in &entries {
                        let _ = writeln!(
                            out,
                            "{}  {}  {} bytes  {}  reason={}",
                            entry.id,
                            entry.original_path,
                            entry.size,
                            entry.created_at,
                            entry.reason
                        );
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        RansomwareAction::Restore { id } => {
            let store = yata_core::ransomware::RansomwareStore::new(store_path.clone());
            let target = store
                .list_backups()
                .unwrap_or_default()
                .into_iter()
                .find(|entry| entry.id == id)
                .map(|entry| PathBuf::from(entry.original_path.as_str()));
            let mut targets = vec![store_path];
            if let Some(path) = target {
                targets.push(path);
            }
            if let Some(result) = elevate_if_needed(&targets) {
                return result;
            }
            let restored = store.restore_backup(&id)?;
            write_stdout(&format!("Restored {restored} from backup {id}.\n"));
            Ok(0)
        }
        RansomwareAction::RestoreAll => {
            let store = yata_core::ransomware::RansomwareStore::new(store_path.clone());
            let entries = store.list_backups()?;
            let mut targets = vec![store_path];
            for entry in &entries {
                if fs::symlink_metadata(&entry.original_path).is_err() {
                    targets.push(PathBuf::from(entry.original_path.as_str()));
                }
            }
            if let Some(result) = elevate_if_needed(&targets) {
                return result;
            }
            let restored = store.restore_all_missing()?;
            write_stdout(&format!(
                "Restored {restored} missing file(s) from backup store.\n"
            ));
            Ok(0)
        }
        RansomwareAction::Prune { max } => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&store_path)) {
                return result;
            }
            let policy = yata_core::ransomware::RansomwarePolicy::load(&policy_path)?;
            let limit = max.unwrap_or(policy.max_backup_files);
            let store = yata_core::ransomware::RansomwareStore::new(store_path);
            let removed = store.prune(limit)?;
            store.record_audit(&format!(
                "pruned backups to at most {limit}: removed {removed}"
            ));
            write_stdout(&format!(
                "Pruned {removed} backup(s); retaining at most {limit}.\n"
            ));
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// File integrity monitoring
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum FimAction {
    /// Show FIM configuration, baseline and store status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Configure FIM roots and exclusions
    Init {
        #[arg(long = "root", value_name = "PATH", required = true)]
        roots: Vec<String>,
        #[arg(long = "exclude-dir", value_name = "NAME")]
        exclude_dirs: Vec<String>,
        #[arg(long)]
        max_files: Option<usize>,
        #[arg(long)]
        max_file_bytes: Option<u64>,
    },
    /// Capture and save the FIM baseline
    Baseline,
    /// Compare current filesystem state with the saved baseline
    Scan {
        #[arg(long)]
        json: bool,
    },
    /// Show recent FIM audit log lines
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

pub fn run_fim(action: FimAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    let config_path = fim_config_path(&paths);
    let store_path = fim_store_path(&paths);

    match action {
        FimAction::Status { json } => {
            let config = yata_core::fim::FimConfig::load(&config_path)?;
            let store = yata_core::fim::FimStore::new(store_path.clone());
            let has_baseline = store.has_baseline();
            let baseline_info = if has_baseline {
                match store.load_baseline() {
                    Ok(baseline) => Some(serde_json::json!({
                        "created_at": baseline.created_at,
                        "roots": baseline.roots,
                        "entries": baseline.entries.len(),
                        "truncated": baseline.truncated
                    })),
                    Err(e) => Some(serde_json::json!({"error": e})),
                }
            } else {
                None
            };
            if json {
                emit_json(serde_json::json!({
                    "config_path": config_path.display().to_string(),
                    "store_path": store_path.display().to_string(),
                    "baseline_path": store.baseline_path().display().to_string(),
                    "audit_path": store.audit_path().display().to_string(),
                    "has_baseline": has_baseline,
                    "roots": &config.roots,
                    "exclude_dirs": &config.exclude_dirs,
                    "baseline": baseline_info
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Yata Guard file integrity monitoring");
                let _ = writeln!(out, "  Config: {}", config_path.display());
                let _ = writeln!(out, "  Store: {}", store_path.display());
                if config.roots.is_empty() {
                    let _ = writeln!(out, "  Roots: (none)");
                } else {
                    let _ = writeln!(out, "  Roots: {}", config.roots.join(", "));
                }
                let _ = writeln!(
                    out,
                    "  Exclude dirs: {}",
                    if config.exclude_dirs.is_empty() {
                        "(none)".to_string()
                    } else {
                        config.exclude_dirs.join(", ")
                    }
                );
                let _ = writeln!(out, "  Baseline saved: {}", yesno(has_baseline));
                if let Some(info) = &baseline_info {
                    if let Some(entries) = info.get("entries").and_then(|v| v.as_u64()) {
                        let _ = writeln!(out, "  Baseline files: {entries}");
                    }
                    if let Some(created) = info.get("created_at").and_then(|v| v.as_str()) {
                        let _ = writeln!(out, "  Baseline created: {created}");
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        FimAction::Init {
            roots,
            exclude_dirs,
            max_files,
            max_file_bytes,
        } => {
            if let Some(result) = elevate_if_needed(&[config_path.clone(), store_path.clone()]) {
                return result;
            }
            let mut config = if config_path.exists() {
                yata_core::fim::FimConfig::load(&config_path)?
            } else {
                yata_core::fim::FimConfig::default()
            };
            config.roots = roots;
            if !exclude_dirs.is_empty() {
                config.exclude_dirs = exclude_dirs;
            }
            if let Some(value) = max_files {
                config.max_files = value;
            }
            if let Some(value) = max_file_bytes {
                config.max_file_bytes = value;
            }
            config.save(&config_path)?;
            let store = yata_core::fim::FimStore::new(store_path.clone());
            store
                .ensure_dir()
                .map_err(|e| format!("could not create FIM store {}: {e}", store_path.display()))?;
            write_stdout(&format!(
                "Saved FIM configuration to {} ({} root(s)).\nStore: {}\n",
                config_path.display(),
                config.roots.len(),
                store_path.display()
            ));
            Ok(0)
        }
        FimAction::Baseline => {
            let config = yata_core::fim::FimConfig::load(&config_path)?;
            if config.roots.is_empty() {
                return Err(format!(
                    "no FIM roots configured in {}; run `yata-cli fim init --root PATH` first",
                    config_path.display()
                ));
            }
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&store_path)) {
                return result;
            }
            let store = yata_core::fim::FimStore::new(store_path);
            let baseline = yata_core::fim::FimStore::capture(&config)?;
            let saved_path = store.save_baseline(&baseline)?;
            write_stdout(&format!(
                "Saved FIM baseline to {} ({} file(s){}).\n",
                saved_path,
                baseline.entries.len(),
                if baseline.truncated {
                    ", truncated"
                } else {
                    ""
                }
            ));
            Ok(0)
        }
        FimAction::Scan { json } => {
            let config = yata_core::fim::FimConfig::load(&config_path)?;
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&store_path)) {
                return result;
            }
            let store = yata_core::fim::FimStore::new(store_path);
            let diff = store.scan(&config)?;
            if json {
                emit_json(serde_json::json!(diff))?;
            } else {
                let mut out = String::new();
                if diff.is_empty() {
                    let _ = writeln!(out, "No filesystem changes detected.");
                } else {
                    let _ = writeln!(
                        out,
                        "Detected {} change(s): {} added, {} modified, {} removed",
                        diff.total(),
                        diff.added.len(),
                        diff.modified.len(),
                        diff.removed.len()
                    );
                    for change in &diff.added {
                        let _ = writeln!(out, "  ADDED    {} ({})", change.path, change.detail);
                    }
                    for change in &diff.modified {
                        let _ = writeln!(out, "  MODIFIED {} ({})", change.path, change.detail);
                    }
                    for change in &diff.removed {
                        let _ = writeln!(out, "  REMOVED  {} ({})", change.path, change.detail);
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        FimAction::Audit { limit } => {
            let store = yata_core::fim::FimStore::new(store_path);
            let audit_path = store.audit_path();
            let bytes = match fs::read(&audit_path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    write_stdout(&format!(
                        "No FIM audit log found at {}.\n",
                        audit_path.display()
                    ));
                    return Ok(0);
                }
                Err(e) => {
                    return Err(format!(
                        "could not read FIM audit log {}: {e}",
                        audit_path.display()
                    ))
                }
            };
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                write_stdout("No FIM audit entries recorded.\n");
                return Ok(0);
            }
            let start = lines.len().saturating_sub(limit);
            let mut out = String::new();
            for line in &lines[start..] {
                let _ = writeln!(out, "{line}");
            }
            write_stdout(&out);
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Compliance mapping
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum ComplianceAction {
    /// Evaluate CIS-style controls from a saved report or a fresh scan
    Report {
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value = "text")]
        format: String,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}

fn load_scan_report_for_compliance(path: &Path) -> Result<yata_core::ScanReport, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("could not read scan report {}: {e}", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("could not parse scan report {}: {e}", path.display()))?;

    let mut metas: HashMap<String, &'static yata_core::CheckMeta> = HashMap::new();
    for check in yata_core::all_checks() {
        let meta = check.meta();
        metas.insert(meta.id.to_string(), meta);
    }

    let mut checks = Vec::new();
    if let Some(array) = value.get("checks").and_then(|v| v.as_array()) {
        for item in array {
            let id = item
                .get("meta")
                .and_then(|meta| meta.get("id"))
                .and_then(|id| id.as_str())
                .or_else(|| item.get("id").and_then(|id| id.as_str()))
                .unwrap_or("");
            let Some(meta) = metas.get(id).copied() else {
                continue;
            };
            let status_name = item
                .get("outcome")
                .and_then(|outcome| outcome.get("status"))
                .and_then(|status| status.as_str())
                .unwrap_or("error")
                .to_ascii_lowercase();
            let status = match status_name.as_str() {
                "pass" => Status::Pass,
                "info" => Status::Info,
                "warning" => Status::Warning,
                "fail" => Status::Fail,
                "skipped" => Status::Skipped,
                _ => Status::Error,
            };
            let summary = item
                .get("outcome")
                .and_then(|outcome| outcome.get("summary"))
                .and_then(|summary| summary.as_str())
                .unwrap_or("")
                .to_string();
            let duration_ms = item
                .get("duration_ms")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            checks.push(CheckReport {
                meta,
                outcome: CheckOutcome {
                    status,
                    summary,
                    details: Vec::new(),
                    remediation: None,
                },
                duration_ms,
            });
        }
    }

    let mut host = yata_core::HostInfo::detect();
    if let Some(hostname) = value
        .get("host")
        .and_then(|host| host.get("hostname"))
        .and_then(|hostname| hostname.as_str())
    {
        host.hostname = hostname.to_string();
    }
    let generated_at = match value.get("generated_at").and_then(|v| v.as_str()) {
        Some(text) if !text.is_empty() => text.to_string(),
        _ => yata_core::util::now_iso(),
    };
    let summary = Summary {
        score: 0,
        grade: Grade::None,
        verdict: "imported report",
        counts: Counts::default(),
        categories: Vec::new(),
        scored_checks: 0,
        duration_ms: 0,
        elevated: false,
    };
    Ok(yata_core::ScanReport {
        tool: "yata-cli",
        version: yata_core::VERSION,
        generated_at,
        host,
        summary,
        checks,
    })
}

pub fn run_compliance(action: ComplianceAction) -> Result<i32, String> {
    match action {
        ComplianceAction::Report {
            input,
            format,
            output,
        } => {
            let is_json = match format.trim().to_ascii_lowercase().as_str() {
                "text" => false,
                "json" => true,
                other => {
                    return Err(format!(
                        "unsupported compliance format `{other}`; choose text or json"
                    ))
                }
            };
            let scan_report = match input {
                Some(path) => load_scan_report_for_compliance(&path)?,
                None => {
                    let checks = yata_core::all_checks();
                    let ctx = yata_core::ScanContext::new(
                        Duration::from_secs(5),
                        Duration::from_secs(120),
                    );
                    yata_core::run_scan(&checks, &ctx, None)
                }
            };
            let report = yata_core::compliance::evaluate(&scan_report);
            if let Some(path) = output {
                report.export_to_file(&path, is_json)?;
                write_stdout(&format!(
                    "Compliance report written to {}.\n",
                    path.display()
                ));
            } else {
                let mut text = if is_json {
                    report.to_json_pretty()
                } else {
                    report.to_text()
                };
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                write_stdout(&text);
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Signed reputation feeds and updates
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum FeedAction {
    /// Verify a signed reputation feed pack
    Verify {
        #[arg(value_name = "PACK_DIR")]
        dir_pos: Option<PathBuf>,
        #[arg(long = "pack", alias = "dir")]
        pack_opt: Option<PathBuf>,
        #[arg(long = "key", alias = "trusted-key")]
        key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify and apply a signed reputation feed pack
    Apply {
        #[arg(value_name = "PACK_DIR")]
        dir_pos: Option<PathBuf>,
        #[arg(long = "pack", alias = "dir")]
        pack_opt: Option<PathBuf>,
        #[arg(long = "key", alias = "trusted-key")]
        key: Option<PathBuf>,
    },
    /// Show the currently applied reputation feed
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Look up an indicator in the applied reputation state
    Check {
        indicator: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Create a signed reputation feed pack from a feed JSON file
    PackCreate {
        #[arg(value_name = "PATH")]
        pos1: Option<PathBuf>,
        #[arg(value_name = "PATH")]
        pos2: Option<PathBuf>,
        #[arg(long = "input", alias = "feed")]
        input: Option<PathBuf>,
        #[arg(long = "out", alias = "dir")]
        out: Option<PathBuf>,
    },
}

fn resolve_pack_create_paths(
    mut input: Option<PathBuf>,
    mut out: Option<PathBuf>,
    pos1: Option<PathBuf>,
    pos2: Option<PathBuf>,
) -> Result<(PathBuf, PathBuf), String> {
    let mut positions: Vec<PathBuf> = Vec::new();
    if let Some(path) = pos1 {
        positions.push(path);
    }
    if let Some(path) = pos2 {
        positions.push(path);
    }
    match positions.len() {
        0 => {}
        1 => {
            let path = positions.remove(0);
            if input.is_none() && out.is_none() {
                if path.is_file() || path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                    input = Some(path);
                } else {
                    out = Some(path);
                }
            } else if input.is_none() {
                input = Some(path);
            } else if out.is_none() {
                out = Some(path);
            }
        }
        _ => {
            let first = positions.remove(0);
            let second = positions.remove(0);
            if input.is_none() && out.is_none() {
                if first.is_file() || first.extension().and_then(|ext| ext.to_str()) == Some("json")
                {
                    input = Some(first);
                    out = Some(second);
                } else {
                    out = Some(first);
                    input = Some(second);
                }
            } else {
                if input.is_none() {
                    input = Some(first);
                }
                if out.is_none() {
                    out = Some(second);
                }
            }
        }
    }
    let input_path = input.ok_or_else(|| {
        "feed pack-create requires an input feed JSON file (--input FILE)".to_string()
    })?;
    let out_dir =
        out.ok_or_else(|| "feed pack-create requires an output directory (--out DIR)".to_string())?;
    Ok((input_path, out_dir))
}

fn guess_indicator_kind(indicator: &str) -> String {
    let trimmed = indicator.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        "sha256".to_string()
    } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
        "ip".to_string()
    } else if trimmed.contains("://") {
        "url".to_string()
    } else {
        "domain".to_string()
    }
}

pub fn run_feed(action: FeedAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();

    match action {
        FeedAction::Verify {
            dir_pos,
            pack_opt,
            key,
            json,
        } => {
            let pack = pack_opt
                .or(dir_pos)
                .unwrap_or_else(|| default_feed_pack(&paths));
            let key_path = key.unwrap_or_else(|| default_trusted_feed_key(&paths));
            let trusted = yata_core::feed::load_trusted_key(&key_path)?;
            let rep_feed = yata_core::feed::load_feed_pack(&pack, &trusted)?;
            if json {
                emit_json(serde_json::json!({
                    "pack": pack.display().to_string(),
                    "trusted_key": key_path.display().to_string(),
                    "id": &rep_feed.id,
                    "version": &rep_feed.version,
                    "entries": rep_feed.entries.len(),
                    "active_entries": rep_feed.active_len()
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Feed pack verified: {}", pack.display());
                let _ = writeln!(out, "  Trusted key: {}", key_path.display());
                let _ = writeln!(out, "  Feed: {} version {}", rep_feed.id, rep_feed.version);
                let _ = writeln!(
                    out,
                    "  Entries: {} ({} active)",
                    rep_feed.entries.len(),
                    rep_feed.active_len()
                );
                write_stdout(&out);
            }
            Ok(0)
        }
        FeedAction::Apply {
            dir_pos,
            pack_opt,
            key,
        } => {
            let pack = pack_opt
                .or(dir_pos)
                .unwrap_or_else(|| default_feed_pack(&paths));
            let key_path = key.unwrap_or_else(|| default_trusted_feed_key(&paths));
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&paths.state_dir)) {
                return result;
            }
            let count = yata_core::feed::apply_feed_pack(&pack, &key_path, &paths.state_dir)?;
            write_stdout(&format!(
                "Applied reputation feed from {} ({} entries) to {}.\n",
                pack.display(),
                count,
                paths.state_dir.display()
            ));
            Ok(0)
        }
        FeedAction::Status { json } => {
            let applied = yata_core::feed::load_applied_reputation(&paths.state_dir);
            if json {
                if let Some(rep_feed) = &applied {
                    emit_json(serde_json::json!({
                        "applied": true,
                        "state_dir": paths.state_dir.display().to_string(),
                        "active_entries": rep_feed.active_len(),
                        "feed": rep_feed
                    }))?;
                } else {
                    emit_json(serde_json::json!({
                        "applied": false,
                        "state_dir": paths.state_dir.display().to_string()
                    }))?;
                }
            } else if let Some(rep_feed) = &applied {
                let mut out = String::new();
                let _ = writeln!(out, "Applied reputation feed: {}", rep_feed.id);
                let _ = writeln!(out, "  Version: {}", rep_feed.version);
                let _ = writeln!(
                    out,
                    "  Entries: {} ({} active)",
                    rep_feed.entries.len(),
                    rep_feed.active_len()
                );
                let _ = writeln!(out, "  State dir: {}", paths.state_dir.display());
                write_stdout(&out);
            } else {
                write_stdout(&format!(
                    "No reputation feed applied in {}.\n",
                    paths.state_dir.display()
                ));
            }
            Ok(0)
        }
        FeedAction::Check {
            indicator,
            kind,
            json,
        } => {
            let kind = match kind {
                Some(value) if !value.trim().is_empty() => value.trim().to_string(),
                _ => guess_indicator_kind(&indicator),
            };
            let entry = yata_core::feed::check_indicator(&paths.state_dir, &indicator, &kind);
            let found = entry.is_some();
            if json {
                emit_json(serde_json::json!({
                    "indicator": &indicator,
                    "kind": &kind,
                    "found": found,
                    "entry": entry
                }))?;
            } else if let Some(entry) = entry {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{} {}: {} (confidence {}, category {})",
                    entry.kind, entry.indicator, entry.verdict, entry.confidence, entry.category
                );
                if !entry.note.is_empty() {
                    let _ = writeln!(out, "  Note: {}", entry.note);
                }
                if let Some(expires) = &entry.expires_at {
                    let _ = writeln!(out, "  Expires: {expires}");
                }
                write_stdout(&out);
            } else {
                write_stdout(&format!(
                    "No reputation entry for {indicator} (kind {kind}).\n"
                ));
            }
            Ok(0)
        }
        FeedAction::PackCreate {
            pos1,
            pos2,
            input,
            out,
        } => {
            let (input_path, out_dir) = resolve_pack_create_paths(input, out, pos1, pos2)?;
            let text = fs::read_to_string(&input_path)
                .map_err(|e| format!("could not read feed JSON {}: {e}", input_path.display()))?;
            let rep_feed: yata_core::feed::ReputationFeed = serde_json::from_str(&text)
                .map_err(|e| format!("invalid reputation feed JSON: {e}"))?;
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&out_dir)) {
                return result;
            }
            let public_key = yata_core::feed::write_feed_pack(&out_dir, &rep_feed, None)?;
            let mut output = String::new();
            let _ = writeln!(output, "Created signed feed pack in {}", out_dir.display());
            let _ = writeln!(
                output,
                "  feed.json: {}",
                out_dir.join("feed.json").display()
            );
            let _ = writeln!(output, "  key.pub:   {}", out_dir.join("key.pub").display());
            let _ = writeln!(
                output,
                "  feed.sig:  {}",
                out_dir.join("feed.sig").display()
            );
            let _ = writeln!(output, "Public key (hex): {}", hex_string(&public_key));
            write_stdout(&output);
            Ok(0)
        }
    }
}

#[derive(Subcommand)]
pub enum UpdatesAction {
    /// Verify a signed update pack against a trusted public key
    Verify {
        #[arg(value_name = "PACK_DIR")]
        dir_pos: Option<PathBuf>,
        #[arg(long = "pack", alias = "dir")]
        pack_opt: Option<PathBuf>,
        #[arg(long = "key", alias = "trusted-key")]
        key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

pub fn run_updates(action: UpdatesAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    match action {
        UpdatesAction::Verify {
            dir_pos,
            pack_opt,
            key,
            json,
        } => {
            let pack = pack_opt
                .or(dir_pos)
                .unwrap_or_else(|| default_update_pack(&paths));
            let key_path = key.unwrap_or_else(|| default_trusted_update_key(&paths));
            let trusted = yata_core::feed::load_trusted_key(&key_path)?;
            let manifest = yata_core::feed::verify_update_pack_trusted(&pack, &trusted)?;
            if json {
                emit_json(serde_json::json!({
                    "pack": pack.display().to_string(),
                    "trusted_key": key_path.display().to_string(),
                    "manifest": &manifest
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Update pack verified: {}", pack.display());
                let _ = writeln!(out, "  Trusted key: {}", key_path.display());
                let _ = writeln!(
                    out,
                    "  Manifest: {} version {}",
                    manifest.id, manifest.version
                );
                let _ = writeln!(out, "  Entries: {}", manifest.entries.len());
                for entry in &manifest.entries {
                    let _ = writeln!(
                        out,
                        "    {}  {} bytes  sha256={}",
                        entry.path, entry.size, entry.sha256
                    );
                }
                write_stdout(&out);
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Sample staging and submission
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum SamplesAction {
    /// Copy a sample into the private staging directory
    Stage {
        path: PathBuf,
        #[arg(long, default_value_t = 16777216)]
        max_bytes: u64,
        #[arg(long)]
        json: bool,
    },
    /// List staged samples
    List {
        #[arg(long)]
        json: bool,
    },
    /// Delete one staged sample
    Delete { id: String },
    /// Upload a staged sample to an HTTPS endpoint (requires --confirm)
    Upload {
        id: String,
        #[arg(long, alias = "url")]
        endpoint: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        json: bool,
    },
}

pub fn run_samples(action: SamplesAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    let samples_dir = yata_core::feed::default_samples_dir();

    match action {
        SamplesAction::Stage {
            path,
            max_bytes,
            json,
        } => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&samples_dir)) {
                return result;
            }
            let staged = yata_core::feed::stage_sample(&path, &samples_dir, max_bytes)?;
            if json {
                emit_json(serde_json::json!(&staged))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Staged sample {}", staged.id);
                let _ = writeln!(out, "  SHA-256: {}", staged.sha256);
                let _ = writeln!(out, "  Size: {} bytes", staged.size);
                let _ = writeln!(out, "  Original: {}", staged.original_path);
                let _ = writeln!(out, "  Stored: {}", staged.stored_path);
                write_stdout(&out);
            }
            Ok(0)
        }
        SamplesAction::List { json } => {
            let samples = yata_core::feed::list_staged_samples(&samples_dir);
            if json {
                emit_json(serde_json::json!(&samples))?;
            } else {
                let mut out = String::new();
                if samples.is_empty() {
                    let _ = writeln!(out, "No staged samples in {}.", samples_dir.display());
                } else {
                    for sample in &samples {
                        let _ = writeln!(
                            out,
                            "{}  {} bytes  {}  {}",
                            sample.id, sample.size, sample.sha256, sample.original_path
                        );
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        SamplesAction::Delete { id } => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&samples_dir)) {
                return result;
            }
            let removed = yata_core::feed::delete_staged_sample(&samples_dir, &id)?;
            if removed {
                write_stdout(&format!("Deleted staged sample {id}.\n"));
            } else {
                write_stdout(&format!("Staged sample {id} was not found.\n"));
            }
            Ok(0)
        }
        SamplesAction::Upload {
            id,
            endpoint,
            token,
            confirm,
            json,
        } => {
            if !confirm {
                return Err("sample upload requires explicit confirmation (--confirm)".to_string());
            }
            if let Some(result) = elevate_if_needed(&[paths.state_dir.clone(), samples_dir.clone()])
            {
                return result;
            }
            let samples = yata_core::feed::list_staged_samples(&samples_dir);
            let Some(staged) = samples.into_iter().find(|sample| sample.id == id) else {
                return Err(format!("staged sample not found: {id}"));
            };
            let outcome =
                yata_core::feed::upload_sample(&staged, &endpoint, token.as_deref(), true);
            let audit_result = match &outcome {
                Ok(_) => "ok".to_string(),
                Err(error) => format!("error: {error}"),
            };
            yata_core::feed::record_submission_audit(
                &paths.state_dir,
                &staged,
                &endpoint,
                &audit_result,
            );
            match outcome {
                Ok(body) => {
                    if json {
                        emit_json(serde_json::json!({
                            "ok": true,
                            "sample_id": &staged.id,
                            "sha256": &staged.sha256,
                            "endpoint": &endpoint,
                            "response": &body
                        }))?;
                    } else {
                        let mut out = String::new();
                        let _ = writeln!(out, "Uploaded sample {} to {}.", staged.id, endpoint);
                        if !body.trim().is_empty() {
                            let _ = writeln!(out, "Response: {}", body.trim());
                        }
                        write_stdout(&out);
                    }
                    Ok(0)
                }
                Err(error) => Err(error),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Scheduled automation configuration
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum ScheduleAction {
    /// Show schedule configuration and task due status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Enable scheduled automation
    Enable,
    /// Disable scheduled automation
    Disable,
    /// Add or update a scheduled task
    Set {
        id: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        interval_secs: u64,
        #[arg(long)]
        disabled: bool,
    },
    /// Remove a scheduled task
    Remove { id: String },
}

pub fn run_schedule(action: ScheduleAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    let path = yata_core::schedule::default_schedule_path();

    match action {
        ScheduleAction::Status { json } => {
            let config = yata_core::schedule::load_schedule(&path);
            let state = yata_core::schedule::load_schedule_state(&paths.state_dir);
            if json {
                let tasks: Vec<serde_json::Value> = config
                    .tasks
                    .iter()
                    .map(|task| {
                        let last_run = state.last_runs.get(&task.id).copied();
                        serde_json::json!({
                            "id": &task.id,
                            "kind": task.kind,
                            "interval_secs": task.interval_secs,
                            "enabled": task.enabled,
                            "last_run": last_run,
                            "description": yata_core::schedule::describe_task(task, last_run)
                        })
                    })
                    .collect();
                emit_json(serde_json::json!({
                    "path": path.display().to_string(),
                    "enabled": config.enabled,
                    "tasks": tasks,
                    "last_runs": &state.last_runs
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "Scheduled automation: {}",
                    if config.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
                let _ = writeln!(out, "Config: {}", path.display());
                if config.tasks.is_empty() {
                    let _ = writeln!(out, "No scheduled tasks configured.");
                } else {
                    for task in &config.tasks {
                        let last_run = state.last_runs.get(&task.id).copied();
                        let _ = writeln!(
                            out,
                            "  {}",
                            yata_core::schedule::describe_task(task, last_run)
                        );
                    }
                }
                write_stdout(&out);
            }
            Ok(0)
        }
        ScheduleAction::Enable => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&path)) {
                return result;
            }
            let mut config = yata_core::schedule::load_schedule(&path);
            yata_core::schedule::set_enabled(&mut config, true);
            yata_core::schedule::save_schedule(&path, &config)?;
            write_stdout(&format!(
                "Scheduled automation enabled ({} task(s)).\n",
                config.tasks.len()
            ));
            Ok(0)
        }
        ScheduleAction::Disable => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&path)) {
                return result;
            }
            let mut config = yata_core::schedule::load_schedule(&path);
            yata_core::schedule::set_enabled(&mut config, false);
            yata_core::schedule::save_schedule(&path, &config)?;
            write_stdout("Scheduled automation disabled.\n");
            Ok(0)
        }
        ScheduleAction::Set {
            id,
            kind,
            interval_secs,
            disabled,
        } => {
            let parsed_kind = yata_core::schedule::ScheduleKind::parse(&kind)?;
            let task = yata_core::schedule::ScheduleTask {
                id: id.clone(),
                kind: parsed_kind,
                interval_secs,
                enabled: !disabled,
            };
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&path)) {
                return result;
            }
            let mut config = yata_core::schedule::load_schedule(&path);
            yata_core::schedule::add_or_update_task(&mut config, task)?;
            yata_core::schedule::save_schedule(&path, &config)?;
            write_stdout(&format!(
                "Saved schedule task '{id}' ({} every {}s, {}).\n",
                parsed_kind,
                interval_secs,
                if disabled { "disabled" } else { "enabled" }
            ));
            Ok(0)
        }
        ScheduleAction::Remove { id } => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&path)) {
                return result;
            }
            let mut config = yata_core::schedule::load_schedule(&path);
            if yata_core::schedule::remove_task(&mut config, &id) {
                yata_core::schedule::save_schedule(&path, &config)?;
                write_stdout(&format!("Removed schedule task '{id}'.\n"));
            } else {
                write_stdout(&format!("Schedule task '{id}' was not found.\n"));
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// SIEM event export
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum ExportAction {
    /// Export protection events as json, jsonl, csv or cef
    Events {
        #[arg(long, default_value = "jsonl")]
        format: String,
        #[arg(long, default_value_t = 500)]
        limit: usize,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}

pub fn run_export(action: ExportAction) -> Result<i32, String> {
    match action {
        ExportAction::Events {
            format,
            limit,
            output,
        } => {
            let format = yata_core::api::parse_export_format(&format)?;
            let paths = ServicePaths::default_paths();
            let events =
                match yata_core::service::socket_request(&paths, &ServiceRequest::Events { limit })
                {
                    Ok(response) if response.ok => response.events,
                    _ => service::read_events(&paths.events_path(), limit),
                };
            let content = yata_core::api::export_events(&events, format);
            if let Some(path) = output {
                yata_core::api::write_export(&path, &content)?;
                write_stdout(&format!(
                    "Exported {} event(s) to {}.\n",
                    events.len(),
                    path.display()
                ));
            } else {
                let mut text = content;
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                write_stdout(&text);
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Local automation API configuration
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum ApiAction {
    /// Configure API bind address and token file
    Configure {
        #[arg(long)]
        bind: Option<String>,
        #[arg(long = "token-file")]
        token_file: Option<String>,
        #[arg(long)]
        enable: bool,
    },
    /// Show API configuration status (never prints the token)
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Enable the local automation API
    Enable,
    /// Disable the local automation API
    Disable,
    /// Create (if needed) and print the API bearer token
    Token,
}

pub fn run_api(action: ApiAction) -> Result<i32, String> {
    let config_path = yata_core::api::api_config_path();
    match action {
        ApiAction::Configure {
            bind,
            token_file,
            enable,
        } => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&config_path)) {
                return result;
            }
            let mut config = yata_core::api::load_api_config(&config_path);
            if let Some(bind) = bind {
                config.bind = bind;
            }
            if let Some(token_file) = token_file {
                config.token_file = token_file;
            }
            if enable {
                config.enabled = true;
            }
            yata_core::api::save_api_config(&config_path, &config)?;
            write_stdout(&format!(
                "Saved API configuration to {} (enabled={}, bind={}, token_file={}).\n",
                config_path.display(),
                config.enabled,
                config.bind,
                config.token_file
            ));
            Ok(0)
        }
        ApiAction::Status { json } => {
            let config = yata_core::api::load_api_config(&config_path);
            let token_exists = !config.token_file.trim().is_empty()
                && Path::new(config.token_file.as_str()).exists();
            if json {
                emit_json(serde_json::json!({
                    "config_path": config_path.display().to_string(),
                    "enabled": config.enabled,
                    "bind": &config.bind,
                    "token_file": &config.token_file,
                    "token_exists": token_exists
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Yata Guard local API");
                let _ = writeln!(out, "  Config: {}", config_path.display());
                let _ = writeln!(out, "  Enabled: {}", yesno(config.enabled));
                let _ = writeln!(out, "  Bind: {}", config.bind);
                let _ = writeln!(
                    out,
                    "  Token file: {} (exists: {})",
                    config.token_file,
                    yesno(token_exists)
                );
                write_stdout(&out);
            }
            Ok(0)
        }
        ApiAction::Enable => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&config_path)) {
                return result;
            }
            let mut config = yata_core::api::load_api_config(&config_path);
            config.enabled = true;
            yata_core::api::save_api_config(&config_path, &config)?;
            write_stdout(&format!("Local API enabled on {}.\n", config.bind));
            Ok(0)
        }
        ApiAction::Disable => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&config_path)) {
                return result;
            }
            let mut config = yata_core::api::load_api_config(&config_path);
            config.enabled = false;
            yata_core::api::save_api_config(&config_path, &config)?;
            write_stdout("Local API disabled.\n");
            Ok(0)
        }
        ApiAction::Token => {
            let config = yata_core::api::load_api_config(&config_path);
            if config.token_file.trim().is_empty() {
                return Err(
                    "api token_file is empty; run `yata-cli api configure --token-file PATH`"
                        .to_string(),
                );
            }
            let token_path = PathBuf::from(config.token_file.as_str());
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&token_path)) {
                return result;
            }
            let token = yata_core::api::load_or_create_token(&token_path)?;
            write_stdout(&format!("{token}\n"));
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Signed webhook configuration
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum WebhookAction {
    /// Show webhook configuration status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Configure and enable signed webhook delivery
    Configure {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long = "min-severity")]
        min_severity: Option<String>,
        #[arg(long = "kind")]
        kinds: Vec<String>,
    },
    /// Enable webhook delivery with the saved configuration
    Enable,
    /// Disable webhook delivery
    Disable,
}

pub fn run_webhook(action: WebhookAction) -> Result<i32, String> {
    let path = yata_core::api::webhook_config_path();
    match action {
        WebhookAction::Status { json } => {
            let config = yata_core::api::load_webhook_config(&path);
            let secret_configured = !config.secret.is_empty();
            if json {
                emit_json(serde_json::json!({
                    "config_path": path.display().to_string(),
                    "enabled": config.enabled,
                    "url": &config.url,
                    "min_severity": &config.min_severity,
                    "kinds": &config.kinds,
                    "secret_configured": secret_configured
                }))?;
            } else {
                let mut out = String::new();
                let _ = writeln!(out, "Yata Guard webhook");
                let _ = writeln!(out, "  Config: {}", path.display());
                let _ = writeln!(out, "  Enabled: {}", yesno(config.enabled));
                let url_display = if config.url.is_empty() {
                    "(not set)"
                } else {
                    config.url.as_str()
                };
                let _ = writeln!(out, "  URL: {url_display}");
                let _ = writeln!(
                    out,
                    "  Minimum severity: {}",
                    config.min_severity.as_deref().unwrap_or("(any)")
                );
                let _ = writeln!(
                    out,
                    "  Event kinds: {}",
                    if config.kinds.is_empty() {
                        "(all)".to_string()
                    } else {
                        config.kinds.join(", ")
                    }
                );
                let _ = writeln!(out, "  Secret configured: {}", yesno(secret_configured));
                write_stdout(&out);
            }
            Ok(0)
        }
        WebhookAction::Configure {
            url,
            secret,
            min_severity,
            kinds,
        } => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&path)) {
                return result;
            }
            let mut config = yata_core::api::load_webhook_config(&path);
            if let Some(url) = url {
                config.url = url;
            }
            if let Some(secret) = secret {
                config.secret = secret;
            }
            if let Some(min_severity) = min_severity {
                let trimmed = min_severity.trim().to_string();
                config.min_severity = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
            }
            if !kinds.is_empty() {
                config.kinds = kinds;
            }
            config.enabled = true;
            yata_core::api::save_webhook_config(&path, &config)?;
            let mut out = String::new();
            let _ = writeln!(out, "Webhook configured and enabled at {}.", path.display());
            let _ = writeln!(out, "  URL: {}", config.url);
            if let Some(min_severity) = &config.min_severity {
                let _ = writeln!(out, "  Minimum severity: {min_severity}");
            }
            if !config.kinds.is_empty() {
                let _ = writeln!(out, "  Event kinds: {}", config.kinds.join(", "));
            }
            let _ = writeln!(out, "  Secret: configured");
            write_stdout(&out);
            Ok(0)
        }
        WebhookAction::Enable => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&path)) {
                return result;
            }
            let mut config = yata_core::api::load_webhook_config(&path);
            config.enabled = true;
            yata_core::api::save_webhook_config(&path, &config)?;
            write_stdout("Webhook delivery enabled.\n");
            Ok(0)
        }
        WebhookAction::Disable => {
            if let Some(result) = elevate_if_needed(std::slice::from_ref(&path)) {
                return result;
            }
            let mut config = yata_core::api::load_webhook_config(&path);
            config.enabled = false;
            yata_core::api::save_webhook_config(&path, &config)?;
            write_stdout("Webhook delivery disabled.\n");
            Ok(0)
        }
    }
}
