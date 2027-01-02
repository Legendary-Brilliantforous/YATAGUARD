//! Native Linux firewall policy, nftables script generation and read-only
//! connection monitoring.
//!
//! Kernel rules are applied through the system `libnftables.so.1` loaded at
//! runtime with `dlopen`; no firewall CLI binaries and no build-time link are
//! required. When the library is missing the policy still validates and
//! serializes normally, and callers receive an explicit error instead of a
//! silent success.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::util::{now_iso, write_atomic};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Block,
    Allow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallDirection {
    Inbound,
    Outbound,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProtocol {
    Any,
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub action: FirewallAction,
    pub direction: FirewallDirection,
    pub target: String,
    pub protocol: FirewallProtocol,
    pub port: Option<u16>,
    pub app: Option<String>,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FirewallPolicy {
    pub enabled: bool,
    pub default_inbound_deny: bool,
    pub rules: Vec<FirewallRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub available: bool,
    pub applied: bool,
    pub enabled: bool,
    pub rule_count: usize,
    pub policy_path: String,
    pub message: String,
}

/// A connection parsed from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
    pub inode: u64,
    pub pid: Option<i32>,
    pub process: Option<String>,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn has_injection_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\'' | '"' | ';' | '{' | '}'))
}

fn has_whitespace(value: &str) -> bool {
    value.chars().any(char::is_whitespace)
}

fn is_valid_ipv4_cidr_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false)
}

fn is_valid_ipv6_cidr_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && prefix.parse::<u8>().map(|p| p <= 128).unwrap_or(false)
}

fn parse_cidr(target: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = target.split_once('/')?;
    if prefix.contains('/') {
        return None;
    }
    let ip = addr.parse::<IpAddr>().ok()?;
    match ip {
        IpAddr::V4(_) if is_valid_ipv4_cidr_prefix(prefix) => {
            Some((ip, prefix.parse::<u8>().ok()?))
        }
        IpAddr::V6(_) if is_valid_ipv6_cidr_prefix(prefix) => {
            Some((ip, prefix.parse::<u8>().ok()?))
        }
        _ => None,
    }
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_valid_target(target: &str) -> bool {
    if target.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((addr, _prefix)) = target.split_once('/') {
        return addr.parse::<IpAddr>().is_ok() && parse_cidr(target).is_some();
    }
    is_valid_hostname(target)
}

impl FirewallRule {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty() {
            return Err("firewall rule id must not be empty".into());
        }
        if self.target.is_empty() {
            return Err(format!(
                "firewall rule '{}': target must not be empty",
                self.id
            ));
        }
        if has_injection_chars(&self.id) || has_whitespace(&self.id) {
            return Err(format!(
                "firewall rule id contains invalid or injection characters: {:?}",
                self.id
            ));
        }
        if has_injection_chars(&self.target) || has_whitespace(&self.target) {
            return Err(format!(
                "firewall rule '{}': target contains invalid or injection characters",
                self.id
            ));
        }
        if !is_valid_target(&self.target) {
            return Err(format!(
                "firewall rule '{}': target '{}' must be an IP, CIDR or hostname",
                self.id, self.target
            ));
        }
        if self.port == Some(0) {
            return Err(format!(
                "firewall rule '{}': port must be greater than 0",
                self.id
            ));
        }
        if has_injection_chars(&self.note) {
            return Err(format!(
                "firewall rule '{}': note contains control or injection characters",
                self.id
            ));
        }
        if let Some(app) = &self.app {
            if !app.starts_with('/') {
                return Err(format!(
                    "firewall rule '{}': app must be an absolute path starting with '/'",
                    self.id
                ));
            }
            if app.len() < 2 {
                return Err(format!(
                    "firewall rule '{}': app path is incomplete",
                    self.id
                ));
            }
            if has_injection_chars(app) || has_whitespace(app) {
                return Err(format!(
                    "firewall rule '{}': app path contains control or injection characters",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

impl FirewallPolicy {
    pub fn upsert_rule(&mut self, rule: FirewallRule) {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
    }

    pub fn remove_rule(&mut self, id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        self.rules.len() != before
    }

    pub fn rules_for_app(&self, exe: &str) -> Vec<&FirewallRule> {
        let wanted_name = Path::new(exe).file_name();
        self.rules
            .iter()
            .filter(|rule| match &rule.app {
                Some(app) => {
                    app == exe
                        || (wanted_name.is_some() && Path::new(app).file_name() == wanted_name)
                }
                None => false,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

pub fn default_policy_path() -> PathBuf {
    match std::env::var("YATA_GUARD_FIREWALL_POLICY") {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => PathBuf::from("/etc/yata-guard/firewall.json"),
    }
}

pub fn load_policy(path: &Path) -> FirewallPolicy {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return FirewallPolicy::default(),
    };
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn save_policy(path: &Path, policy: &FirewallPolicy) -> Result<(), String> {
    for rule in &policy.rules {
        rule.validate()?;
    }
    let json = serde_json::to_string_pretty(policy)
        .map_err(|e| format!("failed to serialize firewall policy: {e}"))?;
    write_atomic(path, &json).map_err(|e| format!("failed to write firewall policy: {e}"))
}

// ---------------------------------------------------------------------------
// Target parsing and matching
// ---------------------------------------------------------------------------

fn prefix_matches_v4(net: Ipv4Addr, addr: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (u32::from(net) & mask) == (u32::from(addr) & mask)
}

fn prefix_matches_v6(net: Ipv6Addr, addr: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    (u128::from(net) & mask) == (u128::from(addr) & mask)
}

/// Match an IP literal or IPv4/IPv6 CIDR target against `ip`.
/// Hostname targets return `false`; callers resolve them separately.
pub fn target_matches(target: &str, ip: IpAddr) -> bool {
    if let Ok(literal) = target.parse::<IpAddr>() {
        return literal == ip;
    }
    if let Some((net, prefix)) = parse_cidr(target) {
        return match (net, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => prefix_matches_v4(net, addr, prefix),
            (IpAddr::V6(net), IpAddr::V6(addr)) => prefix_matches_v6(net, addr, prefix),
            _ => false,
        };
    }
    false
}

fn resolve_host(host: &str) -> Result<Vec<IpAddr>, String> {
    let addrs = (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve hostname target '{host}': {e}"))?;
    let unique: BTreeSet<IpAddr> = addrs.map(|sock| sock.ip()).collect();
    if unique.is_empty() {
        return Err(format!(
            "cannot resolve hostname target '{host}': no addresses"
        ));
    }
    Ok(unique.into_iter().collect())
}

// ---------------------------------------------------------------------------
// nftables script generation
// ---------------------------------------------------------------------------

fn nft_target_entries(target: &str) -> Result<Vec<(bool, String)>, String> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(vec![(ip.is_ipv6(), ip.to_string())]);
    }
    if let Some((ip, prefix)) = parse_cidr(target) {
        return Ok(vec![(ip.is_ipv6(), format!("{ip}/{prefix}"))]);
    }
    let resolved = resolve_host(target)?;
    Ok(resolved
        .into_iter()
        .map(|ip| (ip.is_ipv6(), ip.to_string()))
        .collect())
}

fn nft_proto_port_clause(protocol: FirewallProtocol, port: Option<u16>) -> String {
    match (protocol, port) {
        (FirewallProtocol::Any, None) => String::new(),
        (FirewallProtocol::Any, Some(p)) => format!(" th dport {p}"),
        (FirewallProtocol::Tcp, None) => " meta l4proto tcp".to_string(),
        (FirewallProtocol::Tcp, Some(p)) => format!(" tcp dport {p}"),
        (FirewallProtocol::Udp, None) => " meta l4proto udp".to_string(),
        (FirewallProtocol::Udp, Some(p)) => format!(" udp dport {p}"),
    }
}

fn nft_lines_for_rule(rule: &FirewallRule) -> Result<Vec<String>, String> {
    // App-scoped rules can only be enforced by a process-aware component; they
    // are deliberately not expanded into global nftables rules.
    if rule.app.is_some() {
        return Ok(Vec::new());
    }
    let targets = nft_target_entries(&rule.target)?;
    let proto = nft_proto_port_clause(rule.protocol, rule.port);
    let verdict = match rule.action {
        FirewallAction::Block => "drop",
        FirewallAction::Allow => "accept",
    };
    let directions: &[(&str, &str)] = match rule.direction {
        FirewallDirection::Inbound => &[("input", "saddr")],
        FirewallDirection::Outbound => &[("output", "daddr")],
        FirewallDirection::Both => &[("input", "saddr"), ("output", "daddr")],
    };
    let mut lines = Vec::new();
    for (chain, dir) in directions {
        for (is_v6, addr) in &targets {
            let family = if *is_v6 { "ip6" } else { "ip" };
            lines.push(format!(
                "add rule inet yata_guard {chain} {family} {dir} {addr}{proto} {verdict}"
            ));
        }
    }
    Ok(lines)
}

/// Generate a complete, reproducible nftables script for `policy`.
/// Block rules are emitted before allow rules, followed by conntrack and
/// loopback acceptance, so existing connections can still be blocked.
pub fn nft_script(policy: &FirewallPolicy) -> Result<String, String> {
    for rule in &policy.rules {
        rule.validate()?;
    }
    let mut lines = vec![
        "add table inet yata_guard".to_string(),
        "flush table inet yata_guard".to_string(),
        "add chain inet yata_guard input { type filter hook input priority 0; policy accept; }"
            .to_string(),
        "add chain inet yata_guard output { type filter hook output priority 0; policy accept; }"
            .to_string(),
    ];
    for action in [FirewallAction::Block, FirewallAction::Allow] {
        for rule in policy.rules.iter().filter(|r| r.action == action) {
            lines.extend(nft_lines_for_rule(rule)?);
        }
    }
    lines.push("add rule inet yata_guard input ct state established,related accept".to_string());
    lines.push("add rule inet yata_guard output ct state established,related accept".to_string());
    lines.push("add rule inet yata_guard input iifname \"lo\" accept".to_string());
    lines.push("add rule inet yata_guard output oifname \"lo\" accept".to_string());
    if policy.default_inbound_deny {
        lines.push("add rule inet yata_guard input drop".to_string());
    }
    let mut script = lines.join("\n");
    script.push('\n');
    Ok(script)
}

// ---------------------------------------------------------------------------
// Native libnftables binding via dlopen/dlsym
// ---------------------------------------------------------------------------

const NFT_LIBRARY: &str = "libnftables.so.1";

pub fn library_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let Ok(name) = CString::new(NFT_LIBRARY) else {
            return false;
        };
        unsafe {
            let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOW);
            if handle.is_null() {
                false
            } else {
                libc::dlclose(handle);
                true
            }
        }
    })
}

type CtxNewFn = unsafe extern "C" fn(u32) -> *mut c_void;
type CtxFreeFn = unsafe extern "C" fn(*mut c_void);
type BufferOutputFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type GetOutputBufferFn = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type RunCmdFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

struct NftLibrary {
    handle: *mut c_void,
    ctx_new: Option<CtxNewFn>,
    ctx_free: Option<CtxFreeFn>,
    buffer_output: Option<BufferOutputFn>,
    get_output_buffer: Option<GetOutputBufferFn>,
    run_cmd: Option<RunCmdFn>,
}

impl Drop for NftLibrary {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

impl NftLibrary {
    unsafe fn load() -> Result<Self, String> {
        let name = CString::new(NFT_LIBRARY).map_err(|_| "invalid library name".to_string())?;
        let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOW);
        if handle.is_null() {
            return Err(format!("{NFT_LIBRARY} is not available"));
        }
        macro_rules! load_symbol {
            ($symbol:literal, $ty:ty) => {{
                let sym_name = CString::new($symbol)
                    .map_err(|_| format!("invalid symbol name {}", $symbol))?;
                let ptr = libc::dlsym(handle, sym_name.as_ptr());
                if ptr.is_null() {
                    libc::dlclose(handle);
                    return Err(format!("{NFT_LIBRARY} is missing symbol {}", $symbol));
                }
                let func: Option<$ty> = Some(std::mem::transmute::<*mut libc::c_void, $ty>(ptr));
                func
            }};
        }
        let ctx_new = load_symbol!("nft_ctx_new", CtxNewFn);
        let ctx_free = load_symbol!("nft_ctx_free", CtxFreeFn);
        let buffer_output = load_symbol!("nft_ctx_buffer_output", BufferOutputFn);
        let get_output_buffer = load_symbol!("nft_ctx_get_output_buffer", GetOutputBufferFn);
        let run_cmd = load_symbol!("nft_run_cmd_from_buffer", RunCmdFn);
        Ok(Self {
            handle,
            ctx_new,
            ctx_free,
            buffer_output,
            get_output_buffer,
            run_cmd,
        })
    }

    fn run(&self, command: &str) -> Result<(c_int, String), String> {
        let ctx_new = self
            .ctx_new
            .ok_or_else(|| "nft_ctx_new symbol is missing".to_string())?;
        let ctx_free = self
            .ctx_free
            .ok_or_else(|| "nft_ctx_free symbol is missing".to_string())?;
        let buffer_output = self
            .buffer_output
            .ok_or_else(|| "nft_ctx_buffer_output symbol is missing".to_string())?;
        let get_output_buffer = self
            .get_output_buffer
            .ok_or_else(|| "nft_ctx_get_output_buffer symbol is missing".to_string())?;
        let run_cmd = self
            .run_cmd
            .ok_or_else(|| "nft_run_cmd_from_buffer symbol is missing".to_string())?;
        let c_command = CString::new(command)
            .map_err(|_| "nftables command contains a NUL byte".to_string())?;
        unsafe {
            let ctx = ctx_new(0);
            if ctx.is_null() {
                return Err("failed to allocate nftables context".into());
            }
            let _ = buffer_output(ctx);
            let rc = run_cmd(ctx, c_command.as_ptr());
            let out_ptr = get_output_buffer(ctx);
            let output = if out_ptr.is_null() {
                String::new()
            } else {
                CStr::from_ptr(out_ptr).to_string_lossy().into_owned()
            };
            ctx_free(ctx);
            Ok((rc, output))
        }
    }
}

fn validate_policy(policy: &FirewallPolicy) -> Result<(), String> {
    for rule in &policy.rules {
        rule.validate()?;
    }
    Ok(())
}

pub fn apply_policy(policy: &FirewallPolicy) -> Result<String, String> {
    validate_policy(policy)?;
    if !policy.enabled {
        return Ok("firewall disabled; no kernel rules applied".to_string());
    }
    let script = nft_script(policy)?;
    let lib =
        unsafe { NftLibrary::load().map_err(|e| format!("{e}; cannot apply firewall policy"))? };
    let (rc, output) = lib.run(&script)?;
    if rc == 0 {
        Ok("applied firewall policy to kernel via libnftables".to_string())
    } else {
        let detail = output.trim();
        if detail.is_empty() {
            Err(format!(
                "nftables failed to apply firewall policy (rc {rc})"
            ))
        } else {
            Err(format!(
                "nftables failed to apply firewall policy (rc {rc}): {detail}"
            ))
        }
    }
}

pub fn rollback_policy() -> Result<String, String> {
    let lib = unsafe {
        NftLibrary::load().map_err(|e| format!("{e}; cannot roll back firewall policy"))?
    };
    let (rc, output) = lib.run("delete table inet yata_guard\n")?;
    if rc == 0 {
        return Ok("removed firewall table inet yata_guard".to_string());
    }
    let lower = output.to_ascii_lowercase();
    if lower.contains("no such file or directory")
        || lower.contains("not found")
        || lower.contains("does not exist")
        || lower.contains("no such device")
    {
        Ok("firewall table inet yata_guard is already absent".to_string())
    } else {
        let detail = output.trim();
        if detail.is_empty() {
            Err(format!("failed to remove firewall table (rc {rc})"))
        } else {
            Err(format!(
                "failed to remove firewall table (rc {rc}): {detail}"
            ))
        }
    }
}

pub fn query_kernel_applied() -> bool {
    let Ok(lib) = (unsafe { NftLibrary::load() }) else {
        return false;
    };
    match lib.run("list table inet yata_guard\n") {
        Ok((rc, output)) => rc == 0 && output.contains("yata_guard"),
        Err(_) => false,
    }
}

pub fn firewall_status(path: &Path) -> FirewallStatus {
    let policy = load_policy(path);
    let available = library_available();
    let applied = available && policy.enabled && query_kernel_applied();
    let message = if !available {
        format!("{NFT_LIBRARY} is not available on this system")
    } else if !policy.enabled {
        "firewall policy is disabled".to_string()
    } else if applied {
        "kernel firewall rules are active".to_string()
    } else {
        "firewall policy is enabled but not applied to the kernel".to_string()
    };
    FirewallStatus {
        available,
        applied,
        enabled: policy.enabled,
        rule_count: policy.rules.len(),
        policy_path: path.display().to_string(),
        message,
    }
}

pub fn apply_and_record(path: &Path, audit_path: &Path) -> Result<String, String> {
    let policy = load_policy(path);
    let message = apply_policy(&policy)?;
    if let Some(parent) = audit_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create audit directory: {e}"))?;
        }
    }
    let clean_message = message.replace(['\n', '\r'], " ");
    let line = format!(
        "{} firewall apply enabled={} rules={} {}\n",
        now_iso(),
        policy.enabled,
        policy.rules.len(),
        clean_message
    );
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path)
        .map_err(|e| format!("failed to open firewall audit log: {e}"))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to append firewall audit log: {e}"))?;
    Ok(message)
}

// ---------------------------------------------------------------------------
// Connection monitoring (read-only /proc)
// ---------------------------------------------------------------------------

fn decode_proc_addr(hex_addr: &str) -> Option<IpAddr> {
    if hex_addr.len() == 8 {
        let word = u32::from_str_radix(hex_addr, 16).ok()?;
        let bytes = word.to_le_bytes();
        return Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        )));
    }
    if hex_addr.len() == 32 {
        let mut bytes = [0u8; 16];
        for (idx, chunk) in hex_addr.as_bytes().chunks(8).enumerate() {
            let text = std::str::from_utf8(chunk).ok()?;
            let word = u32::from_str_radix(text, 16).ok()?;
            let le = word.to_le_bytes();
            bytes[idx * 4..idx * 4 + 4].copy_from_slice(&le);
        }
        return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
    }
    None
}

fn decode_proc_endpoint(value: &str) -> Option<String> {
    let (addr_hex, port_hex) = value.split_once(':')?;
    let ip = decode_proc_addr(addr_hex)?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some(format!("{ip}:{port}"))
}

fn proc_state_name(code: &str) -> String {
    match code.to_ascii_uppercase().as_str() {
        "01" => "ESTABLISHED".to_string(),
        "02" => "SYN_SENT".to_string(),
        "03" => "SYN_RECV".to_string(),
        "04" => "FIN_WAIT1".to_string(),
        "05" => "FIN_WAIT2".to_string(),
        "06" => "TIME_WAIT".to_string(),
        "07" => "CLOSE".to_string(),
        "08" => "CLOSE_WAIT".to_string(),
        "09" => "LAST_ACK".to_string(),
        "0A" => "LISTEN".to_string(),
        "0B" => "CLOSING".to_string(),
        "0C" => "NEW_SYN_RECV".to_string(),
        other => format!("UNKNOWN({other})"),
    }
}

pub fn parse_proc_net_table(text: &str, protocol: &str) -> Vec<Connection> {
    let mut result = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        if fields[0].eq_ignore_ascii_case("sl") || fields[0] == "sl" {
            continue;
        }
        let Some(local_addr) = decode_proc_endpoint(fields[1]) else {
            continue;
        };
        let Some(remote_addr) = decode_proc_endpoint(fields[2]) else {
            continue;
        };
        let Some(state_code) = fields.get(3) else {
            continue;
        };
        let inode = fields
            .get(9)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        result.push(Connection {
            protocol: protocol.to_ascii_lowercase(),
            local_addr,
            remote_addr,
            state: proc_state_name(state_code),
            inode,
            pid: None,
            process: None,
        });
    }
    result
}

fn parse_socket_inode(link_target: &str) -> Option<u64> {
    link_target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

pub fn list_connections() -> Vec<Connection> {
    let mut connections = Vec::new();
    for (path, protocol) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp6"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp6"),
    ] {
        if let Ok(text) = fs::read_to_string(path) {
            connections.extend(parse_proc_net_table(&text, protocol));
        }
    }

    let wanted: HashSet<u64> = connections
        .iter()
        .map(|c| c.inode)
        .filter(|inode| *inode != 0)
        .collect();
    let mut socket_owners: HashMap<u64, (i32, String)> = HashMap::new();

    if !wanted.is_empty() {
        let mut pids: Vec<i32> = Vec::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                if let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<i32>().ok())
                {
                    if pid > 0 {
                        pids.push(pid);
                    }
                }
            }
        }
        pids.sort_unstable();

        const MAX_FDS: usize = 20_000;
        let mut scanned_fds = 0usize;
        'processes: for pid in pids {
            let fd_dir = format!("/proc/{pid}/fd");
            let Ok(entries) = fs::read_dir(&fd_dir) else {
                continue;
            };
            let mut exe: Option<String> = None;
            for entry in entries.flatten() {
                if scanned_fds >= MAX_FDS {
                    break 'processes;
                }
                scanned_fds += 1;
                let Ok(target) = fs::read_link(entry.path()) else {
                    continue;
                };
                let Some(inode) = parse_socket_inode(&target.to_string_lossy()) else {
                    continue;
                };
                if !wanted.contains(&inode) {
                    continue;
                }
                let exe_path = exe
                    .get_or_insert_with(|| {
                        fs::read_link(format!("/proc/{pid}/exe"))
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    })
                    .clone();
                socket_owners.entry(inode).or_insert((pid, exe_path));
            }
        }
    }

    for conn in &mut connections {
        if conn.inode == 0 {
            continue;
        }
        if let Some((pid, exe)) = socket_owners.get(&conn.inode) {
            conn.pid = Some(*pid);
            if !exe.is_empty() {
                conn.process = Some(exe.clone());
            }
        }
    }

    connections.sort_by(|a, b| {
        (
            a.protocol.as_str(),
            a.local_addr.as_str(),
            a.remote_addr.as_str(),
            a.state.as_str(),
            a.inode,
            a.pid,
        )
            .cmp(&(
                b.protocol.as_str(),
                b.local_addr.as_str(),
                b.remote_addr.as_str(),
                b.state.as_str(),
                b.inode,
                b.pid,
            ))
    });
    connections
}

fn split_endpoint(endpoint: &str) -> Option<(IpAddr, u16)> {
    let (host, port_text) = endpoint.rsplit_once(':')?;
    let port = port_text.parse::<u16>().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ip = host.parse::<IpAddr>().ok()?;
    Some((ip, port))
}

fn protocol_matches(rule_protocol: FirewallProtocol, conn_protocol: &str) -> bool {
    let lower = conn_protocol.to_ascii_lowercase();
    match rule_protocol {
        FirewallProtocol::Any => lower.starts_with("tcp") || lower.starts_with("udp"),
        FirewallProtocol::Tcp => lower.starts_with("tcp"),
        FirewallProtocol::Udp => lower.starts_with("udp"),
    }
}

fn strip_deleted_suffix(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

fn app_matches(rule_app: &str, process: Option<&str>) -> bool {
    let Some(process) = process else {
        return false;
    };
    let process = strip_deleted_suffix(process);
    let rule_app = strip_deleted_suffix(rule_app);
    if process == rule_app {
        return true;
    }
    match (
        Path::new(process).file_name(),
        Path::new(rule_app).file_name(),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn target_matches_or_resolved(target: &str, ip: IpAddr) -> bool {
    if target.parse::<IpAddr>().is_ok() || parse_cidr(target).is_some() {
        return target_matches(target, ip);
    }
    if !is_valid_hostname(target) {
        return false;
    }
    match resolve_host(target) {
        Ok(addrs) => addrs.contains(&ip),
        Err(_) => false,
    }
}

pub fn blocking_rule_for_connection(policy: &FirewallPolicy, conn: &Connection) -> Option<String> {
    let (remote_ip, remote_port) = split_endpoint(&conn.remote_addr)?;
    for rule in &policy.rules {
        if rule.action != FirewallAction::Block {
            continue;
        }
        if !matches!(
            rule.direction,
            FirewallDirection::Outbound | FirewallDirection::Both
        ) {
            continue;
        }
        if !protocol_matches(rule.protocol, &conn.protocol) {
            continue;
        }
        if let Some(port) = rule.port {
            if remote_port != port {
                continue;
            }
        }
        if !target_matches_or_resolved(&rule.target, remote_ip) {
            continue;
        }
        if let Some(app) = &rule.app {
            if !app_matches(app, conn.process.as_deref()) {
                continue;
            }
        }
        return Some(rule.id.clone());
    }
    None
}

pub fn scan_connections(policy: &FirewallPolicy) -> Vec<(Connection, String)> {
    let mut matches = Vec::new();
    for conn in list_connections() {
        let is_udp = conn.protocol.to_ascii_lowercase().starts_with("udp");
        let active = conn.state == "ESTABLISHED"
            || (is_udp
                && split_endpoint(&conn.remote_addr)
                    .map(|(_, p)| p != 0)
                    .unwrap_or(false));
        if !active {
            continue;
        }
        if let Some(rule_id) = blocking_rule_for_connection(policy, &conn) {
            matches.push((conn, rule_id));
        }
    }
    matches
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "yata-firewall-{}-{}-{}-{}",
            label,
            std::process::id(),
            nanos,
            n
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[allow(clippy::too_many_arguments)]
    fn rule(
        id: &str,
        action: FirewallAction,
        direction: FirewallDirection,
        target: &str,
        protocol: FirewallProtocol,
        port: Option<u16>,
        app: Option<&str>,
        note: &str,
    ) -> FirewallRule {
        FirewallRule {
            id: id.to_string(),
            action,
            direction,
            target: target.to_string(),
            protocol,
            port,
            app: app.map(str::to_string),
            note: note.to_string(),
        }
    }

    #[test]
    fn rule_validation_accepts_safe_targets() {
        let cases = [
            "203.0.113.4",
            "203.0.113.0/24",
            "2001:db8::1",
            "2001:db8::/32",
            "example.com",
            "sub-domain.example",
        ];
        for target in cases {
            let r = rule(
                "ok",
                FirewallAction::Block,
                FirewallDirection::Outbound,
                target,
                FirewallProtocol::Tcp,
                Some(443),
                Some("/usr/bin/curl"),
                "safe note",
            );
            assert!(r.validate().is_ok(), "target {target} should validate");
        }
    }

    #[test]
    fn rule_validation_rejects_injection_and_bad_fields() {
        let bad_rules = [
            rule(
                "",
                FirewallAction::Block,
                FirewallDirection::Both,
                "203.0.113.1",
                FirewallProtocol::Any,
                None,
                None,
                "",
            ),
            rule(
                "id;drop",
                FirewallAction::Block,
                FirewallDirection::Both,
                "203.0.113.1",
                FirewallProtocol::Any,
                None,
                None,
                "",
            ),
            rule(
                "id",
                FirewallAction::Block,
                FirewallDirection::Both,
                "203.0.113.1\nflush ruleset",
                FirewallProtocol::Any,
                None,
                None,
                "",
            ),
            rule(
                "id",
                FirewallAction::Block,
                FirewallDirection::Both,
                "example.com\" accept;",
                FirewallProtocol::Any,
                None,
                None,
                "",
            ),
            rule(
                "id",
                FirewallAction::Block,
                FirewallDirection::Both,
                "203.0.113.1",
                FirewallProtocol::Tcp,
                Some(0),
                None,
                "",
            ),
            rule(
                "id",
                FirewallAction::Block,
                FirewallDirection::Both,
                "203.0.113.1",
                FirewallProtocol::Any,
                None,
                Some("relative/path"),
                "",
            ),
            rule(
                "id",
                FirewallAction::Block,
                FirewallDirection::Both,
                "203.0.113.1",
                FirewallProtocol::Any,
                None,
                None,
                "bad\nnote",
            ),
        ];
        for bad in bad_rules {
            assert!(bad.validate().is_err(), "should reject {:?}", bad);
        }
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("firewall.json");
        let mut policy = FirewallPolicy::default();
        assert!(!policy.enabled);
        assert!(!policy.default_inbound_deny);
        assert!(policy.rules.is_empty());

        policy.enabled = true;
        policy.default_inbound_deny = true;
        policy.upsert_rule(rule(
            "block-ssh",
            FirewallAction::Block,
            FirewallDirection::Inbound,
            "203.0.113.0/24",
            FirewallProtocol::Tcp,
            Some(22),
            None,
            "blocked network",
        ));
        policy.upsert_rule(rule(
            "allow-curl",
            FirewallAction::Allow,
            FirewallDirection::Outbound,
            "198.51.100.10",
            FirewallProtocol::Tcp,
            Some(443),
            Some("/usr/bin/curl"),
            "app rule",
        ));
        save_policy(&path, &policy).expect("save");
        let mut loaded = load_policy(&path);
        assert_eq!(loaded, policy);
        assert_eq!(loaded.rules_for_app("/usr/bin/curl").len(), 1);
        assert!(loaded.remove_rule("block-ssh"));
        assert!(!loaded.remove_rule("missing"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_rejects_invalid_rule_and_load_defaults() {
        let dir = temp_dir("invalid");
        let path = dir.join("firewall.json");
        assert_eq!(load_policy(&path), FirewallPolicy::default());
        fs::write(&path, "{not json").unwrap();
        assert_eq!(load_policy(&path), FirewallPolicy::default());

        let mut policy = FirewallPolicy::default();
        policy.rules.push(rule(
            "bad",
            FirewallAction::Block,
            FirewallDirection::Both,
            "bad target",
            FirewallProtocol::Any,
            None,
            None,
            "",
        ));
        assert!(save_policy(&path, &policy).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nft_script_ordering_and_content() {
        let mut policy = FirewallPolicy {
            enabled: true,
            default_inbound_deny: true,
            ..Default::default()
        };
        policy.rules.push(rule(
            "allow-dns",
            FirewallAction::Allow,
            FirewallDirection::Outbound,
            "198.51.100.7",
            FirewallProtocol::Udp,
            Some(53),
            None,
            "",
        ));
        policy.rules.push(rule(
            "block-net",
            FirewallAction::Block,
            FirewallDirection::Both,
            "203.0.113.0/24",
            FirewallProtocol::Tcp,
            Some(443),
            None,
            "",
        ));
        policy.rules.push(rule(
            "app-only",
            FirewallAction::Block,
            FirewallDirection::Outbound,
            "203.0.113.9",
            FirewallProtocol::Any,
            None,
            Some("/usr/bin/curl"),
            "",
        ));
        let script = nft_script(&policy).expect("script");
        assert!(script.contains("add table inet yata_guard"));
        assert!(script.contains("flush table inet yata_guard"));
        assert!(script.contains(
            "add chain inet yata_guard input { type filter hook input priority 0; policy accept; }"
        ));
        assert!(script.contains(
            "add chain inet yata_guard output { type filter hook output priority 0; policy accept; }"
        ));
        assert!(script
            .contains("add rule inet yata_guard input ip saddr 203.0.113.0/24 tcp dport 443 drop"));
        assert!(script.contains(
            "add rule inet yata_guard output ip daddr 203.0.113.0/24 tcp dport 443 drop"
        ));
        assert!(script
            .contains("add rule inet yata_guard output ip daddr 198.51.100.7 udp dport 53 accept"));
        assert!(!script.contains("203.0.113.9"));
        assert!(script.contains("iifname \"lo\" accept"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("ct state established,related accept"));
        assert!(script
            .lines()
            .last()
            .unwrap()
            .contains("add rule inet yata_guard input drop"));

        let block_pos = script.find("203.0.113.0/24").unwrap();
        let allow_pos = script.find("198.51.100.7").unwrap();
        let ct_pos = script.find("ct state established,related accept").unwrap();
        let lo_pos = script.find("iifname \"lo\"").unwrap();
        let drop_pos = script.rfind(" input drop").unwrap();
        assert!(block_pos < allow_pos);
        assert!(allow_pos < ct_pos);
        assert!(ct_pos < lo_pos);
        assert!(lo_pos < drop_pos);
    }

    #[test]
    fn nft_script_rejects_malicious_values() {
        let mut policy = FirewallPolicy::default();
        policy.rules.push(rule(
            "evil",
            FirewallAction::Block,
            FirewallDirection::Both,
            "203.0.113.1; flush ruleset",
            FirewallProtocol::Any,
            None,
            None,
            "",
        ));
        assert!(nft_script(&policy).is_err());
    }

    #[test]
    fn matching_ipv4_and_ipv6_cidr() {
        let ip4: IpAddr = "203.0.113.77".parse().unwrap();
        assert!(target_matches("203.0.113.0/24", ip4));
        assert!(!target_matches("203.0.112.0/24", ip4));
        assert!(target_matches("203.0.113.77", ip4));
        assert!(target_matches("0.0.0.0/0", ip4));
        assert!(!target_matches("example.com", ip4));

        let ip6: IpAddr = "2001:db8:abcd::1".parse().unwrap();
        assert!(target_matches("2001:db8::/32", ip6));
        assert!(!target_matches("2001:db9::/32", ip6));
        assert!(target_matches("2001:db8:abcd::/48", ip6));
        assert!(target_matches("2001:db8:abcd::1", ip6));
        assert!(target_matches("::/0", ip6));
        assert!(!target_matches("2001:db8::/32", ip4));
    }

    #[test]
    fn parse_proc_net_ipv4_and_ipv6() {
        let table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 08080808:0050 01 00000000:00000000 00:00000000 00000000     0        0 67890 1 0000000000000000 20 4 30 10 -1
";
        let rows = parse_proc_net_table(table, "tcp");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].local_addr, "127.0.0.1:8080");
        assert_eq!(rows[0].remote_addr, "0.0.0.0:0");
        assert_eq!(rows[0].state, "LISTEN");
        assert_eq!(rows[0].inode, 12345);
        assert_eq!(rows[1].remote_addr, "8.8.8.8:80");
        assert_eq!(rows[1].state, "ESTABLISHED");
        assert_eq!(rows[1].inode, 67890);

        let table6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 54321 1 0000000000000000 100 0 0 10 0
";
        let rows6 = parse_proc_net_table(table6, "tcp6");
        assert_eq!(rows6.len(), 1);
        assert_eq!(rows6[0].local_addr, "::1:8080");
        assert_eq!(rows6[0].remote_addr, ":::0");
        assert_eq!(rows6[0].state, "LISTEN");
        assert_eq!(rows6[0].inode, 54321);
    }

    #[test]
    fn blocking_rule_matches_cidr_port_protocol_and_app() {
        let mut policy = FirewallPolicy::default();
        policy.rules.push(rule(
            "app-block",
            FirewallAction::Block,
            FirewallDirection::Outbound,
            "203.0.113.0/24",
            FirewallProtocol::Tcp,
            Some(443),
            Some("/usr/bin/curl"),
            "",
        ));
        let conn = Connection {
            protocol: "tcp".to_string(),
            local_addr: "192.0.2.5:40000".to_string(),
            remote_addr: "203.0.113.8:443".to_string(),
            state: "ESTABLISHED".to_string(),
            inode: 42,
            pid: Some(100),
            process: Some("/usr/bin/curl".to_string()),
        };
        assert_eq!(
            blocking_rule_for_connection(&policy, &conn),
            Some("app-block".to_string())
        );

        let mut wrong_port = conn.clone();
        wrong_port.remote_addr = "203.0.113.8:80".to_string();
        assert_eq!(blocking_rule_for_connection(&policy, &wrong_port), None);

        let mut wrong_proc = conn.clone();
        wrong_proc.process = Some("/usr/bin/wget".to_string());
        assert_eq!(blocking_rule_for_connection(&policy, &wrong_proc), None);

        let mut wrong_proto = conn.clone();
        wrong_proto.protocol = "udp".to_string();
        assert_eq!(blocking_rule_for_connection(&policy, &wrong_proto), None);

        let mut inbound_block = FirewallPolicy::default();
        inbound_block.rules.push(rule(
            "inbound",
            FirewallAction::Block,
            FirewallDirection::Inbound,
            "203.0.113.0/24",
            FirewallProtocol::Any,
            None,
            None,
            "",
        ));
        assert_eq!(blocking_rule_for_connection(&inbound_block, &conn), None);
    }
}
