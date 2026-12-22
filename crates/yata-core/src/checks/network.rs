//! Network exposure: listening services, name resolution and remote access.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::path::Path;

crate::declare_check!(
    ListeningServices,
    run_listeners,
    CheckMeta {
        id: "NET-501",
        title: "Listening network services",
        category: Category::Network,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Every socket bound to 0.0.0.0 is reachable from the local network, and from the internet if your router forwards it. A forgotten database or VNC server is a common way in.",
        remediation: "Stop services you do not use and bind the rest to 127.0.0.1. Check with `sudo ss -tulpn`; block inbound ports at the firewall as a second layer.",
        references: &["https://man7.org/linux/man-pages/man8/ss.8.html"],
        tags: &["ports", "exposure", "services"],
    }
);

fn run_listeners(_ctx: &ScanContext) -> CheckOutcome {
    let listeners = read_listeners();
    if listeners.is_empty() {
        return CheckOutcome::pass("No listening TCP or UDP sockets found");
    }
    let services = load_services();
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut risky = 0usize;
    let mut exposed = 0usize;

    for listener in &listeners {
        let name = services
            .get(&(listener.port, listener.proto.to_string()))
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let risk = risky_port(listener.port);
        let status = if listener.wildcard && risk.is_some() {
            risky += 1;
            Status::Fail
        } else if listener.wildcard {
            exposed += 1;
            Status::Info
        } else {
            Status::Pass
        };
        if status != Status::Info {
            tally.record(status);
        }
        if details.len() < 40 {
            let scope = if listener.wildcard {
                "all interfaces"
            } else if is_loopback(&listener.addr) {
                "loopback only"
            } else {
                "specific interface address"
            };
            details.push(
                Detail::new(
                    format!(
                        "{}:{} {}/{}",
                        listener.addr, listener.port, name, listener.proto
                    ),
                    scope,
                )
                .with_status(status)
                .with_note(risk.unwrap_or(if listener.wildcard {
                    "reachable from the network; confirm this is intended"
                } else if is_loopback(&listener.addr) {
                    "not reachable from the network"
                } else {
                    "bound to one address; still reachable on that interface"
                })),
            );
        }
    }

    if risky == 0 && exposed == 0 {
        tally.record(Status::Pass);
    }

    CheckOutcome {
        status: if risky > 0 {
            Status::Fail
        } else if tally.warn > 0 || exposed > 0 {
            Status::Warning
        } else {
            Status::Pass
        },
        summary: if risky > 0 {
            format!("{risky} risky service(s) reachable from the network")
        } else if exposed > 0 {
            format!("{exposed} service(s) listen on all interfaces")
        } else {
            format!("{} listening socket(s), loopback only", listeners.len())
        },
        details,
        remediation: None,
    }
}

crate::declare_check!(
    HostsAndProxy,
    run_hosts,
    CheckMeta {
        id: "NET-502",
        title: "Hosts file and proxy hijack",
        category: Category::Network,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Malware often redirects update and banking domains in /etc/hosts, or installs a proxy, so traffic silently passes through an attacker. Both are easy to check and easy to fix.",
        remediation: "Remove unknown lines from /etc/hosts and proxy settings from /etc/environment and /etc/apt/apt.conf.d. Standard hosts files only map localhost and your machine name.",
        references: &["https://man7.org/linux/man-pages/man5/hosts.5.html"],
        tags: &["hosts", "dns", "proxy", "hijack"],
    }
);

fn run_hosts(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut hijacks = Vec::new();
    let mut blocks = 0usize;
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut duplicates = Vec::new();

    if let Some(f) = util::facts("/etc/hosts") {
        if util::is_world_writable(f.mode) {
            tally.record(Status::Fail);
            details.push(
                Detail::new("/etc/hosts", util::mode_string(f.mode))
                    .with_status(Status::Fail)
                    .with_note("the hosts file must not be writable by other users"),
            );
        }
    }

    if let Some(text) = util::read_text("/etc/hosts") {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(ip) = parts.next() else { continue };
            for host in parts {
                let host = host.to_lowercase();
                if let Some(previous) = seen.get(&host) {
                    if previous != ip {
                        duplicates.push(format!("{host} -> {previous} and {ip}"));
                    }
                } else {
                    seen.insert(host.clone(), ip.to_string());
                }
                if watched_domain(&host) {
                    if ip == "0.0.0.0" || ip == "::" {
                        blocks += 1;
                    } else if !is_loopback(ip) && !is_private(ip) {
                        hijacks.push(format!("{host} -> {ip}"));
                    }
                }
            }
        }
    }

    if hijacks.is_empty() {
        tally.record(Status::Pass);
        details
            .push(Detail::new("Domain overrides", "no public redirects").with_status(Status::Pass));
    } else {
        tally.record(Status::Fail);
        details.push(
            Detail::new("Domain overrides", hijacks.join(" | "))
                .with_status(Status::Fail)
                .with_note("an update or banking domain points at a public address"),
        );
    }
    if blocks > 0 {
        details.push(
            Detail::new(
                "Blocked domains",
                format!("{blocks} entries point to 0.0.0.0"),
            )
            .with_status(Status::Info)
            .with_note("common for ad blockers; confirm you added them"),
        );
    }
    if !duplicates.is_empty() {
        details.push(
            Detail::new("Duplicate hostnames", duplicates.join(" | ")).with_status(Status::Warning),
        );
    }

    let mut proxies = Vec::new();
    for path in ["/etc/environment", "/etc/profile"] {
        if let Some(text) = util::read_text(path) {
            for line in text.lines() {
                let lower = line.trim().to_lowercase();
                if lower.starts_with("http_proxy=")
                    || lower.starts_with("https_proxy=")
                    || lower.starts_with("all_proxy=")
                {
                    proxies.push(format!("{path}: {}", truncate(line.trim(), 120)));
                }
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/etc/apt/apt.conf.d") {
        for entry in entries.flatten() {
            if let Some(text) = util::read_text(entry.path()) {
                for line in text.lines() {
                    if line.to_lowercase().contains("proxy") && line.contains("http") {
                        proxies.push(format!(
                            "{}: {}",
                            entry.path().display(),
                            truncate(line.trim(), 100)
                        ));
                    }
                }
            }
        }
    }
    if !proxies.is_empty() {
        details.push(
            Detail::new("Configured proxies", proxies.join(" | "))
                .with_status(Status::Info)
                .with_note("confirm every proxy here is one you set"),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("name resolution checks"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    DnsConfig,
    run_dns,
    CheckMeta {
        id: "NET-503",
        title: "DNS resolver configuration",
        category: Category::Network,
        severity: Severity::Low,
        privilege: Privilege::User,
        why: "A resolver you did not choose can see every site you visit. systemd-resolved with a local stub is the normal, private default on modern desktops.",
        remediation: "Use systemd-resolved or your router's resolver. If /etc/resolv.conf points at an unknown server, inspect NetworkManager settings and remove the override.",
        references: &["https://man7.org/linux/man-pages/man5/resolv.conf.5.html"],
        tags: &["dns", "resolver", "privacy"],
    }
);

fn run_dns(_ctx: &ScanContext) -> CheckOutcome {
    let Some(text) = util::read_text("/etc/resolv.conf") else {
        return CheckOutcome::warning("No /etc/resolv.conf; name resolution may be broken")
            .with(Detail::new("resolv.conf", "missing").with_status(Status::Warning));
    };
    let mut servers = Vec::new();
    let mut search = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Some(ip) = rest.split_whitespace().next() {
                servers.push(ip.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("search") {
            search.extend(rest.split_whitespace().map(str::to_string));
        }
    }

    let mut details = Vec::new();
    let mut tally = Tally::default();
    if servers.is_empty() {
        tally.record(Status::Warning);
        details.push(
            Detail::new("Nameservers", "none configured")
                .with_status(Status::Warning)
                .with_note("DNS may fail or fall back unexpectedly"),
        );
    } else {
        let stub = servers.iter().any(|s| s == "127.0.0.53");
        tally.record(Status::Pass);
        details.push(
            Detail::new("Nameservers", servers.join(", "))
                .with_status(Status::Pass)
                .with_note(if stub {
                    "systemd-resolved local stub in use"
                } else {
                    "confirm these resolvers are yours"
                }),
        );
    }
    if !search.is_empty() {
        details.push(Detail::new("Search domains", search.join(", ")).with_status(Status::Info));
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("resolver settings"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    DockerSocket,
    run_docker,
    CheckMeta {
        id: "NET-504",
        title: "Container runtime exposure",
        category: Category::Network,
        severity: Severity::Critical,
        privilege: Privilege::User,
        why: "Access to the Docker socket, or an unauthenticated Docker TCP port, is equivalent to root on the host. This is one of the most exploited misconfigurations on developer machines.",
        remediation: "Never expose 2375/tcp. Keep /var/run/docker.sock at root:docker 660, and remember that docker group membership is root-equivalent. Use rootless Docker or Podman for untrusted work.",
        references: &["https://docs.docker.com/engine/security/protect-access/"],
        tags: &["docker", "container", "privilege"],
    }
);

fn run_docker(ctx: &ScanContext) -> CheckOutcome {
    let socket = Path::new("/var/run/docker.sock");
    let installed = socket.exists() || Path::new("/etc/docker").exists() || util::have("docker");
    if !installed {
        return CheckOutcome::skipped("Docker is not installed");
    }

    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut failed = false;

    if let Some(f) = util::facts(socket) {
        let mode = f.mode & 0o777;
        let world = mode & 0o006 != 0;
        let status = if world { Status::Fail } else { Status::Pass };
        if world {
            failed = true;
        }
        tally.record(status);
        details.push(
            Detail::new("docker.sock", util::mode_string(mode))
                .with_status(status)
                .with_note(if world {
                    "any local user can control Docker and become root"
                } else {
                    "root:docker 660 is expected"
                }),
        );
    }

    if let Some(members) = group_members("docker") {
        if !members.is_empty() {
            tally.record(Status::Warning);
            details.push(
                Detail::new("docker group", members.join(", "))
                    .with_status(Status::Warning)
                    .with_note("members can become root through the daemon"),
            );
        }
    }

    for listener in read_listeners() {
        if listener.port == 2375 {
            failed = true;
            tally.record(Status::Fail);
            details.push(
                Detail::new(
                    "Docker API",
                    format!("{}:{} unauthenticated", listener.addr, listener.port),
                )
                .with_status(Status::Fail),
            );
        } else if listener.port == 2376 && listener.wildcard {
            details.push(
                Detail::new("Docker API", "2376 exposed with TLS")
                    .with_status(Status::Info)
                    .with_note("verify client certificates are required"),
            );
        }
    }

    if let Some(text) = util::read_text("/etc/docker/daemon.json") {
        if text.contains("0.0.0.0:2375") || text.contains(":2375") {
            failed = true;
            tally.record(Status::Fail);
            details.push(
                Detail::new("daemon.json", "binds an unauthenticated TCP socket")
                    .with_status(Status::Fail),
            );
        }
    }

    if !failed && tally.warn == 0 {
        tally.record(Status::Pass);
        details.push(Detail::new("Docker exposure", "socket restricted").with_status(Status::Pass));
    }
    let _ = ctx;

    CheckOutcome {
        status: tally.status(),
        summary: if failed {
            "Docker control plane is exposed".into()
        } else {
            tally.summary("container settings")
        },
        details,
        remediation: None,
    }
}

crate::declare_check!(
    RemoteDesktop,
    run_remote_desktop,
    CheckMeta {
        id: "NET-505",
        title: "Remote desktop services",
        category: Category::Network,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "VNC and RDP are frequent ransomware entry points because they are often left on with weak passwords. If you do not use them, they should not be running.",
        remediation: "Disable unused remote desktop services. If you need one, require a strong password, bind it to localhost and reach it through an SSH tunnel or VPN.",
        references: &["https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a"],
        tags: &["vnc", "rdp", "remote"],
    }
);

fn run_remote_desktop(ctx: &ScanContext) -> CheckOutcome {
    let mut installed = Vec::new();
    for (bin, label) in [
        ("x11vnc", "x11vnc"),
        ("vncserver", "TigerVNC"),
        ("xrdp", "xrdp"),
        ("krfb", "KDE Krfb"),
        ("rustdesk", "RustDesk"),
        ("gnome-remote-desktop", "GNOME Remote Desktop"),
    ] {
        if util::have(bin) {
            installed.push(label);
        }
    }
    if installed.is_empty() && !Path::new("/etc/xrdp").exists() {
        return CheckOutcome::skipped("No remote desktop software detected");
    }

    let mut details = Vec::new();
    let mut tally = Tally::default();
    let active = service_active(ctx, "xrdp") || service_active(ctx, "x11vnc");
    let listening: Vec<_> = read_listeners()
        .into_iter()
        .filter(|l| l.port == 3389 || (5900..=5903).contains(&l.port))
        .collect();

    details.push(
        Detail::new(
            "Installed",
            if installed.is_empty() {
                "remote desktop config found".into()
            } else {
                installed.join(", ")
            },
        )
        .with_status(Status::Info),
    );

    if active || !listening.is_empty() {
        let wildcard = listening.iter().any(|l| l.wildcard);
        let status = if wildcard {
            Status::Fail
        } else {
            Status::Warning
        };
        tally.record(status);
        details.push(
            Detail::new(
                "Remote access",
                if listening.is_empty() {
                    "service active".into()
                } else {
                    listening
                        .iter()
                        .map(|l| format!("{}:{}", l.addr, l.port))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            )
            .with_status(status)
            .with_note(if wildcard {
                "reachable from the network"
            } else {
                "running; verify strong authentication"
            }),
        );
    } else {
        tally.record(Status::Pass);
        details.push(
            Detail::new("Remote access", "installed but not running").with_status(Status::Pass),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("remote desktop checks"),
        details,
        remediation: None,
    }
}

struct Listener {
    proto: &'static str,
    addr: String,
    port: u16,
    wildcard: bool,
}

fn read_listeners() -> Vec<Listener> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (proto, path) in [
        ("tcp", "/proc/net/tcp"),
        ("tcp", "/proc/net/tcp6"),
        ("udp", "/proc/net/udp"),
        ("udp", "/proc/net/udp6"),
    ] {
        let Some(text) = util::read_text(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 {
                continue;
            }
            let state = fields[3];
            let is_v6 = path.ends_with('6');
            if proto == "tcp" && state != "0A" {
                continue;
            }
            if proto == "udp" && state != "07" && state != "0A" {
                continue;
            }
            let Some((addr_hex, port_hex)) = fields[1].split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let (addr, wildcard) = decode_addr(addr_hex, is_v6);
            if !seen.insert((proto, addr.clone(), port)) {
                continue;
            }
            out.push(Listener {
                proto,
                addr,
                port,
                wildcard,
            });
        }
    }
    out.sort_by_key(|l| (l.port, l.proto, l.addr.clone()));
    out
}

fn decode_addr(hex: &str, is_v6: bool) -> (String, bool) {
    if is_v6 && hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for (index, chunk) in hex.as_bytes().chunks(8).enumerate() {
            let text = std::str::from_utf8(chunk).unwrap_or("0");
            let value = u32::from_str_radix(text, 16).unwrap_or(0);
            bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        let wildcard = bytes == [0u8; 16];
        (Ipv6Addr::from(bytes).to_string(), wildcard)
    } else {
        let value = u32::from_str_radix(hex, 16).unwrap_or(0);
        let bytes = value.to_le_bytes();
        (
            format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
            value == 0,
        )
    }
}

fn load_services() -> HashMap<(u16, String), String> {
    let mut map = HashMap::new();
    let Some(text) = util::read_text("/etc/services") else {
        return map;
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(port_proto) = parts.next() else {
            continue;
        };
        let Some((port, proto)) = port_proto.split_once('/') else {
            continue;
        };
        if let Ok(port) = port.parse::<u16>() {
            map.entry((port, proto.to_lowercase()))
                .or_insert_with(|| name.to_string());
        }
    }
    map
}

fn risky_port(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP sends credentials in clear text",
        23 => "Telnet is unencrypted",
        25 => "SMTP should not be exposed on a desktop",
        111 => "rpcbind reveals RPC services",
        139 | 445 => "SMB file sharing is a ransomware target",
        512..=514 => "legacy r-services are unencrypted",
        2049 => "NFS should not be exposed to untrusted networks",
        2375 => "unauthenticated Docker API is root-equivalent",
        3306 => "MySQL should usually bind to localhost",
        3389 => "RDP is a common brute-force target",
        5432 => "PostgreSQL should usually bind to localhost",
        5900..=5903 => "VNC is often weakly authenticated",
        6379 => "Redis is unauthenticated by default",
        9200 => "Elasticsearch has no built-in authentication",
        11211 => "memcached is unauthenticated",
        27017 => "MongoDB has no authentication by default",
        _ => return None,
    })
}

fn watched_domain(host: &str) -> bool {
    const WATCHED: &[&str] = &[
        "microsoft.com",
        "windowsupdate.com",
        "ubuntu.com",
        "debian.org",
        "google.com",
        "github.com",
        "githubusercontent.com",
        "clamav.net",
        "bank",
        "paypal.com",
    ];
    WATCHED
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

fn is_loopback(ip: &str) -> bool {
    ip.starts_with("127.") || ip == "::1"
}

fn is_private(ip: &str) -> bool {
    if ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("169.254.") {
        return true;
    }
    if let Some(rest) = ip.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|s| s.parse::<u8>().ok()) {
            return (16..=31).contains(&second);
        }
    }
    ip.starts_with("fc") || ip.starts_with("fd") || ip.starts_with("fe80:")
}

fn service_active(ctx: &ScanContext, unit: &str) -> bool {
    let out = ctx.cmd_timeout(
        "systemctl",
        &["is-active", unit],
        std::time::Duration::from_secs(2),
    );
    out.ok() && out.stdout.trim() == "active"
}

fn group_members(group: &str) -> Option<Vec<String>> {
    let text = util::read_text("/etc/group")?;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 4 && fields[0] == group {
            return Some(
                fields[3]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
            );
        }
    }
    Some(Vec::new())
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4() {
        assert_eq!(decode_addr("0100007F", false), ("127.0.0.1".into(), false));
        assert_eq!(decode_addr("00000000", false), ("0.0.0.0".into(), true));
    }

    #[test]
    fn decodes_ipv6_wildcard() {
        let (addr, wild) = decode_addr("00000000000000000000000000000000", true);
        assert_eq!(addr, "::");
        assert!(wild);
    }

    #[test]
    fn risky_ports() {
        assert!(risky_port(3389).is_some());
        assert!(risky_port(22).is_none());
    }

    #[test]
    fn private_ranges() {
        assert!(is_private("192.168.1.5"));
        assert!(is_private("172.20.1.1"));
        assert!(!is_private("8.8.8.8"));
    }
}
