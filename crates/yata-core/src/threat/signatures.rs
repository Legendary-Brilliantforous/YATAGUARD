//! Signature database, text/byte/hash heuristics and SHA-256 for the native
//! threat engine. No external scanner or tool is involved.

use super::{ContentHit, ThreatClass};
use crate::model::Severity;
use crate::util;
use std::path::PathBuf;

/// Standard antivirus test string, split in source so the scanner never flags
/// its own source tree. The compiled binary is excluded by path.
pub const EICAR_SIG: &[u8] = concat!(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EIC",
    "AR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
.as_bytes();

/// SHA-256 of the standard EICAR test string.
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub struct TextRule {
    pub rule: &'static str,
    pub class: ThreatClass,
    pub severity: Severity,
    pub all: &'static [&'static str],
    pub any: &'static [&'static str],
    pub note: &'static str,
    /// Whether the rule is safe to apply to strings extracted from binaries.
    pub binary: bool,
}

const ALL_WORM_FAMILIES: &[&str] = &[
    "mirai",
    "gafgyt",
    "bashlite",
    "tsunami botnet",
    "kaiten",
    "xorddos",
    "xor.ddos",
    "kinsing",
    "kdevtmpfsi",
    "watchbog",
    "teamtnt",
    "h2miner",
    "lemonduck",
    "lemon duck",
    "rekoobe",
    "darlloz",
];

/// High-signal content rules. Each rule matches when every `all` needle is
/// present and at least one `any` needle is present (or `any` is empty).
pub const TEXT_RULES: &[TextRule] = &[
    // --- Worm and botnet families -----------------------------------------
    TextRule {
        rule: "malware-family-worm",
        class: ThreatClass::Worm,
        severity: Severity::Critical,
        all: &[],
        any: ALL_WORM_FAMILIES,
        note: "matches a known Linux worm or botnet family marker",
        binary: true,
    },
    TextRule {
        rule: "worm-ssh-spread",
        class: ThreatClass::Worm,
        severity: Severity::High,
        all: &["sshpass"],
        any: &["ssh ", "scp ", "authorized_keys"],
        note: "SSH password spraying or self-propagation logic",
        binary: false,
    },
    TextRule {
        rule: "worm-authorized-keys",
        class: ThreatClass::Worm,
        severity: Severity::High,
        all: &["authorized_keys", "ssh-rsa"],
        any: &["curl ", "wget ", "scp ", "base64 "],
        note: "script installs an SSH key while downloading or decoding a payload",
        binary: false,
    },
    TextRule {
        rule: "worm-net-scan",
        class: ThreatClass::Worm,
        severity: Severity::Medium,
        all: &["for ip in"],
        any: &["ssh ", "scp ", "nc ", "telnet "],
        note: "loop that connects to many hosts could be worm propagation",
        binary: false,
    },
    TextRule {
        rule: "worm-cron-persist",
        class: ThreatClass::Worm,
        severity: Severity::High,
        all: &["crontab"],
        any: &["curl ", "wget ", "base64", "/tmp/", "/dev/shm/"],
        note: "cron persistence combined with download or temporary payload",
        binary: false,
    },
    // --- Miners ------------------------------------------------------------
    TextRule {
        rule: "miner-stratum",
        class: ThreatClass::Miner,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "stratum+tcp",
            "stratum+ssl",
            "stratum+tcps",
            "stratum+tls",
            "mining.subscribe",
            "mining.authorize",
        ],
        note: "cryptocurrency mining pool protocol",
        binary: true,
    },
    TextRule {
        rule: "miner-tool",
        class: ThreatClass::Miner,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "xmrig",
            "xmr-stak",
            "minerd",
            "cpuminer",
            "ethminer",
            "nbminer",
            "lolminer",
            "cgminer",
            "bfgminer",
            "moneroocean",
            "supportxmr",
            "nicehash",
            "cryptonight",
            "randomx",
        ],
        note: "known crypto-miner marker",
        binary: true,
    },
    TextRule {
        rule: "miner-options",
        class: ThreatClass::Miner,
        severity: Severity::High,
        all: &["--donate-level"],
        any: &["stratum", "pool", "wallet"],
        note: "miner command-line options",
        binary: true,
    },
    // --- Reverse shells and backdoors -------------------------------------
    TextRule {
        rule: "backdoor-devtcp",
        class: ThreatClass::Backdoor,
        severity: Severity::Critical,
        all: &[],
        any: &["/dev/tcp/", "/dev/udp/"],
        note: "shell TCP/UDP reverse connection via bash pseudo-device",
        binary: false,
    },
    TextRule {
        rule: "backdoor-netcat",
        class: ThreatClass::Backdoor,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "nc -e ",
            "ncat -e ",
            "nc.traditional -e ",
            "netcat -e ",
            "socat exec:",
            "nc -c ",
        ],
        note: "netcat/socat command execution backdoor",
        binary: false,
    },
    TextRule {
        rule: "backdoor-bash",
        class: ThreatClass::Backdoor,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "bash -i >&",
            "sh -i >&",
            "exec 5<>/dev/tcp",
            "exec 3<>/dev/tcp",
            "0<&196;exec 196<>/dev/tcp",
        ],
        note: "interactive shell redirected to a network socket",
        binary: false,
    },
    TextRule {
        rule: "backdoor-openssl-sclient",
        class: ThreatClass::Backdoor,
        severity: Severity::Critical,
        all: &["openssl s_client"],
        any: &["/bin/sh", "| sh", "|bash", "-quiet", "sh -c", "bash -c"],
        note: "OpenSSL s_client command is piped into or invoked by a shell",
        binary: false,
    },
    TextRule {
        rule: "backdoor-python",
        class: ThreatClass::Backdoor,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "python -c 'import socket",
            "python3 -c 'import socket",
            "python -c \"import socket",
            "python3 -c \"import socket",
            "import socket,subprocess,os",
        ],
        note: "Python reverse shell one-liner",
        binary: true,
    },
    TextRule {
        rule: "backdoor-python-socket",
        class: ThreatClass::Backdoor,
        severity: Severity::Critical,
        all: &["socket.socket"],
        any: &["pty.spawn", "dup2"],
        note: "socket shell with PTY or fd duplication",
        binary: false,
    },
    TextRule {
        rule: "backdoor-perl",
        class: ThreatClass::Backdoor,
        severity: Severity::Critical,
        all: &[],
        any: &["perl -e 'use socket", "perl -e \"use socket"],
        note: "Perl reverse shell one-liner",
        binary: false,
    },
    TextRule {
        rule: "backdoor-php-fsock",
        class: ThreatClass::Backdoor,
        severity: Severity::High,
        all: &["fsockopen("],
        any: &["/bin/sh", "shell_exec", "exec(", "passthru("],
        note: "PHP socket backdoor",
        binary: false,
    },
    TextRule {
        rule: "backdoor-fifo",
        class: ThreatClass::Backdoor,
        severity: Severity::High,
        all: &["mkfifo"],
        any: &["nc ", "ncat ", "telnet ", "/tmp/"],
        note: "named-pipe shell bridge",
        binary: false,
    },
    TextRule {
        rule: "backdoor-powershell",
        class: ThreatClass::Backdoor,
        severity: Severity::High,
        all: &[],
        any: &["-encodedcommand", " -enc ", "-enc ", "frombase64string("],
        note: "PowerShell encoded command or base64 payload",
        binary: false,
    },
    TextRule {
        rule: "trojan-powershell-iex",
        class: ThreatClass::Trojan,
        severity: Severity::Critical,
        all: &["downloadstring"],
        any: &["iex", "invoke-expression"],
        note: "PowerShell download-and-execute dropper",
        binary: false,
    },
    TextRule {
        rule: "trojan-powershell-webclient",
        class: ThreatClass::Trojan,
        severity: Severity::High,
        all: &["net.webclient"],
        any: &["downloadstring", "downloadfile"],
        note: "PowerShell web downloader",
        binary: false,
    },
    TextRule {
        rule: "rootkit-ld-preload-write",
        class: ThreatClass::Rootkit,
        severity: Severity::Critical,
        all: &["/etc/ld.so.preload"],
        any: &["echo ", ">>", "tee ", "cp ", "> "],
        note: "script writes the dynamic linker preload file",
        binary: false,
    },
    TextRule {
        rule: "rootkit-ld-preload-env",
        class: ThreatClass::Rootkit,
        severity: Severity::High,
        all: &["ld_preload="],
        any: &["/tmp/", "/dev/shm/", "/var/tmp/"],
        note: "LD_PRELOAD points to a writable temporary library",
        binary: false,
    },
    TextRule {
        rule: "rootkit-memfd-exec",
        class: ThreatClass::Rootkit,
        severity: Severity::High,
        all: &["memfd_create"],
        any: &["/bin/sh", "execve", "fexecve"],
        note: "fileless memfd execution indicators",
        binary: true,
    },
    // --- Webshells ---------------------------------------------------------
    TextRule {
        rule: "webshell-php-exec",
        class: ThreatClass::WebShell,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "eval($_post",
            "eval($_get",
            "eval($_request",
            "eval($_cookie",
            "assert($_post",
            "assert($_get",
            "assert($_request",
            "system($_get",
            "system($_post",
            "shell_exec($_",
            "passthru($_",
            "exec($_get",
            "popen($_get",
            "call_user_func($_",
        ],
        note: "PHP webshell executes attacker-controlled request input",
        binary: false,
    },
    TextRule {
        rule: "webshell-php-obfuscated",
        class: ThreatClass::WebShell,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "eval(base64_decode",
            "eval(gzinflate",
            "eval(gzuncompress",
            "eval(str_rot13",
            "gzinflate(base64_decode",
            "preg_replace(\"/.*/e\"",
            "preg_replace('/.*/e'",
        ],
        note: "obfuscated PHP eval webshell",
        binary: false,
    },
    TextRule {
        rule: "webshell-known-kit",
        class: ThreatClass::WebShell,
        severity: Severity::High,
        all: &[],
        any: &[
            "c99shell",
            "r57shell",
            "b374k",
            "filesman",
            "wso shell",
            "wso.php",
            "indoxploit",
        ],
        note: "known webshell kit marker",
        binary: true,
    },
    TextRule {
        rule: "webshell-jsp",
        class: ThreatClass::WebShell,
        severity: Severity::Critical,
        all: &["runtime.getruntime().exec"],
        any: &["request.getparameter", "request.getheader"],
        note: "JSP webshell executes request parameters",
        binary: false,
    },
    TextRule {
        rule: "webshell-asp",
        class: ThreatClass::WebShell,
        severity: Severity::Critical,
        all: &["eval(request"],
        any: &[],
        note: "ASP webshell evaluates request input",
        binary: false,
    },
    // --- Spyware and credential theft -------------------------------------
    TextRule {
        rule: "spyware-keylogger",
        class: ThreatClass::Spyware,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "pynput.keyboard",
            "keyboard.on_press",
            "getasynckeystate",
            "setwindowshookexa",
            "setwindowshookexw",
            "keylogger",
        ],
        note: "keystroke capture or keylogger API",
        binary: true,
    },
    TextRule {
        rule: "spyware-input-device",
        class: ThreatClass::Spyware,
        severity: Severity::High,
        all: &["/dev/input/event"],
        any: &["open(", "read(", "cat ", "dd if="],
        note: "reads raw keyboard/input devices",
        binary: false,
    },
    TextRule {
        rule: "spyware-browser-creds",
        class: ThreatClass::Spyware,
        severity: Severity::High,
        all: &["login data", "sqlite"],
        any: &[],
        note: "browser saved-password database access",
        binary: false,
    },
    TextRule {
        rule: "spyware-browser-cookies",
        class: ThreatClass::Spyware,
        severity: Severity::High,
        all: &["cookies.sqlite"],
        any: &["curl ", "wget ", "http://", "https://", "base64"],
        note: "browser cookie store access with exfiltration",
        binary: false,
    },
    TextRule {
        rule: "spyware-shadow-exfil",
        class: ThreatClass::Spyware,
        severity: Severity::High,
        all: &["/etc/shadow"],
        any: &[
            "curl ", "wget ", "nc ", "http://", "https://", "base64", "smtp",
        ],
        note: "password hash file access combined with network transfer",
        binary: false,
    },
    TextRule {
        rule: "spyware-ssh-key-exfil",
        class: ThreatClass::Spyware,
        severity: Severity::High,
        all: &["id_rsa"],
        any: &[
            "base64", "curl ", "wget ", "nc ", "http://", "https://", "smtp",
        ],
        note: "private SSH key access combined with exfiltration",
        binary: false,
    },
    // --- Ransomware --------------------------------------------------------
    TextRule {
        rule: "ransomware-note",
        class: ThreatClass::Ransomware,
        severity: Severity::Critical,
        all: &[],
        any: &[
            "your files have been encrypted",
            "your files are encrypted",
            "all your files are encrypted",
            "your personal files are encrypted",
            "to decrypt your files",
            "decrypt your files",
            "send bitcoin",
            "send monero",
            "ransom note",
        ],
        note: "ransom note language",
        binary: true,
    },
    TextRule {
        rule: "ransomware-onion",
        class: ThreatClass::Ransomware,
        severity: Severity::Critical,
        all: &[".onion"],
        any: &["bitcoin", "decrypt", "ransom", "payment"],
        note: "ransomware payment portal",
        binary: true,
    },
    TextRule {
        rule: "ransomware-openssl",
        class: ThreatClass::Ransomware,
        severity: Severity::High,
        all: &["openssl enc", "-pass"],
        any: &["find ", "for ", "shred "],
        note: "bulk file encryption with password in a loop",
        binary: false,
    },
    TextRule {
        rule: "ransomware-gpg",
        class: ThreatClass::Ransomware,
        severity: Severity::Medium,
        all: &["gpg", "--symmetric"],
        any: &["find ", "for "],
        note: "bulk symmetric encryption of files",
        binary: false,
    },
    TextRule {
        rule: "ransomware-shadow-copy",
        class: ThreatClass::Ransomware,
        severity: Severity::High,
        all: &[],
        any: &[
            "vssadmin delete shadows",
            "wbadmin delete catalog",
            "bcdedit /set recoveryenabled no",
        ],
        note: "destroys Windows backup/recovery copies",
        binary: false,
    },
    // --- Trojan droppers and generic malware ------------------------------
    TextRule {
        rule: "trojan-curl-pipe",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &["curl "],
        any: &["| sh", "| bash", "|sh", "|bash", "| /bin/sh", "| /bin/bash"],
        note: "downloads and pipes a remote script into a shell",
        binary: false,
    },
    TextRule {
        rule: "trojan-wget-pipe",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &["wget "],
        any: &["| sh", "| bash", "|sh", "|bash", "| /bin/sh", "| /bin/bash"],
        note: "downloads and pipes a remote script into a shell",
        binary: false,
    },
    TextRule {
        rule: "trojan-base64-exec",
        class: ThreatClass::Trojan,
        severity: Severity::Critical,
        all: &["base64 -d"],
        any: &["| sh", "| bash", "|sh", "|bash", "| python", "| perl"],
        note: "decodes and executes a base64 payload",
        binary: false,
    },
    TextRule {
        rule: "trojan-eval-obfuscated",
        class: ThreatClass::Trojan,
        severity: Severity::High,
        all: &["eval("],
        any: &[
            "base64_decode",
            "gzinflate",
            "gzuncompress",
            "str_rot13",
            "atob(",
            "unescape(",
            "fromcharcode",
            "from base64string",
        ],
        note: "obfuscated eval-based script payload",
        binary: false,
    },
    TextRule {
        rule: "trojan-embedded-pe",
        class: ThreatClass::Trojan,
        severity: Severity::Critical,
        all: &[],
        any: &["tvqqaamaaaaaeaaaa", "tvqaamaaaaaeaaaa"],
        note: "base64-encoded Windows executable embedded in content",
        binary: false,
    },
    TextRule {
        rule: "trojan-download-temp",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &["chmod +x"],
        any: &["/tmp/", "/dev/shm/", "/var/tmp/"],
        note: "marks a downloaded temporary file executable",
        binary: false,
    },
    TextRule {
        rule: "trojan-suid-copy",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &["chmod"],
        any: &["4755", "u+s", "6755"],
        note: "sets SUID/SGID permission, often used for privilege persistence",
        binary: false,
    },
    TextRule {
        rule: "trojan-anti-forensics",
        class: ThreatClass::Suspicious,
        severity: Severity::Medium,
        all: &[],
        any: &[
            "unset histfile",
            "history -c",
            "rm -f ~/.bash_history",
            "shred -u /var/log",
            "rm -rf /var/log",
        ],
        note: "anti-forensics command in a script",
        binary: false,
    },
    TextRule {
        rule: "trojan-wscript-shell",
        class: ThreatClass::Trojan,
        severity: Severity::High,
        all: &["wscript.shell"],
        any: &["http://", "https://", "powershell", "cmd.exe"],
        note: "Windows Script Host downloader or command launcher",
        binary: false,
    },
    TextRule {
        rule: "trojan-mshta",
        class: ThreatClass::Trojan,
        severity: Severity::High,
        all: &["mshta"],
        any: &["http://", "https://", "javascript:", "vbscript:"],
        note: "mshta remote payload execution",
        binary: false,
    },
    TextRule {
        rule: "trojan-certutil",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &["certutil"],
        any: &["-urlcache", "-decode"],
        note: "LOLBin download or decode behavior",
        binary: false,
    },
    TextRule {
        rule: "trojan-bitsadmin",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &["bitsadmin"],
        any: &["/transfer", "/addfile"],
        note: "LOLBin background download behavior",
        binary: false,
    },
    TextRule {
        rule: "backdoor-authorized-keys",
        class: ThreatClass::Backdoor,
        severity: Severity::Medium,
        all: &["authorized_keys"],
        any: &["echo ", "cat >>", "tee -a", "tee "],
        note: "script appends an SSH authorized key",
        binary: false,
    },
    TextRule {
        rule: "pe-injection-api",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &[],
        any: &[
            "createremotethread",
            "virtualallocex",
            "writeprocessmemory",
            "ntunmapviewofsection",
            "queueuserapc",
        ],
        note: "Windows process-injection API imports or strings",
        binary: true,
    },
    TextRule {
        rule: "pe-downloader-api",
        class: ThreatClass::Trojan,
        severity: Severity::Medium,
        all: &[],
        any: &[
            "urldownloadtofile",
            "internetopenurl",
            "winhttpopen",
            "wininet.dll",
        ],
        note: "Windows network download API imports or strings",
        binary: true,
    },
];

fn rule_matches(rule: &TextRule, hay_lower: &str) -> bool {
    if rule.all.is_empty() && rule.any.is_empty() {
        return false;
    }
    let all_ok = rule.all.iter().all(|n| hay_lower.contains(n));
    if !all_ok {
        return false;
    }
    rule.any.is_empty() || rule.any.iter().any(|n| hay_lower.contains(n))
}

pub fn match_text(hay_lower: &str, binary: bool, hits: &mut Vec<ContentHit>) {
    for r in TEXT_RULES {
        if binary && !r.binary {
            continue;
        }
        // Windows PE API rules are reserved for actual PE file inspection and
        // must not fire on scripts or Linux binaries that merely mention them.
        if r.rule.starts_with("pe-") {
            continue;
        }
        if rule_matches(r, hay_lower) {
            super::merge_hit(hits, ContentHit::new(r.rule, r.class, r.severity, r.note));
        }
    }
}

/// Match Windows PE-only API rules against strings extracted from a PE file.
pub fn match_pe_strings(hay_lower: &str, hits: &mut Vec<ContentHit>) {
    for r in TEXT_RULES {
        if r.rule.starts_with("pe-") && rule_matches(r, hay_lower) {
            super::merge_hit(hits, ContentHit::new(r.rule, r.class, r.severity, r.note));
        }
    }
}

pub fn find_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    let first = needle[0];
    let last_start = hay.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Printable ASCII and UTF-16LE strings from a binary, lower-cased and capped.
pub fn extract_strings(bytes: &[u8]) -> String {
    const CAP: usize = 4 * 1024 * 1024;
    let mut out = String::new();
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= 5 {
                out.push_str(&String::from_utf8_lossy(&bytes[s..i]).to_ascii_lowercase());
                out.push('\n');
                if out.len() >= CAP {
                    return out;
                }
            }
        }
    }
    if let Some(s) = start {
        if bytes.len() - s >= 5 {
            out.push_str(&String::from_utf8_lossy(&bytes[s..]).to_ascii_lowercase());
            out.push('\n');
        }
    }
    if out.len() < CAP {
        let mut i = 0;
        while i + 4 < bytes.len() {
            if bytes[i + 1] == 0 && (0x20..=0x7e).contains(&bytes[i]) {
                let start = i;
                let mut j = i;
                while j + 1 < bytes.len() && bytes[j + 1] == 0 && (0x20..=0x7e).contains(&bytes[j])
                {
                    j += 2;
                }
                if j - start >= 8 {
                    let mut s = String::new();
                    let mut k = start;
                    while k < j {
                        s.push(bytes[k] as char);
                        k += 2;
                    }
                    out.push_str(&s.to_ascii_lowercase());
                    out.push('\n');
                    if out.len() >= CAP {
                        break;
                    }
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
    out
}

pub fn scan_binary_strings(bytes: &[u8], hits: &mut Vec<ContentHit>) {
    let strings = extract_strings(bytes);
    if !strings.is_empty() {
        match_text(&strings, true, hits);
    }
}

/// Only match unambiguous family/signature markers in trusted system binaries
/// so localized strings or API names in ordinary programs do not cause noise.
const STRONG_BINARY_RULES: &[&str] = &[
    "malware-family-worm",
    "miner-stratum",
    "miner-tool",
    "miner-options",
    "webshell-known-kit",
    "backdoor-python",
];

pub fn scan_strong_binary_strings(bytes: &[u8], hits: &mut Vec<ContentHit>) {
    let strings = extract_strings(bytes);
    if strings.is_empty() {
        return;
    }
    for r in TEXT_RULES {
        if r.binary && STRONG_BINARY_RULES.contains(&r.rule) && rule_matches(r, &strings) {
            super::merge_hit(hits, ContentHit::new(r.rule, r.class, r.severity, r.note));
        }
    }
}

// ---------------------------------------------------------------------------
// Local signature packs and SHA-256 hashes
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct HashSig {
    pub hash: [u8; 32],
    pub class: ThreatClass,
    pub severity: Severity,
    pub name: String,
}

#[derive(Clone)]
pub struct HexSig {
    pub bytes: Vec<u8>,
    pub class: ThreatClass,
    pub severity: Severity,
    pub name: String,
}

#[derive(Default, Clone)]
pub struct CustomSignatures {
    pub hashes: Vec<HashSig>,
    pub hexes: Vec<HexSig>,
}

pub fn parse_severity(raw: &str) -> Option<Severity> {
    match raw.to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "info" => Some(Severity::Info),
        _ => None,
    }
}

pub fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_bytes().chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Parses local signature packs. One entry per line:
/// `sha256=<64 hex> class=<class> severity=<level> name=<label>`
/// or `hex=<hex bytes> class=<class> severity=<level> name=<label>`.
pub fn parse_signature_pack(text: &str) -> CustomSignatures {
    let mut pack = CustomSignatures::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut sha: Option<[u8; 32]> = None;
        let mut hex: Option<Vec<u8>> = None;
        let mut class = ThreatClass::Suspicious;
        let mut severity = Severity::High;
        let mut name = String::new();
        let mut parsing_name = false;
        for tok in line.split_whitespace() {
            if parsing_name {
                name.push(' ');
                name.push_str(tok);
                continue;
            }
            if let Some(v) = tok.strip_prefix("sha256=") {
                if let Some(bytes) = decode_hex(v) {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&bytes);
                        sha = Some(arr);
                    }
                }
            } else if let Some(v) = tok.strip_prefix("hex=") {
                hex = decode_hex(v);
            } else if let Some(v) = tok.strip_prefix("class=") {
                if let Some(c) = ThreatClass::from_key(v) {
                    class = c;
                }
            } else if let Some(v) = tok.strip_prefix("severity=") {
                if let Some(s) = parse_severity(v) {
                    severity = s;
                }
            } else if let Some(v) = tok.strip_prefix("name=") {
                name.push_str(v);
                parsing_name = true;
            }
        }
        if name.is_empty() {
            name = "Custom local signature".into();
        }
        if let Some(hash) = sha {
            pack.hashes.push(HashSig {
                hash,
                class,
                severity,
                name,
            });
        } else if let Some(bytes) = hex {
            if bytes.len() >= 4 {
                pack.hexes.push(HexSig {
                    bytes,
                    class,
                    severity,
                    name,
                });
            }
        }
    }
    pack
}

pub fn load_custom_signatures(homes: &[(String, PathBuf)]) -> CustomSignatures {
    let mut pack = CustomSignatures::default();
    let mut paths = vec![PathBuf::from("/etc/yata-guard/signatures.conf")];
    for (_, home) in homes {
        paths.push(home.join(".config/yata-guard/signatures.conf"));
    }
    for path in paths {
        if let Some(text) = util::read_capped(&path, 256 * 1024) {
            let extra = parse_signature_pack(&text);
            pack.hashes.extend(extra.hashes);
            pack.hexes.extend(extra.hexes);
        }
    }
    pack
}

pub fn scan_byte_signatures(bytes: &[u8], custom: &CustomSignatures, hits: &mut Vec<ContentHit>) {
    if bytes.len() >= EICAR_SIG.len() && find_subslice(bytes, EICAR_SIG) {
        super::merge_hit(
            hits,
            ContentHit::new(
                "eicar-test",
                ThreatClass::Virus,
                Severity::Critical,
                "EICAR antivirus test signature",
            ),
        );
    }
    for sig in &custom.hexes {
        if find_subslice(bytes, &sig.bytes) {
            super::merge_hit(
                hits,
                ContentHit::new(
                    format!("custom-hex:{}", sig.name),
                    sig.class,
                    sig.severity,
                    format!("matched local byte signature '{}'", sig.name),
                ),
            );
        }
    }
}

pub fn scan_hash_signatures(bytes: &[u8], custom: &CustomSignatures, hits: &mut Vec<ContentHit>) {
    let digest = sha256(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    if hex == EICAR_SHA256 {
        super::merge_hit(
            hits,
            ContentHit::new(
                "eicar-test",
                ThreatClass::Virus,
                Severity::Critical,
                "EICAR antivirus test signature",
            ),
        );
    }
    for sig in &custom.hashes {
        if sig.hash == digest {
            super::merge_hit(
                hits,
                ContentHit::new(
                    format!("custom-hash:{}", sig.name),
                    sig.class,
                    sig.severity,
                    format!("matched local SHA-256 signature '{}'", sig.name),
                ),
            );
        }
    }
}

/// Pure-Rust SHA-256 (FIPS 180-4), used for hash signatures.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let compress = |h: &mut [u32; 8], block: &[u8]| {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };
    let mut chunks = data.chunks_exact(64);
    for block in &mut chunks {
        compress(&mut h, block);
    }
    let rem = chunks.remainder();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let pad_len = if rem.len() < 56 { 64 } else { 128 };
    tail[pad_len - 8..pad_len].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &tail[..64]);
    if pad_len == 128 {
        compress(&mut h, &tail[64..128]);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in sha256(data) {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Scan a process command line or environment blob with all content rules.
pub fn scan_command_line(line: &str, hits: &mut Vec<ContentHit>) {
    let lower = line.to_ascii_lowercase();
    match_text(&lower, false, hits);
}
