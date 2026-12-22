//! Accounts, authentication, firewall and privilege boundaries.

use crate::checks::Tally;
use crate::context::ScanContext;
use crate::model::{Category, CheckMeta, CheckOutcome, Detail, Privilege, Severity, Status};
use crate::util;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

crate::declare_check!(
    Firewall,
    run_firewall,
    CheckMeta {
        id: "ACC-201",
        title: "Host firewall",
        category: Category::Access,
        severity: Severity::Critical,
        privilege: Privilege::User,
        why: "A firewall is the difference between a service being reachable by the whole coffee shop and being reachable only by you. It is the single highest-value control on a laptop.",
        remediation: "Enable the firewall that ships with your distribution: `sudo ufw enable` on Ubuntu/Zorin, or `sudo systemctl enable --now firewalld`. Allow only the ports you actually use.",
        references: &["https://help.ubuntu.com/community/UFW", "https://firewalld.org/"],
        tags: &["firewall", "ufw", "network"],
    }
);

fn run_firewall(ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut active: Vec<&str> = Vec::new();
    let mut installed_inactive: Vec<&str> = Vec::new();

    let ufw_conf = util::read_text("/etc/ufw/ufw.conf").unwrap_or_default();
    let ufw_enabled = ufw_conf.lines().any(|l| l.trim() == "ENABLED=yes");
    let ufw_active = ufw_enabled || service_active(ctx, "ufw");
    if ufw_active {
        active.push("UFW");
        let policy = util::read_text("/etc/default/ufw")
            .and_then(|t| {
                t.lines()
                    .find(|l| l.starts_with("DEFAULT_INPUT_POLICY"))
                    .and_then(|l| l.split_once('='))
                    .map(|(_, v)| v.trim().trim_matches('"').to_string())
            })
            .unwrap_or_else(|| "unknown".into());
        details.push(
            Detail::new("UFW", "enabled")
                .with_status(Status::Pass)
                .with_note(format!("default inbound policy: {policy}")),
        );
    } else if util::have("ufw") {
        installed_inactive.push("UFW");
        details.push(Detail::new("UFW", "installed but inactive").with_status(Status::Fail));
    }

    if service_active(ctx, "firewalld") {
        active.push("firewalld");
        details.push(Detail::new("firewalld", "active").with_status(Status::Pass));
    } else if util::have("firewall-cmd") {
        installed_inactive.push("firewalld");
        details.push(Detail::new("firewalld", "installed but inactive").with_status(Status::Fail));
    }

    if service_active(ctx, "nftables") {
        active.push("nftables");
        details.push(Detail::new("nftables", "service active").with_status(Status::Pass));
    } else if Path::new("/etc/nftables.conf").exists() {
        installed_inactive.push("nftables");
        details.push(
            Detail::new("nftables", "rules file present, service inactive")
                .with_status(Status::Warning),
        );
    }

    // iptables rules can only be read as root; otherwise look for a saved ruleset.
    if ctx.root {
        let out = ctx.cmd("iptables", &["-S"]);
        if out.ok() {
            let rules = out
                .stdout
                .lines()
                .filter(|l| !l.starts_with("#") && !l.trim().is_empty() && !l.contains("-P "))
                .count();
            if rules > 0 {
                active.push("iptables");
                details.push(
                    Detail::new("iptables", format!("{rules} rules loaded"))
                        .with_status(Status::Pass),
                );
            }
        }
    } else if Path::new("/etc/iptables/rules.v4").exists() {
        details.push(
            Detail::new("iptables", "saved ruleset present")
                .with_status(Status::Info)
                .with_note("run an elevated scan to confirm the rules are loaded"),
        );
    }

    let status = if !active.is_empty() {
        Status::Pass
    } else {
        Status::Fail
    };

    let summary = if !active.is_empty() {
        format!("Firewall active ({})", active.join(", "))
    } else if !installed_inactive.is_empty() {
        format!(
            "{} installed but not running",
            installed_inactive.join(", ")
        )
    } else {
        "No host firewall detected".into()
    };

    if active.is_empty() {
        details.push(
            Detail::new("Exposure", "inbound traffic is not filtered by the host")
                .with_status(Status::Fail)
                .with_note(
                    "your router may help at home, but it does not protect you on public networks",
                ),
        );
    }

    CheckOutcome {
        status,
        summary,
        details,
        remediation: None,
    }
}

crate::declare_check!(
    SshHardening,
    run_ssh,
    CheckMeta {
        id: "ACC-202",
        title: "OpenSSH server configuration",
        category: Category::Access,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "If SSH is installed, it is a full login door to the machine. Password logins are brute-forced constantly by bots; key-only login with no direct root access closes that door.",
        remediation: "In /etc/ssh/sshd_config.d/99-yata.conf set: PermitRootLogin no, PasswordAuthentication no, PermitEmptyPasswords no, MaxAuthTries 4. Then `sudo systemctl restart ssh` and keep an existing session open until you verify key login works.",
        references: &["https://www.ssh.com/academy/ssh/sshd_config"],
        tags: &["ssh", "remote", "brute-force"],
    }
);

fn run_ssh(ctx: &ScanContext) -> CheckOutcome {
    let installed = Path::new("/usr/sbin/sshd").exists()
        || Path::new("/etc/ssh/sshd_config").exists()
        || util::have("sshd");
    if !installed {
        return CheckOutcome::skipped("OpenSSH server is not installed")
            .with(Detail::new("sshd", "not present").with_status(Status::Info));
    }

    let config = load_sshd_config(Path::new("/etc/ssh/sshd_config"));
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut extra_remediation = Vec::new();

    let root_login = config
        .get("permitrootlogin")
        .map(String::as_str)
        .unwrap_or("prohibit-password");
    let root_status = match root_login {
        "no" | "prohibit-password" | "forced-commands-only" => Status::Pass,
        _ => Status::Fail,
    };
    tally.record(root_status);
    details.push(
        Detail::new("PermitRootLogin", root_login)
            .with_status(root_status)
            .with_note("expected no"),
    );
    if root_status == Status::Fail {
        extra_remediation.push("PermitRootLogin no".to_string());
    }

    let password_auth = config
        .get("passwordauthentication")
        .map(String::as_str)
        .unwrap_or("yes");
    let pw_status = if password_auth == "no" {
        Status::Pass
    } else {
        Status::Warning
    };
    tally.record(pw_status);
    details.push(
        Detail::new("PasswordAuthentication", password_auth)
            .with_status(pw_status)
            .with_note(
                "key-only login is strongly preferred on any machine reachable from a network",
            ),
    );
    if pw_status != Status::Pass {
        extra_remediation.push("PasswordAuthentication no".to_string());
    }

    let empty = config
        .get("permitemptypasswords")
        .map(String::as_str)
        .unwrap_or("no");
    let empty_status = if empty == "no" {
        Status::Pass
    } else {
        Status::Fail
    };
    tally.record(empty_status);
    details.push(Detail::new("PermitEmptyPasswords", empty).with_status(empty_status));

    let pubkey = config
        .get("pubkeyauthentication")
        .map(String::as_str)
        .unwrap_or("yes");
    tally.record(if pubkey == "yes" {
        Status::Pass
    } else {
        Status::Warning
    });
    details.push(
        Detail::new("PubkeyAuthentication", pubkey).with_status(if pubkey == "yes" {
            Status::Pass
        } else {
            Status::Warning
        }),
    );

    let max_tries = config
        .get("maxauthtries")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(6);
    let tries_status = if max_tries <= 6 {
        Status::Pass
    } else {
        Status::Warning
    };
    tally.record(tries_status);
    details.push(
        Detail::new("MaxAuthTries", max_tries.to_string())
            .with_status(tries_status)
            .with_note("expected 6 or lower; 4 is a common choice"),
    );

    if let Some(allow) = config
        .get("allowusers")
        .or_else(|| config.get("allowgroups"))
    {
        details.push(
            Detail::new("AllowUsers/AllowGroups", allow)
                .with_status(Status::Pass)
                .with_note("login is limited to an explicit list"),
        );
    }

    let active = service_active(ctx, "ssh") || service_active(ctx, "sshd");
    details.push(
        Detail::new(
            "Service",
            if active {
                "running"
            } else {
                "installed, not running"
            },
        )
        .with_status(Status::Info),
    );

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("SSH settings"),
        details,
        remediation: if extra_remediation.is_empty() {
            None
        } else {
            Some(format!("Set: {}", extra_remediation.join(", ")))
        },
    }
}

crate::declare_check!(
    Accounts,
    run_accounts,
    CheckMeta {
        id: "ACC-203",
        title: "Account integrity",
        category: Category::Access,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "Extra UID 0 accounts, duplicate IDs or passwordless accounts are how attackers keep access after the initial break-in. They are rare on a healthy desktop.",
        remediation: "Remove unknown accounts with `sudo userdel -r name`, lock unused ones with `sudo usermod -L name`, and ensure only root has UID 0.",
        references: &["https://www.cisecurity.org/controls"],
        tags: &["accounts", "uid", "passwd"],
    }
);

fn run_accounts(ctx: &ScanContext) -> CheckOutcome {
    let Some(passwd) = util::read_text("/etc/passwd") else {
        return CheckOutcome::error("Could not read /etc/passwd");
    };
    let mut details = Vec::new();
    let mut tally = Tally::default();

    let mut roots = Vec::new();
    let mut uid_map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut shell_users = Vec::new();
    let mut empty_password = Vec::new();

    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let (name, pass, uid, shell) = (fields[0], fields[1], fields[2], fields[6]);
        let Ok(uid) = uid.parse::<u32>() else {
            continue;
        };
        uid_map.entry(uid).or_default().push(name.to_string());
        if uid == 0 {
            roots.push(name.to_string());
        }
        if pass.is_empty() {
            empty_password.push(name.to_string());
        }
        if uid >= 1000
            && uid != 65534
            && !matches!(
                shell,
                "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | "/usr/bin/false"
            )
        {
            shell_users.push(format!("{name} ({shell})"));
        }
    }

    if roots.len() > 1 {
        tally.record(Status::Fail);
        details.push(
            Detail::new("UID 0 accounts", roots.join(", "))
                .with_status(Status::Fail)
                .with_note("only root should have UID 0"),
        );
    } else {
        tally.record(Status::Pass);
        details.push(Detail::new("UID 0 accounts", "root only").with_status(Status::Pass));
    }

    let duplicates: Vec<String> = uid_map
        .iter()
        .filter(|(uid, names)| **uid != 65534 && names.len() > 1)
        .map(|(uid, names)| format!("{uid}: {}", names.join(", ")))
        .collect();
    if duplicates.is_empty() {
        tally.record(Status::Pass);
        details.push(Detail::new("Duplicate UIDs", "none").with_status(Status::Pass));
    } else {
        tally.record(Status::Warning);
        details.push(
            Detail::new("Duplicate UIDs", duplicates.join("; "))
                .with_status(Status::Warning)
                .with_note("shared IDs break auditing and file ownership"),
        );
    }

    if empty_password.is_empty() {
        tally.record(Status::Pass);
        details.push(Detail::new("Empty password field", "none").with_status(Status::Pass));
    } else {
        tally.record(Status::Fail);
        details.push(
            Detail::new("Empty password field", empty_password.join(", "))
                .with_status(Status::Fail),
        );
    }

    if let Some(shadow) = ctx.needs_root("inspect /etc/shadow for passwordless accounts") {
        details.push(
            Detail::new("Shadow password hashes", "not inspected")
                .with_status(Status::Info)
                .with_note(shadow.summary),
        );
    } else if let Some(shadow) = util::read_text("/etc/shadow") {
        let mut unlocked_empty = Vec::new();
        for line in shadow.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() > 1 && fields[1].is_empty() {
                unlocked_empty.push(fields[0].to_string());
            }
        }
        if unlocked_empty.is_empty() {
            tally.record(Status::Pass);
            details
                .push(Detail::new("Passwordless shadow entries", "none").with_status(Status::Pass));
        } else {
            tally.record(Status::Fail);
            details.push(
                Detail::new("Passwordless shadow entries", unlocked_empty.join(", "))
                    .with_status(Status::Fail),
            );
        }
    }

    if !shell_users.is_empty() {
        details.push(
            Detail::new("Interactive login accounts", shell_users.join(", "))
                .with_status(Status::Info)
                .with_note("review this list; every entry can log in"),
        );
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("account checks"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    AuthFilePermissions,
    run_auth_permissions,
    CheckMeta {
        id: "ACC-204",
        title: "Authentication file permissions",
        category: Category::Access,
        severity: Severity::High,
        privilege: Privilege::User,
        why: "If /etc/shadow or sudoers is readable or writable by the wrong user, password hashes leak or an attacker can grant themselves root.",
        remediation: "Restore standard ownership and modes: `sudo chown root:shadow /etc/shadow && sudo chmod 640 /etc/shadow`, `sudo chmod 440 /etc/sudoers`.",
        references: &["https://wiki.debian.org/Permissions"],
        tags: &["permissions", "shadow", "sudo"],
    }
);

fn run_auth_permissions(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let checks: [(&str, u32); 7] = [
        ("/etc/passwd", 0o644),
        ("/etc/shadow", 0o640),
        ("/etc/group", 0o644),
        ("/etc/gshadow", 0o640),
        ("/etc/sudoers", 0o440),
        ("/etc/ssh/sshd_config", 0o644),
        ("/etc/crontab", 0o644),
    ];
    for (path, max_mode) in checks {
        let Some(facts) = util::facts(path) else {
            details.push(Detail::new(path, "missing").with_status(Status::Info));
            continue;
        };
        let actual = facts.mode & 0o7777;
        let excess = actual & !max_mode & 0o7777;
        let status = if util::is_world_writable(actual) {
            Status::Fail
        } else if excess != 0 {
            Status::Warning
        } else {
            Status::Pass
        };
        tally.record(status);
        details.push(
            Detail::new(
                path,
                format!("{} root:{}", util::mode_string(actual), facts.gid),
            )
            .with_status(status)
            .with_note(format!("expected at most {:o}", max_mode)),
        );
    }

    let sudoers_d = Path::new("/etc/sudoers.d");
    if sudoers_d.is_dir() {
        let mut bad = Vec::new();
        if let Ok(entries) = std::fs::read_dir(sudoers_d) {
            for entry in entries.flatten() {
                if let Some(f) = util::facts(entry.path()) {
                    if util::is_world_writable(f.mode) || util::is_group_writable(f.mode) {
                        bad.push(entry.file_name().to_string_lossy().into_owned());
                    }
                }
            }
        }
        if bad.is_empty() {
            tally.record(Status::Pass);
            details.push(
                Detail::new("/etc/sudoers.d", "no writable drop-ins").with_status(Status::Pass),
            );
        } else {
            tally.record(Status::Fail);
            details.push(
                Detail::new("/etc/sudoers.d", bad.join(", "))
                    .with_status(Status::Fail)
                    .with_note("drop-in files must not be writable by group or others"),
            );
        }
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("authentication files"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    SudoPolicy,
    run_sudo,
    CheckMeta {
        id: "ACC-205",
        title: "Sudo policy",
        category: Category::Access,
        severity: Severity::Medium,
        privilege: Privilege::User,
        why: "Passwordless sudo turns any process running as your user into instant root. It is convenient in scripts, but dangerous on a desktop you also browse the web on.",
        remediation: "Remove NOPASSWD from /etc/sudoers and /etc/sudoers.d. If a script needs it, scope it to one exact command instead of ALL.",
        references: &["https://www.sudo.ws/docs/man/sudoers.man/"],
        tags: &["sudo", "privilege", "nopasswd"],
    }
);

fn run_sudo(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let mut sources = Vec::new();
    if Path::new("/etc/sudoers").exists() {
        sources.push(Path::new("/etc/sudoers").to_path_buf());
    }
    if let Ok(entries) = std::fs::read_dir("/etc/sudoers.d") {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                sources.push(entry.path());
            }
        }
    }

    let mut nopasswd_all = Vec::new();
    let mut nopasswd_scoped = Vec::new();
    let mut readable = 0usize;
    for path in &sources {
        let Some(text) = util::read_text(path) else {
            continue;
        };
        readable += 1;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let lower_line = line.to_lowercase();
            let Some(pos) = lower_line.find("nopasswd:") else {
                continue;
            };
            if line.is_empty() {
                continue;
            }
            // Look only at the command list after NOPASSWD:. "ALL=(ALL)" before
            // it is the run-as field, not a passwordless grant.
            let commands = line[pos + "nopasswd:".len()..].trim();
            let grants_everything = commands.split(',').any(|command| {
                command
                    .split_whitespace()
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case("ALL"))
            });
            if grants_everything {
                nopasswd_all.push(format!("{}: {line}", path.display()));
            } else {
                nopasswd_scoped.push(format!("{}: {line}", path.display()));
            }
        }
    }

    if readable == 0 {
        return CheckOutcome::skipped(
            "Sudo policy files are not readable without administrator rights",
        )
        .with(Detail::new("sudoers", "not inspected").with_status(Status::Info));
    }

    if nopasswd_all.is_empty() && nopasswd_scoped.is_empty() {
        tally.record(Status::Pass);
        details.push(Detail::new("NOPASSWD rules", "none").with_status(Status::Pass));
    } else {
        if !nopasswd_all.is_empty() {
            tally.record(Status::Fail);
            details.push(
                Detail::new("Passwordless full sudo", nopasswd_all.join(" | "))
                    .with_status(Status::Fail),
            );
        }
        if !nopasswd_scoped.is_empty() {
            tally.record(Status::Warning);
            details.push(
                Detail::new("Scoped NOPASSWD rules", nopasswd_scoped.join(" | "))
                    .with_status(Status::Warning)
                    .with_note("review whether each command truly needs to skip the password"),
            );
        }
    }

    for group in ["sudo", "wheel", "admin"] {
        if let Some(members) = group_members(group) {
            if !members.is_empty() {
                details.push(
                    Detail::new(format!("{group} group"), members.join(", "))
                        .with_status(Status::Info)
                        .with_note("these accounts can elevate privileges"),
                );
            }
        }
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("sudo rules"),
        details,
        remediation: None,
    }
}

crate::declare_check!(
    LoginPolicy,
    run_login_policy,
    CheckMeta {
        id: "ACC-206",
        title: "Password and login defaults",
        category: Category::Access,
        severity: Severity::Low,
        privilege: Privilege::User,
        why: "Weak defaults make new accounts easy to crack and can leave private files readable by other users on the machine.",
        remediation: "In /etc/login.defs use UMASK 027, PASS_MAX_DAYS 365, PASS_MIN_LEN 8. In /etc/security/pwquality.conf set minlen = 12 for new passwords.",
        references: &["https://man7.org/linux/man-pages/man5/login.defs.5.html"],
        tags: &["password", "umask", "pam"],
    }
);

fn run_login_policy(_ctx: &ScanContext) -> CheckOutcome {
    let mut details = Vec::new();
    let mut tally = Tally::default();
    let Some(login_defs) = util::read_text("/etc/login.defs") else {
        return CheckOutcome::skipped("Could not read /etc/login.defs");
    };
    let values = parse_key_values(&login_defs);

    let umask = values.get("UMASK").cloned().unwrap_or_else(|| "022".into());
    let umask_ok = umask == "027" || umask == "077" || umask == "0027" || umask == "0077";
    let umask_status = if umask == "000" || umask == "0000" {
        Status::Fail
    } else if umask_ok {
        Status::Pass
    } else {
        Status::Warning
    };
    tally.record(umask_status);
    details.push(
        Detail::new("Default umask", &umask)
            .with_status(umask_status)
            .with_note("027 or stricter keeps new files private"),
    );

    let max_days = values
        .get("PASS_MAX_DAYS")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(99999);
    let max_status = if max_days <= 365 {
        Status::Pass
    } else {
        Status::Warning
    };
    tally.record(max_status);
    details.push(
        Detail::new("PASS_MAX_DAYS", max_days.to_string())
            .with_status(max_status)
            .with_note("99999 means passwords never expire"),
    );

    let min_len = values
        .get("PASS_MIN_LEN")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let min_status = if min_len >= 8 {
        Status::Pass
    } else {
        Status::Warning
    };
    tally.record(min_status);
    details.push(Detail::new("PASS_MIN_LEN", min_len.to_string()).with_status(min_status));

    if let Some(pwquality) = util::read_text("/etc/security/pwquality.conf") {
        let q = parse_key_values(&pwquality);
        if let Some(minlen) = q.get("minlen").and_then(|v| v.parse::<i64>().ok()) {
            let status = if minlen >= 12 {
                Status::Pass
            } else if minlen >= 8 {
                Status::Warning
            } else {
                Status::Fail
            };
            tally.record(status);
            details.push(
                Detail::new("pwquality minlen", minlen.to_string())
                    .with_status(status)
                    .with_note("12 or more is a good desktop default"),
            );
        }
    }

    CheckOutcome {
        status: tally.status(),
        summary: tally.summary("login defaults"),
        details,
        remediation: None,
    }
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

fn parse_key_values(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
            map.insert(key.to_uppercase(), value.trim().to_string());
        }
    }
    map
}

/// Load sshd_config honouring `Include` and OpenSSH's first-value-wins rule.
fn load_sshd_config(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    load_sshd_into(path, &mut map, 0);
    map
}

fn load_sshd_into(path: &Path, map: &mut HashMap<String, String>, depth: usize) {
    if depth > 3 {
        return;
    }
    let Some(text) = util::read_text(path) else {
        return;
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(key) = parts.next() else { continue };
        let value = parts.next().unwrap_or("").trim().trim_matches('"');
        let key = key.to_lowercase();
        if key == "include" {
            for included in expand_ssh_includes(value) {
                load_sshd_into(&included, map, depth + 1);
            }
            continue;
        }
        map.entry(key).or_insert_with(|| value.to_string());
    }
}

fn expand_ssh_includes(pattern: &str) -> Vec<std::path::PathBuf> {
    let path = if pattern.starts_with('/') {
        std::path::PathBuf::from(pattern)
    } else {
        Path::new("/etc/ssh").join(pattern)
    };
    let Some(file_name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    if !file_name.contains('*') {
        return vec![path];
    }
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if simple_glob_match(&name, &file_name) {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    out
}

fn simple_glob_match(name: &str, pattern: &str) -> bool {
    match pattern.split_once('*') {
        Some((prefix, suffix)) => {
            name.len() >= prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix)
        }
        None => name == pattern,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_first_value_wins() {
        let dir = std::env::temp_dir().join("yata-ssh-test");
        let _ = std::fs::create_dir_all(&dir);
        let main = dir.join("sshd_config");
        let dropin = dir.join("99-test.conf");
        std::fs::write(&dropin, "PasswordAuthentication no\nPermitRootLogin no\n").unwrap();
        std::fs::write(
            &main,
            format!("Include {}\nPasswordAuthentication yes\n", dropin.display()),
        )
        .unwrap();
        let map = load_sshd_config(&main);
        assert_eq!(map.get("passwordauthentication").unwrap(), "no");
        assert_eq!(map.get("permitrootlogin").unwrap(), "no");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_matching() {
        assert!(simple_glob_match("99-yata.conf", "*.conf"));
        assert!(simple_glob_match("sshd_config", "sshd_config"));
        assert!(!simple_glob_match("notes.txt", "*.conf"));
    }
}
