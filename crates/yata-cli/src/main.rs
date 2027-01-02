//! Yata Guard command-line scanner. Scans are read-only; `fix` and `disable`
//! apply system changes only when explicitly requested. `protection` commands
//! talk to the privileged `yata-guardd` real-time protection service over its
//! local Unix socket; read-only queries work as a normal user and mutations are
//! re-executed with administrator rights.

use clap::{Args, Parser, Subcommand};
use std::fmt::Write as _;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use yata_core::checks::Check;
use yata_core::context::ActivityUpdate;
use yata_core::model::{Category, Grade, ScanReport, Status};
use yata_core::service::{socket_request, Decision, ServicePaths, ServiceRequest, ServiceResponse};
use yata_core::util;
use yata_core::{all_checks, run_scan, ScanContext};

mod platform;

#[derive(Parser)]
#[command(
    name = "yata-cli",
    version,
    about = "Yata Guard - Linux security checks, diagnostics, remediation and real-time protection"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Run in background daemon mode
    #[arg(long)]
    daemon: bool,
    /// Daemon polling interval in seconds
    #[arg(long, default_value_t = 5)]
    interval: u64,
    /// Daemon auto-quarantine flag
    #[arg(long)]
    auto_quarantine: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Run the security scan (default when no command is given)
    Scan(ScanArgs),
    /// List every check with its identifier and severity
    List(ListArgs),
    /// Explain why a check exists and how to remediate it
    Explain { id: String },
    /// Apply automated hardening / fix for a security finding
    Fix { id: String },
    /// Disable a protection control / revert its automated hardening
    Disable { id: String },
    /// Apply pending system package updates through the distribution's package manager
    Update,
    /// Run the active background daemon monitor
    Daemon(DaemonArgs),
    /// Control the privileged real-time protection service (yata-guardd)
    Protection {
        #[command(subcommand)]
        action: ProtectionAction,
    },
    /// Restore a quarantined item (rollback)
    Restore { id: String },
    /// Manage the native host firewall policy and inspect connections
    Firewall {
        #[command(subcommand)]
        action: platform::FirewallAction,
    },
    /// Manage web blocklists, hosts integration, download scanning and hijack checks
    Web {
        #[command(subcommand)]
        action: platform::WebAction,
    },
    /// Manage ransomware canaries and backups / restore files
    Ransomware {
        #[command(subcommand)]
        action: platform::RansomwareAction,
    },
    /// Manage file integrity monitoring config, baselines and scans
    Fim {
        #[command(subcommand)]
        action: platform::FimAction,
    },
    /// Evaluate CIS-style compliance controls from a scan or report
    Compliance {
        #[command(subcommand)]
        action: platform::ComplianceAction,
    },
    /// Verify, apply and create signed reputation feed packs
    Feed {
        #[command(subcommand)]
        action: platform::FeedAction,
    },
    /// Verify signed offline update packs
    Updates {
        #[command(subcommand)]
        action: platform::UpdatesAction,
    },
    /// Stage, list, delete and upload malware samples
    Samples {
        #[command(subcommand)]
        action: platform::SamplesAction,
    },
    /// Manage scheduled automation tasks
    Schedule {
        #[command(subcommand)]
        action: platform::ScheduleAction,
    },
    /// Export protection events for SIEM ingestion
    Export {
        #[command(subcommand)]
        action: platform::ExportAction,
    },
    /// Configure the local automation API and token
    Api {
        #[command(subcommand)]
        action: platform::ApiAction,
    },
    /// Configure signed webhook delivery
    Webhook {
        #[command(subcommand)]
        action: platform::WebhookAction,
    },
}

#[derive(Subcommand)]
enum ProtectionAction {
    /// Show real-time protection service status
    Status,
    /// Show recent protection events
    Events {
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
    /// Show pending allow/block decisions
    Pending,
    /// Add a path to the allow list
    Allow { path: String },
    /// Add a path to the block list
    Block { path: String },
    /// Remove a path from the block list
    Unblock { path: String },
    /// Remove a path from the allow list
    RemoveAllow { path: String },
    /// Answer a pending prompt (allow-once, allow-persistent, block, defer)
    Respond {
        id: String,
        #[arg(value_parser = ["allow-once", "allow-persistent", "block", "defer"])]
        decision: String,
    },
    /// Undo a recent automatically or manually blocked execution
    Undo { id: String },
    /// Pause real-time protection enforcement
    Pause,
    /// Resume real-time blocking
    Resume,
    /// Scan one file through the protection service
    Scan { path: String },
}

#[derive(Args, Default)]
struct DaemonArgs {
    /// Polling interval in seconds
    #[arg(long, default_value_t = 5)]
    interval: u64,
    /// Automatically quarantine detected anomalous threats
    #[arg(long)]
    auto_quarantine: bool,
}

#[derive(Args, Default)]
struct ScanArgs {
    /// Print the complete report as JSON
    #[arg(long)]
    json: bool,
    /// Ask for administrator approval and include privileged checks
    #[arg(long)]
    elevated: bool,
    /// Limit to one category (system, access, updates, persistence, network, devices, integrity, diagnostics, malware, exposure)
    #[arg(long)]
    category: Option<String>,
    /// Limit to specific check IDs (repeatable)
    #[arg(long = "check", value_name = "ID")]
    checks: Vec<String>,
    /// Show evidence details for every check
    #[arg(short, long)]
    verbose: bool,
    /// Disable colored output
    #[arg(long)]
    no_color: bool,
    /// Also write the JSON report to this file
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Overall scan budget in seconds
    #[arg(long, default_value_t = 120)]
    timeout: u64,
    /// Use Deep scan: exhaustive recursive file, archive, document, process
    /// and persistence inspection for malware. Omit for the quick scan.
    #[arg(long)]
    deep: bool,
}

#[derive(Args)]
struct ListArgs {
    #[arg(long)]
    json: bool,
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("yata-cli: {message}");
            1
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> Result<i32, String> {
    if cli.daemon {
        return run_daemon(DaemonArgs {
            interval: cli.interval,
            auto_quarantine: cli.auto_quarantine,
        });
    }
    match cli.command.unwrap_or(Command::Scan(ScanArgs::default())) {
        Command::List(args) => {
            let checks = all_checks();
            let mut out = String::new();
            if args.json {
                let metas: Vec<_> = checks.iter().map(|c| c.meta()).collect();
                let text = serde_json::to_string_pretty(&metas).map_err(|e| e.to_string())?;
                let _ = writeln!(out, "{text}");
            } else {
                let _ = writeln!(out, "ID        CATEGORY    SEVERITY PRIVILEGE   TITLE");
                for check in &checks {
                    let m = check.meta();
                    let _ = writeln!(
                        out,
                        "{:<9} {:<11} {:<8} {:<11} {}",
                        m.id,
                        m.category.label(),
                        m.severity.label(),
                        if m.privilege == yata_core::Privilege::Root {
                            "admin"
                        } else {
                            "user"
                        },
                        m.title
                    );
                }
                let _ = writeln!(
                    out,
                    "\n{} checks in total. Run `yata-cli scan` to evaluate them.",
                    checks.len()
                );
            }
            write_stdout(&out);
            Ok(0)
        }
        Command::Explain { id } => {
            let checks = all_checks();
            let Some(check) = checks
                .iter()
                .find(|c| c.meta().id.eq_ignore_ascii_case(&id))
            else {
                return Err(format!("unknown check id `{id}`; try `yata-cli list`"));
            };
            let m = check.meta();
            let mut out = String::new();
            let _ = writeln!(out, "{}  {}", m.id, m.title);
            let _ = writeln!(
                out,
                "Category: {}   Severity: {}   Privilege: {}",
                m.category.label(),
                m.severity.label(),
                if m.privilege == yata_core::Privilege::Root {
                    "administrator"
                } else {
                    "normal user"
                }
            );
            let _ = writeln!(out, "\nWhy it matters\n  {}", m.why);
            let _ = writeln!(out, "\nHow to fix it\n  {}", m.remediation);
            if !m.references.is_empty() {
                let _ = writeln!(out, "\nReferences");
                for r in m.references {
                    let _ = writeln!(out, "  {r}");
                }
            }
            if !m.tags.is_empty() {
                let _ = writeln!(out, "\nTags: {}", m.tags.join(", "));
            }
            write_stdout(&out);
            Ok(0)
        }
        Command::Fix { id } => {
            if !util::is_root() {
                return reexec_root("fix", Some(&id));
            }
            let outcome = yata_core::remediate::remediate_detailed(&id);
            report_outcome(&outcome);
            Ok(exit_code_for(&outcome))
        }
        Command::Disable { id } => {
            if !util::is_root() {
                return reexec_root("disable", Some(&id));
            }
            let outcome = yata_core::remediate::disable_detailed(&id);
            report_outcome(&outcome);
            Ok(exit_code_for(&outcome))
        }
        Command::Update => {
            if !util::is_root() {
                return reexec_root("update", None);
            }
            let outcome = yata_core::remediate::apply_system_updates();
            report_outcome(&outcome);
            Ok(exit_code_for(&outcome))
        }
        Command::Daemon(args) => run_daemon(args),
        Command::Protection { action } => run_protection(action),
        Command::Restore { id } => {
            let store = yata_core::quarantine::default_store();
            store.ensure_dir().map_err(|e| e.to_string())?;
            let restored = store.restore(&id)?;
            if restored {
                println!("Successfully restored quarantined item: {id}");
            } else {
                println!("Item {id} was not active or could not be restored.");
            }
            Ok(0)
        }
        Command::Firewall { action } => platform::run_firewall(action),
        Command::Web { action } => platform::run_web(action),
        Command::Ransomware { action } => platform::run_ransomware(action),
        Command::Fim { action } => platform::run_fim(action),
        Command::Compliance { action } => platform::run_compliance(action),
        Command::Feed { action } => platform::run_feed(action),
        Command::Updates { action } => platform::run_updates(action),
        Command::Samples { action } => platform::run_samples(action),
        Command::Schedule { action } => platform::run_schedule(action),
        Command::Export { action } => platform::run_export(action),
        Command::Api { action } => platform::run_api(action),
        Command::Webhook { action } => platform::run_webhook(action),
        Command::Scan(args) => {
            if args.elevated && !util::is_root() {
                return reexec_elevated(&args);
            }
            run_scan_cli(args)
        }
    }
}

fn reexec_elevated(args: &ScanArgs) -> Result<i32, String> {
    if !util::have("pkexec") {
        return Err("--elevated needs polkit's pkexec, which is not installed. Try: sudo yata-cli scan --elevated".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new("pkexec");
    cmd.arg(exe).arg("scan").arg("--elevated");
    if args.json {
        cmd.arg("--json");
    }
    if args.verbose {
        cmd.arg("--verbose");
    }
    if args.no_color {
        cmd.arg("--no-color");
    }
    if args.deep {
        cmd.arg("--deep");
    }
    if let Some(category) = &args.category {
        cmd.arg("--category").arg(category);
    }
    for id in &args.checks {
        cmd.arg("--check").arg(id);
    }
    if let Some(output) = &args.output {
        cmd.arg("--output").arg(output);
    }
    cmd.arg("--timeout").arg(args.timeout.to_string());
    let status = cmd
        .status()
        .map_err(|e| format!("could not start pkexec: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

fn run_scan_cli(args: ScanArgs) -> Result<i32, String> {
    let category_filter = match &args.category {
        Some(raw) => Some(parse_category(raw)?),
        None => None,
    };

    let selected: Vec<Box<dyn Check>> = all_checks()
        .into_iter()
        .filter(|check| {
            let m = check.meta();
            if category_filter.is_some_and(|c| m.category != c) {
                return false;
            }
            if !args.checks.is_empty()
                && !args.checks.iter().any(|id| id.eq_ignore_ascii_case(m.id))
            {
                return false;
            }
            true
        })
        .collect();

    if selected.is_empty() {
        return Err("no checks matched the requested filters".into());
    }

    let mut ctx = ScanContext::new(
        Duration::from_secs(5),
        Duration::from_secs(args.timeout.max(5)),
    );
    ctx.verbose = args.verbose;
    ctx.set_deep(args.deep);
    if !args.json && std::io::stderr().is_terminal() {
        let activity: yata_core::context::ActivityFn = Arc::new(move |update: ActivityUpdate| {
            let line = format!(
                "yata scan: {} · {} files ({} bytes)",
                update.check_id,
                update.files,
                yata_core::util::human_bytes(update.bytes)
            );
            let mut stderr = std::io::stderr();
            let _ = write!(stderr, "\r{}", line);
            let _ = stderr.flush();
        });
        ctx.activity = Some(activity);
    }
    let report = run_scan(&selected, &ctx, None);
    if !args.json && std::io::stderr().is_terminal() {
        // Clear the live progress line before the report.
        let mut stderr = std::io::stderr();
        let _ = write!(stderr, "\r\x1b[2K");
        let _ = stderr.flush();
    }

    if let Some(path) = &args.output {
        util::write_atomic(path, &report.to_json_pretty())
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    }

    if args.json {
        write_stdout(&format!("{}\n", report.to_json_pretty()));
    } else {
        let color = !args.no_color
            && std::env::var_os("NO_COLOR").is_none()
            && std::io::stdout().is_terminal();
        let mut text = render_human(&report, args.verbose, color);
        if let Some(path) = &args.output {
            let _ = write!(text, "\nJSON report written to {}\n", path.display());
        }
        write_stdout(&text);
    }

    let counts = &report.summary.counts;
    Ok(if counts.fail > 0 {
        2
    } else if counts.warning > 0 || counts.error > 0 {
        1
    } else {
        0
    })
}

/// Write to stdout, tolerating a closed pipe (for example `yata-cli list | head`).
fn write_stdout(text: &str) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(text.as_bytes());
    let _ = lock.flush();
}

fn parse_category(raw: &str) -> Result<Category, String> {
    let needle = raw.to_lowercase();
    Category::ALL
        .into_iter()
        .find(|c| {
            c.label().eq_ignore_ascii_case(&needle) || c.short().eq_ignore_ascii_case(&needle)
        })
        .ok_or_else(|| {
            let choices: Vec<String> = Category::ALL
                .iter()
                .map(|c| c.short().to_string())
                .collect();
            format!(
                "unknown category `{raw}`; choose one of: {}",
                choices.join(", ")
            )
        })
}

struct Paint {
    on: bool,
}

impl Paint {
    fn wrap(&self, code: &str, text: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn bold(&self, text: &str) -> String {
        self.wrap("1", text)
    }
    fn dim(&self, text: &str) -> String {
        self.wrap("2", text)
    }
    fn green(&self, text: &str) -> String {
        self.wrap("32", text)
    }
    fn amber(&self, text: &str) -> String {
        self.wrap("33", text)
    }
    fn red(&self, text: &str) -> String {
        self.wrap("31", text)
    }
    fn cyan(&self, text: &str) -> String {
        self.wrap("36", text)
    }
    fn status(&self, status: Status) -> String {
        match status {
            Status::Pass => self.green("PASS"),
            Status::Info => self.cyan("INFO"),
            Status::Warning => self.amber("WARN"),
            Status::Fail => self.red("FAIL"),
            Status::Skipped => self.dim("SKIP"),
            Status::Error => self.red("ERR "),
        }
    }
}

fn render_human(report: &ScanReport, verbose: bool, color: bool) -> String {
    let p = Paint { on: color };
    let s = &report.summary;
    let host = &report.host;
    let mut out = String::new();

    out.push_str(&p.bold(&format!(
        "Yata Guard {}  ·  read-only security check",
        report.version
    )));
    out.push('\n');
    out.push_str(&format!(
        "Host    {} ({}, kernel {}, {})\n",
        host.hostname, host.os_name, host.kernel, host.arch
    ));
    out.push_str(&format!(
        "Time    {}   Duration {} ms   Privilege {}\n",
        p.dim(&report.generated_at),
        s.duration_ms,
        if s.elevated {
            "administrator"
        } else {
            "normal user"
        }
    ));

    let grade_label = s.grade.label();
    let grade_color = match s.grade {
        Grade::A | Grade::B => p.green(grade_label),
        Grade::C | Grade::D => p.amber(grade_label),
        Grade::F => p.red(grade_label),
        Grade::None => p.dim(grade_label),
    };
    out.push('\n');
    out.push_str(&format!(
        "{}  {} / 100  grade {} ({})\n",
        p.bold("Security score"),
        p.bold(&s.score.to_string()),
        grade_color,
        s.verdict
    ));
    out.push_str(&format!(
        "  {} pass  {} review  {} risk  {} info  {} skipped  {} errors\n",
        p.green(&s.counts.pass.to_string()),
        p.amber(&s.counts.warning.to_string()),
        p.red(&s.counts.fail.to_string()),
        p.cyan(&s.counts.info.to_string()),
        p.dim(&s.counts.skipped.to_string()),
        s.counts.error
    ));

    out.push_str(&p.bold("\nCategories\n"));
    for cat in &s.categories {
        let bar_width = 18usize;
        let filled = ((cat.score as usize * bar_width) / 100).min(bar_width);
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(bar_width - filled));
        let bar_painted = match cat.grade {
            Grade::A | Grade::B => p.green(&bar),
            Grade::C | Grade::D => p.amber(&bar),
            Grade::F => p.red(&bar),
            Grade::None => p.dim(&bar),
        };
        out.push_str(&format!(
            "  {:<11} {:>3} / 100  {}  {}\n",
            cat.category.label(),
            cat.score,
            bar_painted,
            p.dim(cat.category.blurb())
        ));
    }

    out.push('\n');
    for category in Category::ALL {
        let checks: Vec<_> = report
            .checks
            .iter()
            .filter(|r| r.meta.category == category)
            .collect();
        if checks.is_empty() {
            continue;
        }
        out.push_str(&p.bold(&format!(
            "{}  {}",
            category.label(),
            p.dim(&format!("({})", checks.len()))
        )));
        out.push('\n');
        for report_line in checks {
            let m = report_line.meta;
            let o = &report_line.outcome;
            out.push_str(&format!(
                "  [{}] {} {:<34} {}\n",
                p.status(o.status),
                p.dim(m.id),
                m.title,
                o.summary
            ));
            if verbose {
                for detail in &o.details {
                    out.push_str(&format!(
                        "         {:<30} {}\n",
                        p.dim(&detail.label),
                        detail.value
                    ));
                    if let Some(note) = &detail.note {
                        out.push_str(&format!("         {:<30} {}\n", "", p.dim(note)));
                    }
                }
            } else if matches!(o.status, Status::Fail | Status::Warning) && !o.details.is_empty() {
                for detail in o
                    .details
                    .iter()
                    .filter(|d| matches!(d.status, Status::Fail | Status::Warning))
                    .take(3)
                {
                    let line = format!("{}: {}", detail.label, detail.value);
                    out.push_str(&format!("         {} {}\n", p.dim("·"), line));
                }
            }
        }
        out.push('\n');
    }

    let mut attention = Vec::new();
    for line in &report.checks {
        if matches!(line.outcome.status, Status::Fail | Status::Warning) {
            let remediation = line
                .outcome
                .remediation
                .as_deref()
                .unwrap_or(line.meta.remediation);
            attention.push((
                line.meta.id,
                line.meta.title,
                remediation,
                line.outcome.status,
            ));
        }
    }
    if !attention.is_empty() {
        out.push_str(&p.bold("Needs attention\n"));
        for (id, title, remediation, status) in attention {
            out.push_str(&format!(
                "  [{}] {} {}\n",
                p.status(status),
                p.dim(id),
                title
            ));
            out.push_str(&format!("      {}\n", wrap_text(remediation, 96, 6)));
        }
        out.push('\n');
    }

    if s.counts.skipped > 0 {
        out.push_str(&p.dim(&format!(
            "{} check(s) skipped. Use --elevated for administrator-only checks, or -v for details.\n",
            s.counts.skipped
        )));
    }
    out.push_str(&p.dim(
        "Score excludes informational and skipped checks. Exit code: 0 clean, 1 review, 2 risk. Report: --json\n",
    ));
    out
}

fn wrap_text(text: &str, width: usize, indent: usize) -> String {
    let mut out = String::new();
    let mut line_len = 0usize;
    for word in text.split_whitespace() {
        if line_len > 0 && line_len + word.len() + 1 > width {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            line_len = 0;
        } else if line_len > 0 {
            out.push(' ');
            line_len += 1;
        }
        out.push_str(word);
        line_len += word.len();
    }
    out
}

fn report_outcome(outcome: &yata_core::remediate::FixOutcome) {
    use yata_core::remediate::FixStatus;
    let tag = match outcome.status {
        FixStatus::Fixed => "SUCCESS",
        FixStatus::PartiallyFixed => "PARTIAL",
        FixStatus::Unverified => "UNVERIFIED",
        FixStatus::Failed => "ERROR",
    };
    let line = format!("[{tag}] {}", outcome.message);
    if outcome.status == FixStatus::Failed {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
}

fn exit_code_for(outcome: &yata_core::remediate::FixOutcome) -> i32 {
    use yata_core::remediate::FixStatus;
    match outcome.status {
        FixStatus::Fixed | FixStatus::PartiallyFixed => 0,
        FixStatus::Unverified => 1,
        FixStatus::Failed => 2,
    }
}

fn reexec_root(subcommand: &str, id: Option<&str>) -> Result<i32, String> {
    let mut args = vec![subcommand];
    if let Some(id) = id {
        args.push(id);
    }
    reexec_root_args(&args)
}

fn reexec_root_args(args: &[&str]) -> Result<i32, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let run = |program: &str| {
        let mut cmd = std::process::Command::new(program);
        cmd.arg(&exe);
        for arg in args {
            cmd.arg(arg);
        }
        cmd.status()
    };
    let label = args.first().copied().unwrap_or("command");
    let status = run("pkexec")
        .or_else(|_| run("sudo"))
        .map_err(|e| format!("Failed to invoke pkexec/sudo for {label}: {e}"))?;
    let code = status.code().unwrap_or(1);
    Ok(if status.success() { 0 } else { code.max(1) })
}

fn parse_protection_decision(raw: &str) -> Result<Decision, String> {
    match raw {
        "allow-once" => Ok(Decision::AllowOnce),
        "allow-persistent" => Ok(Decision::AllowPersistent),
        "block" => Ok(Decision::Block),
        "defer" => Ok(Decision::Defer),
        _ => Err(format!(
            "unknown decision `{raw}`; choose allow-once, allow-persistent, block or defer"
        )),
    }
}

fn service_unavailable(paths: &ServicePaths, err: &str) -> i32 {
    println!(
        "Yata Guard service is not running (socket {})",
        paths.socket_path().display()
    );
    eprintln!("  {err}");
    1
}

fn send_protection_mutation(paths: &ServicePaths, req: ServiceRequest) -> Result<i32, String> {
    match socket_request(paths, &req) {
        Ok(resp) => {
            if resp.ok {
                println!("{}", resp.message);
                Ok(0)
            } else {
                eprintln!("{}", resp.message);
                Ok(1)
            }
        }
        Err(err) => Err(format!(
            "could not reach Yata Guard service at {}: {err}",
            paths.socket_path().display()
        )),
    }
}

fn print_protection_status(resp: &ServiceResponse) {
    if !resp.ok {
        eprintln!("{}", resp.message);
        return;
    }
    let Some(status) = &resp.status else {
        println!("{}", resp.message);
        return;
    };
    let mut out = String::new();
    let _ = writeln!(out, "Yata Guard real-time protection");
    let _ = writeln!(
        out,
        "  State: {} ({})",
        if status.paused { "paused" } else { "running" },
        if status.healthy {
            "healthy"
        } else {
            "unhealthy"
        }
    );
    let _ = writeln!(out, "  Mode: {}", status.mode.as_str());
    let _ = writeln!(
        out,
        "  PID: {}  Version: {}  Started: {}",
        status.pid, status.version, status.started_at
    );
    let roots = if status.watched_roots.is_empty() {
        "(none)".to_string()
    } else {
        status.watched_roots.join(", ")
    };
    let _ = writeln!(out, "  Watched roots: {roots}");
    let _ = writeln!(
        out,
        "  Events: {}  Blocked: {}  Prompted: {}  Pending: {}",
        status.events_total, status.blocked_total, status.prompted_total, status.pending_count
    );
    if !status.last_event_at.is_empty() {
        let _ = writeln!(out, "  Last event: {}", status.last_event_at);
    }
    if !status.message.is_empty() {
        let _ = writeln!(out, "  Message: {}", status.message);
    }
    write_stdout(&out);
}

fn write_event_line(out: &mut String, event: &yata_core::service::ServiceEvent) {
    let path = if event.path.is_empty() {
        "-"
    } else {
        &event.path
    };
    let _ = write!(
        out,
        "{} {} {} pid={} path={} decision={}{}",
        event.timestamp,
        event.id,
        event.kind,
        event.pid,
        path,
        event.decision,
        if event.undoable { " (undoable)" } else { "" }
    );
    if !event.threat_class.is_empty() || !event.rule.is_empty() {
        let _ = write!(
            out,
            " threat={} rule={}",
            if event.threat_class.is_empty() {
                "-"
            } else {
                &event.threat_class
            },
            if event.rule.is_empty() {
                "-"
            } else {
                &event.rule
            }
        );
    }
    if !event.note.is_empty() {
        let _ = write!(out, " note={}", event.note);
    }
    out.push('\n');
}

fn print_protection_scan(resp: &ServiceResponse) {
    if !resp.ok {
        eprintln!("{}", resp.message);
        return;
    }
    let Some(scan) = &resp.scan else {
        println!("{}", resp.message);
        return;
    };
    let mut out = String::new();
    let _ = writeln!(out, "Verdict: {}", scan.verdict.as_str());
    if scan.hits.is_empty() {
        let _ = writeln!(out, "No threats detected.");
    } else {
        for hit in &scan.hits {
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

fn run_protection(action: ProtectionAction) -> Result<i32, String> {
    let paths = ServicePaths::default_paths();
    match action {
        ProtectionAction::Status => match socket_request(&paths, &ServiceRequest::Status) {
            Ok(resp) => {
                print_protection_status(&resp);
                Ok(if resp.ok { 0 } else { 1 })
            }
            Err(err) => Ok(service_unavailable(&paths, &err)),
        },
        ProtectionAction::Events { limit } => {
            match socket_request(&paths, &ServiceRequest::Events { limit }) {
                Ok(resp) => {
                    if !resp.ok {
                        eprintln!("{}", resp.message);
                        return Ok(1);
                    }
                    let mut out = String::new();
                    if resp.events.is_empty() {
                        out.push_str("No protection events recorded.\n");
                    } else {
                        for event in &resp.events {
                            write_event_line(&mut out, event);
                        }
                    }
                    write_stdout(&out);
                    Ok(0)
                }
                Err(err) => Ok(service_unavailable(&paths, &err)),
            }
        }
        ProtectionAction::Pending => match socket_request(&paths, &ServiceRequest::Pending) {
            Ok(resp) => {
                if !resp.ok {
                    eprintln!("{}", resp.message);
                    return Ok(1);
                }
                let mut out = String::new();
                if resp.pending.is_empty() {
                    out.push_str("No pending decisions.\n");
                } else {
                    for pending in &resp.pending {
                        let _ = writeln!(
                            out,
                            "{} {} path={} pid={} threat={} rule={} severity={} expires_in={}ms",
                            pending.created_at,
                            pending.id,
                            pending.path,
                            pending.pid,
                            if pending.threat_class.is_empty() {
                                "-"
                            } else {
                                &pending.threat_class
                            },
                            if pending.rule.is_empty() {
                                "-"
                            } else {
                                &pending.rule
                            },
                            pending.severity,
                            pending.expires_in_ms
                        );
                    }
                }
                write_stdout(&out);
                Ok(0)
            }
            Err(err) => Ok(service_unavailable(&paths, &err)),
        },
        ProtectionAction::Scan { path } => {
            match socket_request(&paths, &ServiceRequest::ScanPath { path }) {
                Ok(resp) => {
                    print_protection_scan(&resp);
                    Ok(if resp.ok { 0 } else { 1 })
                }
                Err(err) => Ok(service_unavailable(&paths, &err)),
            }
        }
        ProtectionAction::Allow { path } => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "allow", &path]);
            }
            send_protection_mutation(&paths, ServiceRequest::AllowPath { path })
        }
        ProtectionAction::Block { path } => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "block", &path]);
            }
            send_protection_mutation(&paths, ServiceRequest::BlockPath { path })
        }
        ProtectionAction::Unblock { path } => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "unblock", &path]);
            }
            send_protection_mutation(&paths, ServiceRequest::UnblockPath { path })
        }
        ProtectionAction::RemoveAllow { path } => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "remove-allow", &path]);
            }
            send_protection_mutation(&paths, ServiceRequest::RemoveAllow { path })
        }
        ProtectionAction::Respond { id, decision } => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "respond", &id, &decision]);
            }
            let decision = parse_protection_decision(&decision)?;
            send_protection_mutation(&paths, ServiceRequest::Respond { id, decision })
        }
        ProtectionAction::Undo { id } => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "undo", &id]);
            }
            send_protection_mutation(&paths, ServiceRequest::Undo { id })
        }
        ProtectionAction::Pause => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "pause"]);
            }
            send_protection_mutation(&paths, ServiceRequest::Pause)
        }
        ProtectionAction::Resume => {
            if !util::is_root() {
                return reexec_root_args(&["protection", "resume"]);
            }
            send_protection_mutation(&paths, ServiceRequest::Resume)
        }
    }
}

fn run_daemon(args: DaemonArgs) -> Result<i32, String> {
    let activity_log = yata_core::activity::ActivityLog::default_log();
    let quarantine_store = yata_core::quarantine::default_store();
    let _ = quarantine_store.ensure_dir();
    let audit_path = yata_core::quarantine::default_store_dir().join("audit.jsonl");

    let startup_msg = format!(
        "Daemon started (interval: {}s, auto_quarantine: {})",
        args.interval, args.auto_quarantine
    );
    println!("{startup_msg}");
    let _ = activity_log.record("system", "info", "Yata Guard Daemon", &startup_msg, "");
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&audit_path)
    {
        let _ = writeln!(file, "{} {}", yata_core::util::now_iso(), startup_msg);
    }

    let mut prev = yata_core::daemon::capture_snapshot();

    loop {
        std::thread::sleep(Duration::from_secs(args.interval.max(1)));
        let curr = yata_core::daemon::capture_snapshot();
        let deltas = yata_core::daemon::check_deltas(&prev, &curr);

        for delta in deltas {
            let summary = format!("Daemon event: {delta}");
            println!("[{}] {summary}", yata_core::util::now_iso());
            let _ = activity_log.record("threat", "warning", "Yata Guard Daemon", &summary, "");
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&audit_path)
            {
                let _ = writeln!(file, "{} {}", yata_core::util::now_iso(), summary);
            }
        }

        prev = curr;
    }
}
