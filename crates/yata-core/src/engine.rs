//! Parallel, bounded scan runner.
//!
//! Resource policy: at most four worker threads, one check per thread at a
//! time, a ten second per-check deadline and a hard overall deadline. External
//! commands are capped and killed on timeout. Nothing here allocates per byte
//! of output.

use crate::checks::Check;
use crate::context::{with_check_deadline, ScanContext};
use crate::model::{CheckOutcome, CheckReport, Privilege, ScanReport, Status, Summary};
use crate::util;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

pub type Progress<'a> = &'a (dyn Fn(CheckReport) + Sync);

/// Run every check and return a complete report.
///
/// `progress` is invoked from worker threads as each check finishes; the GUI
/// forwards those events to the UI thread. Results are always returned in
/// registry order regardless of completion order.
pub fn run_scan(
    checks: &[Box<dyn Check>],
    ctx: &ScanContext,
    progress: Option<Progress<'_>>,
) -> ScanReport {
    let started = Instant::now();
    let total = checks.len();
    let results: Vec<Mutex<Option<CheckReport>>> = (0..total).map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);

    let workers = ctx.host.cpu_threads.clamp(1, 4).min(total.max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if ctx.cancelled() {
                    break;
                }
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= total {
                    break;
                }
                let check = &checks[index];
                let meta = check.meta();
                let check_started = Instant::now();
                let outcome = if meta.privilege == Privilege::Root && !ctx.root {
                    CheckOutcome::skipped(format!(
                        "Needs administrator rights: {}",
                        meta.title.to_lowercase()
                    ))
                    .with_remediation(
                        "Run `yata-cli scan --elevated`, or start the Yata Guard desktop app as administrator, to include privileged checks.",
                    )
                } else {
                    let deadline = (Instant::now() + ctx.check_timeout).min(ctx.overall_deadline);
                    with_check_deadline(deadline, || check.run(ctx))
                };
                let report = CheckReport {
                    meta,
                    outcome,
                    duration_ms: check_started.elapsed().as_millis() as u64,
                };
                if let Some(callback) = progress {
                    callback(report.clone());
                }
                if let Some(slot) = results.get(index) {
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(report);
                    }
                }
            });
        }
    });

    let mut reports = Vec::with_capacity(total);
    for (index, slot) in results.into_iter().enumerate() {
        let report = slot.into_inner().ok().flatten().unwrap_or_else(|| {
            let meta = checks[index].meta();
            CheckReport {
                meta,
                outcome: if ctx.cancelled() {
                    CheckOutcome::skipped("Scan stopped before this check ran")
                } else {
                    CheckOutcome::error("Check did not produce a result")
                },
                duration_ms: 0,
            }
        });
        reports.push(report);
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    let summary = Summary::compute(&reports, duration_ms, ctx.root);
    ScanReport {
        tool: "Yata Guard",
        version: crate::VERSION,
        generated_at: util::now_iso(),
        host: ctx.host.clone(),
        summary,
        checks: reports,
    }
}

/// Convenience used by tests and embedders: run everything with default limits.
pub fn scan_default() -> ScanReport {
    let checks = crate::checks::all_checks();
    let ctx = ScanContext::new(
        std::time::Duration::from_secs(4),
        std::time::Duration::from_secs(120),
    );
    run_scan(&checks, &ctx, None)
}

/// Number of checks that would actually be scored on this host.
pub fn scored_count(report: &ScanReport) -> usize {
    report
        .checks
        .iter()
        .filter(|r| r.outcome.status.counts_toward_score())
        .count()
}

/// Status text for a report headline.
pub fn headline(report: &ScanReport) -> String {
    let s = &report.summary;
    match s.grade {
        crate::model::Grade::None => "No checks produced a score".into(),
        _ => format!(
            "{} - {} / 100 ({} critical, {} to review)",
            s.grade.label(),
            s.score,
            s.counts.critical_failures,
            s.counts.warning
        ),
    }
}

/// True when at least one check failed.
pub fn has_failures(report: &ScanReport) -> bool {
    report
        .checks
        .iter()
        .any(|r| r.outcome.status == Status::Fail)
}
