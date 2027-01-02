//! Yata Guard core: a small, dependency-light Linux security scan engine.
//!
//! The crate is deliberately split into four layers:
//!
//! * [`model`] - plain data types shared by the CLI, GUI and report writers.
//! * [`context`] - the read-only environment a check is allowed to touch.
//! * [`checks`] - one module per security domain, each exposing [`Check`] impls.
//! * [`remediate`] - explicit, user-initiated fixes (never run automatically).
//!
//! Scans are strictly read-only. The system is changed only when the operator
//! explicitly asks for a fix (`yata-cli fix <ID>` or the GUI Fix button), and
//! every fix requires administrator privileges and confirmation.

pub mod activity;
pub mod api;
pub mod apps;
pub mod checks;
pub mod compliance;
pub mod context;
pub mod cve;
pub mod daemon;
pub mod engine;
pub mod feed;
pub mod fim;
pub mod firewall;
pub mod model;
pub mod quarantine;
pub mod ransomware;
pub mod realtime;
pub mod remediate;
pub mod schedule;
pub mod service;
pub mod startup;
pub mod threat;
pub mod updates_feed;
pub mod util;
pub mod web;

pub use checks::all_checks;
pub use context::{HostInfo, ScanContext};
pub use engine::run_scan;
pub use model::{
    Category, CheckMeta, CheckOutcome, CheckReport, Detail, Grade, Privilege, ScanReport, Severity,
    Status, Summary,
};
pub use remediate::remediate;

/// Version reported in scan output and the about screen.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
