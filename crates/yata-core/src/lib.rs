//! Yata Guard core: a small, dependency-light Linux security scan engine.
//!
//! The crate is deliberately split into three layers:
//!
//! * [`model`] - plain data types shared by the CLI, GUI and report writers.
//! * [`context`] - the read-only environment a check is allowed to touch.
//! * [`checks`] - one module per security domain, each exposing [`Check`] impls.
//!
//! Everything here is read-only. Checks never modify the system; remediation is
//! guidance for the operator, not automatic action. That keeps a first scan safe
//! to run on a machine you care about.

pub mod checks;
pub mod context;
pub mod engine;
pub mod model;
pub mod util;

pub use checks::all_checks;
pub use context::{HostInfo, ScanContext};
pub use engine::run_scan;
pub use model::{
    Category, CheckMeta, CheckOutcome, CheckReport, Detail, Grade, Privilege, ScanReport, Severity,
    Status, Summary,
};

/// Version reported in scan output and the about screen.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
