//! Check implementations, grouped by security domain.

use crate::context::ScanContext;
use crate::model::{CheckMeta, CheckOutcome};

pub mod access;
pub mod devices;
pub mod diagnostics;
pub mod exposure;
pub mod integrity;
pub mod malware;
pub mod network;
pub mod persistence;
pub mod system;
pub mod updates;

/// A single read-only security check.
pub trait Check: Send + Sync {
    fn meta(&self) -> &'static CheckMeta;
    fn run(&self, ctx: &ScanContext) -> CheckOutcome;
}

/// Generates the unit struct + trait impl boilerplate. Each module still owns
/// the actual `run` function so checks stay easy to read and test.
#[macro_export]
macro_rules! declare_check {
    ($ty:ident, $run:path, $meta:expr) => {
        pub struct $ty;

        impl $crate::checks::Check for $ty {
            fn meta(&self) -> &'static $crate::model::CheckMeta {
                static META: $crate::model::CheckMeta = $meta;
                &META
            }

            fn run(&self, ctx: &$crate::context::ScanContext) -> $crate::model::CheckOutcome {
                $run(ctx)
            }
        }
    };
}

/// Small helper for checks made of several sub-findings.
#[derive(Default)]
pub(crate) struct Tally {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub skipped: usize,
}

impl Tally {
    pub fn record(&mut self, status: crate::model::Status) {
        match status {
            crate::model::Status::Pass => self.pass += 1,
            crate::model::Status::Warning => self.warn += 1,
            crate::model::Status::Fail => self.fail += 1,
            _ => self.skipped += 1,
        }
    }

    pub fn status(&self) -> crate::model::Status {
        use crate::model::Status;
        if self.fail > 0 {
            Status::Fail
        } else if self.warn > 0 {
            Status::Warning
        } else if self.pass > 0 {
            Status::Pass
        } else {
            Status::Skipped
        }
    }

    pub fn summary(&self, subject: &str) -> String {
        if self.fail > 0 {
            format!(
                "{} of {} {} need attention",
                self.fail,
                self.pass + self.warn + self.fail,
                subject
            )
        } else if self.warn > 0 {
            format!(
                "{} of {} {} could be tightened",
                self.warn,
                self.pass + self.warn,
                subject
            )
        } else if self.pass > 0 {
            format!("All {} {} are in place", self.pass, subject)
        } else {
            format!("No {subject} could be evaluated")
        }
    }
}

/// The full check registry. Order is the display order in the UI.
/// The full check registry. Order is the display order in the UI.
pub fn all_checks() -> Vec<Box<dyn Check>> {
    vec![
        // Malware
        Box::new(malware::HiddenExecutables),
        Box::new(malware::MalwareProcesses),
        Box::new(malware::ClamScan),
        Box::new(malware::YaraScan),
        Box::new(malware::RansomwareIndicators),
        Box::new(malware::BloatwareTelemetry),
        // Exposure
        Box::new(exposure::AttackSurface),
        Box::new(exposure::PolkitRules),
        Box::new(exposure::SensitiveConfig),
        // System
        Box::new(system::KernelMemory),
        Box::new(system::NetworkSysctl),
        Box::new(system::FilesystemProtection),
        Box::new(system::MandatoryAccessControl),
        Box::new(system::SecureBoot),
        Box::new(system::KernelTaint),
        // Access
        Box::new(access::Firewall),
        Box::new(access::SshHardening),
        Box::new(access::Accounts),
        Box::new(access::AuthFilePermissions),
        Box::new(access::SudoPolicy),
        Box::new(access::LoginPolicy),
        // Updates
        Box::new(updates::AutoUpdates),
        Box::new(updates::PendingUpdates),
        Box::new(updates::SupportWindow),
        Box::new(updates::MalwareScanner),
        Box::new(updates::Repositories),
        Box::new(updates::ClockSync),
        // Persistence
        Box::new(persistence::Autostart),
        Box::new(persistence::ScheduledTasks),
        Box::new(persistence::ShellStartup),
        Box::new(persistence::SuspiciousProcesses),
        Box::new(persistence::LinkerHijack),
        Box::new(persistence::SystemdUnits),
        // Network
        Box::new(network::ListeningServices),
        Box::new(network::HostsAndProxy),
        Box::new(network::DnsConfig),
        Box::new(network::DockerSocket),
        Box::new(network::RemoteDesktop),
        // Devices
        Box::new(devices::UsbGuard),
        Box::new(devices::ConnectedUsb),
        Box::new(devices::RemovableMedia),
        Box::new(devices::UdevRules),
        // Integrity
        Box::new(integrity::SuidBinaries),
        Box::new(integrity::WorldWritable),
        Box::new(integrity::SshHostKeys),
        Box::new(integrity::RootkitArtifacts),
        Box::new(integrity::TempExecutables),
        Box::new(integrity::PackageIntegrity),
        Box::new(integrity::FilesystemErrorSignals),
        // Diagnostics
        Box::new(diagnostics::DiskSpace),
        Box::new(diagnostics::MemoryPressure),
        Box::new(diagnostics::FailedUnits),
        Box::new(diagnostics::AuthAnomalies),
        Box::new(diagnostics::JournalHealth),
    ]
}
