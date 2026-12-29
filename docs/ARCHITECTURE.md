# Architecture

Yata Guard is a Cargo workspace with a small, dependency-light core and two
front ends. The core owns every check, every safety limit and the report
schema; the CLI and GUI are presentation layers over the same engine.

```
YataGuard/
├── crates/
│   ├── yata-core/        scan engine, checks, data model, I/O helpers
│   ├── yata-cli/         terminal front end (`yata-cli`)
│   └── yata-gui/         Slint desktop front end (`yata-guard`)
├── docs/                 architecture, check reference, prior art
└── scripts/              documentation generators
```

## Design constraints

1. **Read-only scanning, confirmed remediation.** Checks never write, delete,
   stop a service or change a setting. Supported findings can trigger an
   explicit fix through `yata-cli fix <ID>` or the GUI; fixing requires
   administrator authentication and confirmation. The tools can otherwise
   write only a report export or remediation configuration chosen by the
   operator.
2. **Bounded resources.** A scan has a hard worker count, per-check deadline,
   overall deadline, command timeout and capped reads. A misbehaving check
   cannot stall the UI or exhaust memory.
3. **Graceful privilege.** Checks that need root are marked
   `Privilege::Root` and skipped with an explanation when the process is not
   root. The engine never escalates by itself.
4. **One schema.** The GUI, CLI text output and JSON export all read the same
   `ScanReport`, so a finding cannot mean different things in different views.

## Core layers

| Module | Responsibility |
| --- | --- |
| `model` | `Status`, `Severity`, `Category`, `CheckMeta`, `CheckOutcome`, `CheckReport`, `Summary`, `ScanReport`. Serde types for the JSON schema. |
| `context` | `HostInfo` detection and `ScanContext`, the read-only environment handed to checks. Holds deadlines, cancellation flag, command budget and home directories. |
| `engine` | Parallel runner, progress callbacks, cancellation fill-in, summary computation. |
| `checks` | Ten security-domain modules, the registry and `declare_check!` macro. |
| `threat` | Native read-only threat engine (`MAL-807`: file/container analysis, process/fileless inspection, built-in and local SHA-256/byte signature packs, persistence definition analysis) used by both Quick and Deep scan modes. |
| `remediate` | Explicit, idempotent fixes for supported check IDs. Remediation never runs automatically and requires administrator privileges for system changes. |
| `util` | Capped file reads, sysctl access, `which`, file facts, mode strings, ISO 8601 formatting and the timeout-aware command runner. |

### Data flow

```
all_checks() ──► engine::run_scan(checks, ctx, progress)
                        │
                        ├─ worker threads call Check::run(&ScanContext)
                        │        └─ returns CheckOutcome + details
                        │
                        └─ ordered Vec<CheckReport>
                                 │
                          Summary::compute()
                                 │
                            ScanReport ──► CLI text / JSON / GUI models

Explicit remediation is a separate path:

```
CLI fix <ID> / GUI Fix button ──► fix_supported(ID) / fix_preview(ID)
                                          │
                        review dialog ──► pkexec / administrator confirmation
                                          │
                       remediate_detailed(ID) ──► verification scan/result
```

`remediate_detailed` returns a `FixOutcome` (`Fixed`, `PartiallyFixed`,
`Unverified` or `Failed`) that the CLI prints as `[SUCCESS]`, `[PARTIAL]`,
`[UNVERIFIED]` or `[ERROR]` and the GUI surfaces in its notice bar.

Pending package updates are applied through a separate, explicitly confirmed
path:

```
GUI Update button / CLI update ──► system_update_preview()
                                          │
                     review dialog ──► pkexec / administrator confirmation
                                          │
                      apply_system_updates() ──► apt-get | dnf | pacman
```

The package-manager commands are the distribution's own; Yata Guard never runs
them during a scan and never removes packages or replaces local configuration
files.

`run_scan` spawns at most **four** worker threads (or fewer on small machines)
and hands out check indices through an atomic counter. Results are stored in a
pre-sized slot vector so the output order is the registry order, not the
completion order. A progress callback fires after each check and receives a
clone of that `CheckReport`; the CLI ignores it, the GUI forwards the count
and title to the window.

Long-running checks can also report live activity through
`ScanContext::report_activity`. The threat walk emits throttled updates every
128 files with the check id, files/bytes processed and the current root, so
the GUI shows "Scanning n / total · <check> · <files> files" while a long
check is still running; the CLI prints the same updates to stderr when stderr
is a terminal. The activity path is optional: without a callback set, no
updates are emitted.

### Deadlines and cancellation

* Each check gets a **10 second** deadline (`ScanContext::check_timeout`).
  Selecting Deep mode (`ScanContext::set_deep(true)`, CLI `--deep`, GUI scan
  toggle) grants checks a **50 second** budget so the deep threat walk can
  inspect more files, while the overall scan deadline and cancellation still
  apply. Quick mode restores the 10 second default.
* The whole scan has an **overall deadline** (120 seconds by default; the CLI
  exposes `--timeout`).
* The deadline is installed in a thread-local for the duration of the check, so
  `ctx.expired()` stays lock-free inside loops.
* External commands are bounded by the smaller of the command timeout (5 s in
  the CLI and GUI, 4 s in the library default), the remaining scan budget and a
  50 ms floor. Output is drained on helper threads and capped at 512 KiB
  (stdout) and 128 KiB (stderr); the child is killed when the deadline passes.
* `ScanContext::cancel` is an `Arc<AtomicBool>`. The GUI's **Stop** button sets
  it; the CLI exposes cancellation through the same field for embedders. Checks
  that return early leave a `Skipped` outcome in the report rather than a hole.

### File and configuration reads

`util::read_capped` limits a single configuration read to 512 KiB; a few small
files use a 64 KiB cap. `util::facts` follows symlinks (so permissions describe
the file actually used), while `util::facts_nofollow` is available for
link-aware checks. Checks that walk directories use `walkdir` with a depth
limit and only inspect metadata where the check needs it.

### Privilege model

`CheckMeta.privilege` is either `User` or `Root`. The engine checks the process
effective UID (`rustix::process::geteuid`) and, when not root, produces a
`Skipped` outcome with remediation instead of running the check. Checks that
read root-owned configuration but do not need write access are still marked
`Root` when a normal user cannot read them, so the reason is explicit in the
report.

Elevated scans:

* CLI: `yata-cli scan --elevated` re-executes itself through `pkexec`, passing
  the remaining options. If `pkexec` is unavailable it explains how to use
  `sudo`.
* GUI: start the desktop app with administrator approval
  (`pkexec yata-guard` or `sudo -E yata-guard`). `ScanContext` also inspects the
  invoking desktop user's home when `PKEXEC_UID` or `SUDO_UID` is present, so
  per-user autostart and SSH files are still checked.

### Scoring

`Summary::compute` walks the reports once:

* Severity weights: Critical 10, High 6, Medium 3, Low 1, Info 0.
* Pass = full weight, Warning = 45% (rounded), Fail = 0.
* Skipped, informational and errored checks are excluded from the denominator.
* Categories are scored with the same formula. A category with no scored check
  gets grade `-` and does not drag the total down.
* Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, otherwise F. `Grade::None` is used
  when there is nothing to score.

## Checks

`Check` is a tiny trait:

```rust
pub trait Check: Send + Sync {
    fn meta(&self) -> &'static CheckMeta;
    fn run(&self, ctx: &ScanContext) -> CheckOutcome;
}
```

`declare_check!` generates the unit struct and the static metadata. Each check
module owns its `run` function. Checks build a `CheckOutcome` from a `Tally`
(sub-finding counts) plus a list of `Detail` evidence rows. The details are what
the GUI shows in the evidence panel and the CLI shows with `--verbose`.

The registry order is the display order, grouped by category:
`MAL-8xx`, `EXP-10xx`, `SYS-1xx`, `ACC-2xx`, `UPD-3xx`, `PST-4xx`,
`NET-5xx`, `USB-9xx`, `INT-6xx`, `DIA-7xx`.

To add a check:

1. Write the `run` function in the matching module.
2. Add a `declare_check!` call with a full `CheckMeta` (why, remediation,
   references, tags).
3. Register it in `checks::all_checks()`.
4. Regenerate `docs/CHECKS.md` with `python3 scripts/gen-checks-doc.py`.

## Front ends

### CLI (`yata-cli`)

Clap-based, with `scan`, `list` and `explain`. Text output groups checks by
category and ends with a "Needs attention" section containing the remediation
text. `--json` prints the complete `ScanReport`; `--output` writes it to a file
atomically. Exit codes: `0` clean, `1` review or error, `2` at least one risk.

### GUI (`yata-gui`)

Slint 1.19 with the FemtoVG renderer on the Winit backend. The UI thread never
runs a check. `start_scan` builds a `ScanContext` on the UI thread, moves it and
a fresh registry into a background thread, and receives progress and the final
report through `slint::invoke_from_event_loop`. State lives in a thread-local
`RefCell<State>` and every mutation happens on the UI thread.

The window is driven by plain properties and three model arrays:

* `categories`: one row per domain, with score, grade, tone and counts.
* `visible-checks`: the filtered, risk-sorted check list.
* `priorities`: failures, reviews and errors sorted by severity.
* plus flat properties for the selected check (`sel-*`) and the summary cards.

The theme is defined in `ui/theme.slint`: premium navy and charcoal surfaces
with an emerald/teal accent and an eye-style logo mark; status colors are
provided through `Theme.status-color`, `Theme.status-bg` and `Theme.grade-color`.

Selecting a check updates the detail panel directly; no rescan is needed.
Switching views (sidebar category or *All checks*) selects the worst finding in
that scope, so the detail panel always describes something visible in the
list.
"Export report" writes `scan-<timestamp>.json` and `latest.json` under
`$XDG_DATA_HOME/yata-guard/reports` (or `~/.local/share/yata-guard/reports`).

Slint does not expose fontique's `fontconfig-dlopen` feature through its facade
crate, so the GUI depends on `i-slint-common` with that feature enabled. This
lets the app build on systems without fontconfig development headers while
still using `libfontconfig.so.1` at runtime.

## Report schema

`ScanReport` is the only JSON document. It contains `tool`, `version`,
`generated_at`, `host`, `summary` and the ordered `checks` array. Every check
entry has its `meta`, `outcome` and `duration_ms`. The schema is stable enough
for scripts:

```json
{
  "tool": "Yata Guard",
  "version": "0.1.0",
  "generated_at": "2026-12-22T02:46:15Z",
  "host": { "hostname": "...", "os_name": "...", "kernel": "...", "...": "..." },
  "summary": {
    "score": 89,
    "grade": "b",
    "verdict": "Good",
    "counts": { "pass": 27, "warning": 6, "fail": 1, "info": 2, "skipped": 3, "error": 0 },
    "categories": [ { "category": "system", "score": 89, "grade": "b", "counts": {} } ],
    "scored_checks": 33,
    "duration_ms": 109,
    "elevated": false
  },
  "checks": [
    {
      "meta": { "id": "SYS-101", "title": "...", "category": "system", "severity": "high", "...": "..." },
      "outcome": { "status": "pass", "summary": "...", "details": [], "remediation": null },
      "duration_ms": 1
    }
  ]
}
```

## Resource budget

| Limit | Value |
| --- | --- |
| Worker threads | `min(4, CPUs)` |
| Per-check deadline | 10 s (50 s for the deep threat walk in Deep mode) |
| Overall scan deadline | 120 s (CLI `--timeout`) |
| External command timeout | 5 s (CLI/GUI), 4 s (library default) |
| Command stdout / stderr cap | 512 KiB / 128 KiB |
| Single file read cap | 512 KiB (config), 64 KiB (small) |
| GUI detail rows | 80 per check, then a "see JSON" row |

## Known limits

* Malware detection is a native Rust engine: process and `/proc` inspection
  (including deleted binaries, `memfd` execution, `LD_PRELOAD` and executable
  memory mappings), script and command-line heuristics, ELF/PE structure and
  entropy checks, PDF/OLE/OOXML/RTF macro analysis, ZIP/JAR/TAR/gzip container
  inspection, base64-payload analysis, built-in family signatures, pure-Rust
  SHA-256 hashes and byte signatures, plus optional local signature packs.
  Quick mode targets processes, persistence, temporary folders and common
  download locations; Deep mode recursively walks user homes, writable system
  locations and mounted volumes within a bounded file/byte budget. Neither
  mode invokes an external scanner. Drive health (SMART) relies on kernel/
  sysfs signals and degrades to informational when unavailable.
* No background daemon or real-time monitoring; scans are on demand.
* Remediation is opt-in and idempotent. No fix runs automatically; privileged
  fixes require confirmation and administrator authentication.
* Checks are Linux-specific. WSL is detected and reported, but some host-level
  checks cannot see the Windows side.
* Package/update checks cover apt/dnf/pacman/zypper/apk heuristically; exotic
  distributions may produce informational rather than authoritative results.
