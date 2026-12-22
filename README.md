# Yata Guard

**Read-only security checks and diagnostics for Linux desktops and small
servers, with a score a person can actually read.**

Yata Guard is for anyone running a Linux desktop or a small server, and for
people who switch from Windows and expect security software to open one
window, show a status, and explain what to look at. It audits the machine,
scores it 0–100, and tells you how to fix each finding yourself. It never
changes your system.

The name comes from *Yata*, "God" in Kono (Sierra Leone). Yata Guard is a
godlike protection system: the desktop app is `yata-guard`, the terminal
tool is `yata-cli`, and both share the `yata-core` engine. The project is
under active development — new checks, categories and detection domains are
added over time.

![Yata Guard desktop app](docs/screenshot.png)

The desktop UI uses a dark green-ink theme with a sea-glass accent and an
eye-style logo; status colors come from the theme tokens.

## What it does

* **54 read-only checks** in ten categories: Malware, Exposure, System,
  Access, Updates, Persistence, Network, Devices, Integrity, Diagnostics.
  See [`docs/CHECKS.md`](docs/CHECKS.md) for the full reference.

New domains in this milestone:

* **Malware (MAL-8xx)** — hidden executables/scripts in user-writable
  locations, crypto-miner/botnet process signatures, ransomware notes and
  encrypted-file names, bloatware/telemetry services and packages, plus
  optional signature scanning when ClamAV or YARA is installed.
* **Exposure (EXP-10xx)** — kernel attack-surface switches (user namespaces,
  userfaultfd, io_uring), polkit rules and sensitive `/etc` ownership/mode
  auditing.
* **Devices (USB-9xx)** — USBGuard policy, connected USB devices (keyboard +
  storage composite detection), removable storage mount hardening and udev
  rule integrity.
* **Integrity (INT-60x/61x)** — package file verification (`dpkg --verify`
  on critical packages, or `debsums -c` when available) and filesystem/drive
  error signals (ext error counters, SMART, kernel I/O messages).
* **A score and grade.** Severity-weighted (Critical 10, High 6, Medium 3,
  Low 1, Info 0); a pass earns the full weight, a warning earns 45%, a failure
  earns nothing, and informational/skipped checks are left out. A ≥ 90,
  B ≥ 80, C ≥ 70, D ≥ 60, otherwise F.
* **Plain-language findings.** Every check explains why it matters and gives a
  concrete fix. Nothing is applied automatically.
* **Bounded work.** At most 4 worker threads, 10 s per check, 120 s per scan,
  capped file reads, subprocess timeouts and cooperative cancellation.
* **Two front ends, one report.** A Slint desktop app for the overview and a
  clap-based CLI for scripts and servers. Both produce the same JSON schema.
* **No network, no telemetry.** Checks only read local files, `/proc`,
  `/sys` and local tools.

## Quick start

Requirements: a recent Rust toolchain (edition 2021, rustc 1.85+) and Linux.
No system development packages are required for the GUI: the Slint dependency
is configured to load fontconfig at runtime (see [Building](#building)).

```sh
# Terminal
cargo run --release -p yata-cli -- scan
# or after `cargo build --release`:
./target/release/yata-cli scan

# Desktop
cargo run --release -p yata-gui
# or:
./target/release/yata-guard
```

### CLI

```
yata-cli [scan] [OPTIONS]
yata-cli list [--json]
yata-cli explain <ID>
```

`scan` is the default when no command is given.

| Option | Meaning |
| --- | --- |
| `--json` | Print the complete `ScanReport` as JSON |
| `--elevated` | Re-run through `pkexec` as administrator to include privileged checks |
| `--category <CAT>` | Only run one category: `system`, `access`, `updates`, `persistence`, `network`, `integrity`, `diagnostics` |
| `--check <ID>` | Only run specific check IDs (repeatable) |
| `-v`, `--verbose` | Show evidence rows for every check, not just problem checks |
| `--no-color` | Disable ANSI colors (also honors `NO_COLOR` and non-TTY stdout) |
| `-o`, `--output <FILE>` | Also write the JSON report to a file |
| `--timeout <SECONDS>` | Overall scan budget (default 120) |

Exit codes: `0` clean (no warnings or failures), `1` review or error (warnings,
skipped privileged checks, errors), `2` risk (at least one failure).

Examples:

```sh
yata-cli scan --category access
yata-cli scan --check SYS-101 --check ACC-201 -v
yata-cli scan --json -o report.json
yata-cli scan --elevated
yata-cli explain PST-406
```

### Desktop app

`yata-guard` starts a scan as soon as the window opens (the scan runs on a
background thread, so the UI stays responsive). The window has:

* a sidebar with **Overview**, **All checks**, and the ten categories with
  their scores;
* a score ring and five stat cards (passed, review, failed, informational,
  skipped);
* a **Needs attention** list sorted worst-first, then category rows;
* the check list for the current view, sorted worst-first;
* a detail panel with the evidence, why it matters, the recommended fix,
  references and tags for the selected check;
* **Export report** (writes `scan-<timestamp>.json` and `latest.json` under
  `$XDG_DATA_HOME/yata-guard/reports`, defaulting to
  `~/.local/share/yata-guard/reports`) and **Stop** to cancel a running scan.

A notice banner reports export paths and scan state. The app auto-selects the
highest-priority finding after a scan.

Privileged checks are skipped in a normal user session and say so. To run them
under the GUI, start it as administrator:

```sh
pkexec ./target/release/yata-guard
# or
sudo -E ./target/release/yata-guard
```

For screenshots and demos, `YATA_GUARD_VIEW=all`, `overview`, or a category
key (for example `access`) selects the starting view.

## Building

```sh
cargo build --release
cargo test --workspace
cargo clippy --workspace --all-targets
python3 scripts/gen-checks-doc.py target/release/yata-cli   # refresh docs/CHECKS.md
```

Outputs:

* `target/release/yata-cli` — terminal tool
* `target/release/yata-guard` — desktop app (requires an X11/Wayland session
  with OpenGL)

The release profile is tuned for size (`opt-level = "z"`, LTO, one codegen
unit, stripped, panic abort).

### Why the `i-slint-common` dependency?

Slint's font stack (`fontique`) can either link `libfontconfig` through
`pkg-config` (which needs the fontconfig development package) or load
`libfontconfig.so.1` with `dlopen` at runtime. Slint's own facade crate does
not expose that feature, so `crates/yata-gui/Cargo.toml` depends on
`i-slint-common` directly with `default-features = false, features =
["fontconfig-dlopen"]`. Feature unification then enables the dlopen backend
for the whole build, and the app builds on systems that have no fontconfig
headers installed.

## Safety model

* **Read-only.** Checks never write files, change sysctls, manage services or
  edit configuration. The CLI writes only the report you explicitly ask for
  with `--output`; the GUI writes only the report you export.
* **No automatic escalation.** The CLI asks for `pkexec` only with
  `--elevated`. The GUI never asks for a password; run it elevated yourself
  if you want privileged checks. When elevated through `pkexec`/`sudo`, the
  core also inspects the invoking user's home for per-user autostart and SSH
  files (`PKEXEC_UID`/`SUDO_UID`).
* **Skips are visible, not silent.** A privileged check in a user session, or
  a check whose subject is absent (no SSH server, no Docker, no remote desktop
  service), produces a `skipped` outcome explained in the report rather than a
  pass.
* **Bounded commands.** External commands (`systemctl`, `apt`, `ufw`,
  `ss`-adjacent `/proc` reads, etc.) run with output caps and are killed on
  timeout. Where possible checks read `/proc`, `/sys` and config files
  directly instead of spawning tools.

## Repository layout

```
crates/
  yata-core/    scan engine, 54 checks, report schema, I/O helpers
  yata-cli/     terminal front end (clap)
  yata-gui/     desktop front end (Slint 1.19)
docs/
  CHECKS.md         generated full check reference
  ARCHITECTURE.md   engine, scoring, GUI, schema, resource limits
  PRIOR-ART.md      what we learned from Lynis, rkhunter, ClamAV, etc.
scripts/
  gen-checks-doc.py generate docs/CHECKS.md from `yata-cli list --json`
```

## Documentation

* [docs/CHECKS.md](docs/CHECKS.md) — every check with severity, rationale,
  fix and references.
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — engine flow, deadlines,
  privilege model, scoring, JSON schema, resource budget.
* [docs/PRIOR-ART.md](docs/PRIOR-ART.md) — how Yata Guard relates to Lynis,
  rkhunter, ClamAV, UFW, fail2ban, AIDE, unattended-upgrades, OpenSCAP and
  the Windows Security experience, and what is still missing.

## Status and limits

This is the first milestone: basic read-only checks and diagnostics. Known
gaps, also listed in `docs/PRIOR-ART.md`:

* no file-integrity hash baseline yet (AIDE/Tripwire-style),
* no signature-backed malware or rootkit database (the checks report scanner
  presence and freshness instead),
* no background daemon or live monitoring,
* Linux-only; WSL is detected and reported but cannot see the Windows side,
* package/update checks cover the common package managers heuristically, so
  unusual distributions may get informational results.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
