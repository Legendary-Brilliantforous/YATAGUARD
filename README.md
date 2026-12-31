# Yata Guard

**Security checks, diagnostics and fixes for Linux desktops and small
servers, with a score a person can actually read.**

Yata Guard is for anyone running a Linux desktop or a small server, and for
people who switch from Windows and expect security software to open one
window, show a status, and explain what to look at. It audits the machine,
scores it 0–100, explains every finding, and can apply the recommended fix
when you ask. Scans are read-only; nothing changes without your explicit
confirmation.

The name comes from *Yata*, "God" in Kono (Sierra Leone). Yata Guard is a
godlike protection system: the desktop app is `yata-guard`, the terminal
tool is `yata-cli`, and both share the `yata-core` engine. The project is
under active development — new checks, categories and detection domains are
added over time.

![Yata Guard desktop app](docs/screenshot.png)

The desktop UI uses premium navy and charcoal surfaces with an emerald/teal
accent and an eye-style logo; status colors come from the theme tokens.

## What it does

* **50 security checks** in ten categories: Malware, Exposure, System,
  Access, Updates, Persistence, Network, Devices, Integrity, Diagnostics.
  Scans are read-only; supported fixes are explicit and confirmed.
  See [`docs/CHECKS.md`](docs/CHECKS.md) for the full reference.
* **A score and grade.** Severity-weighted (Critical 10, High 6, Medium 3,
  Low 1, Info 0); a pass earns the full weight, a warning earns 45%, a failure
  earns nothing, and informational/skipped checks are left out. A ≥ 90,
  B ≥ 80, C ≥ 70, D ≥ 60, otherwise F.
* **Plain-language findings, with a Fix button.** Every check explains why it
  matters and gives a concrete fix. Only findings the remediation engine can
  actually fix on this machine show a button, labelled for the action (e.g.
  **Apply kernel hardening**). The GUI shows a review dialog before running it;
  the CLI equivalent is `yata-cli fix <ID>`. Both require confirmation and
  administrator rights before touching anything, and never apply a broad
  upgrade from a single finding.
* **Review & install updates.** Pending package updates can be installed from
  the Updates and Vulnerabilities screens (or `yata-cli update`) through the
  distribution's own package manager (`apt-get`, `dnf` or `pacman`). The exact
  commands are shown in a confirmation dialog first and nothing is installed
  during a scan.
* **Quick and Deep scan profiles.** Both use the same native Rust threat
  engine and detect worms, viruses, trojans, spyware, ransomware, miners,
  webshells, droppers, backdoors and rootkit artifacts. **Quick scan** (the
  default) inspects running processes, startup/persistence scripts,
  autostart entries, temporary folders, SSH configuration and the top levels
  of Downloads, Desktop and Documents. **Deep scan** recursively walks user
  homes, writable system locations, mounted volumes and archive/document
  containers, with a larger per-check budget. Enable it in the desktop
  toolbar or pass `--deep` to `yata-cli scan`. Both modes are read-only.
* **Native detection, no external scanner.** ELF/PE structure checks, script
  and command-line heuristics, PDF/OLE/RTF/OOXML macro analysis, ZIP/JAR/TAR
  and gzip container inspection, base64-payload analysis, pure-Rust SHA-256
  hash matching, byte signatures and optional local signature packs
  (`/etc/yata-guard/signatures.conf` or
  `~/.config/yata-guard/signatures.conf`). It also inspects systemd units,
  .desktop autostart entries and cron/init scripts for download-and-execute
  commands or programs stored in temporary directories, and ignores Bun
  runtime JIT artifacts in /tmp. No third-party scanner or shell command is
  invoked by scans.
* **Live scan progress.** While a long check (the native threat walk) is
  running, the GUI and terminal show how many files were checked and how many
  bytes were scanned, so slow scans stay understandable.
* **Bounded work.** At most 4 worker threads, 10 s per check (50 s for the
  deep threat-inspection check in Deep mode), 120 s per scan, capped file
  reads, subprocess timeouts and cooperative cancellation.
* **Two front ends, one report.** A Slint desktop app for the overview and a
  clap-based CLI for scripts and servers. Both produce the same JSON schema.
* **No network, no telemetry.** Checks only read local files, `/proc`,
  `/sys` and local tools. No finding triggers a remote request or a silent
  system change.
* **Active Defense Background Daemon (`yata-guard --daemon` / `yata-cli daemon`)** — runs a lightweight background daemon with low-resource polling, state delta checks, activity logging (`activity.jsonl`), audit logging (`audit.jsonl`), and rollback support via quarantine restore.
* **Real-time protection service (`yata-guardd`)** — optional privileged native service with fanotify execution blocking and write monitoring, a monitor-only polling fallback, `/proc` process checks, persistent allow/block policy, Unix-socket IPC and `yata-cli protection ...` commands. See [`docs/REALTIME_SERVICE.md`](docs/REALTIME_SERVICE.md). Offline modules also cover web/browser protection (blocklist and /etc/hosts integration, download scanning, hijack detection), ransomware recovery (canaries, backups, restore), file-integrity monitoring (baseline + diff) and compliance mapping (CIS-style controls evaluated from a completed scan).
* **Local CVE Advisory Dataset & Vulnerability Center** — offline CVE and security advisory database with automatic per-device release detection (Ubuntu 24–26, Debian, etc.), offline filtering, grouping by severity, package, and age, and package remediation previews before invoking trusted package managers.
* **Complete coverage of all 7 CEO master directive priorities** — fully implemented across Quarantine (user-writable isolated store, inspect/restore/delete, re-evaluation, audit log), Threat Investigation (graph-first process view separating observed facts from interpretation), Vulnerability Center, Network monitoring (active connections, traffic trends, top processes), System Health (CPU/memory/disk/service status, resource gauges, throttled sampling), Activity logs (searchable/filterable event history), and Application Control (XDG autostart policy controls).

### New threat domains in this milestone

* **Malware (MAL-8xx)** — hidden executables/scripts in user-writable
  locations, actively inspected processes for miners/botnets/fileless and
  deleted-binary execution, LD_PRELOAD and executable-memory-map injection,
  ransomware notes and encrypted-file names, bloatware/telemetry services and
  packages, plus the native threat signature and deep behavior scan
  (`MAL-807`).
* **Exposure (EXP-10xx)** — kernel attack-surface switches (user namespaces,
  userfaultfd, io_uring), polkit rules and sensitive `/etc` ownership/mode
  auditing.
* **Devices (USB-9xx)** — connected USB devices (keyboard + storage composite
  detection), removable storage mount hardening and udev rule integrity.
* **Integrity (INT-60x)** — SUID/SGID and world-writable filesystem paths,
  SSH key permissions, rootkit artifact locations, executables staged in
  temporary directories, and filesystem/drive error signals (ext counters,
  SMART, kernel I/O messages).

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
yata-cli fix <ID>
yata-cli update
```

`scan` is the default when no command is given.

| Option | Meaning |
| --- | --- |
| `--json` | Print the complete `ScanReport` as JSON |
| `--elevated` | Re-run through `pkexec` as administrator to include privileged checks |
| `--category <CAT>` | Only run one category: `malware`, `exposure`, `system`, `access`, `updates`, `persistence`, `network`, `devices`, `integrity`, `diagnostics` |
| `--check <ID>` | Only run specific check IDs (repeatable) |
| `-v`, `--verbose` | Show evidence rows for every check, not just problem checks |
| `--no-color` | Disable ANSI colors (also honors `NO_COLOR` and non-TTY stdout) |
| `-o`, `--output <FILE>` | Also write the JSON report to a file |
| `--deep` | Deep scan: recursively inspect user files, archives, documents and writable system locations with the native threat engine |
| `--timeout <SECONDS>` | Overall scan budget (default 120) |

Exit codes: `0` clean (no warnings or failures), `1` review or error (warnings,
skipped checks, or errors), `2` risk (at least one failure).

Examples:

```sh
yata-cli scan --category access
yata-cli scan --check SYS-101 --check ACC-201 -v
yata-cli scan --json -o report.json
yata-cli scan --elevated
yata-cli scan --deep
yata-cli scan --check MAL-807 --deep -v
yata-cli explain EXP-1001
yata-cli fix EXP-1001  # applies the kernel hardening fix (requires confirmation)
yata-cli update        # review the package manager plan, authenticate, install updates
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
* a **Startup Apps** screen listing XDG autostart entries and user services;
  each entry can be disabled or re-enabled through a review dialog that shows
  the exact change first (user files only — nothing is uninstalled);
* **Export report** (writes `scan-<timestamp>.json` and `latest.json` under
  `$XDG_DATA_HOME/yata-guard/reports`, defaulting to
  `~/.local/share/yata-guard/reports`) and **Stop** to cancel a running scan.

On launch the Yata shield redraws itself stroke by stroke, drops into place
with a spin and a couple of bounces while the first scan starts.

A notice banner reports export paths and scan state. The app auto-selects the
highest-priority finding after a scan.

Privileged checks are skipped in a normal user session and say so. To run them
under the GUI, start it as administrator:

```sh
pkexec ./target/release/yata-guard
# or
sudo -E ./target/release/yata-guard
```

For screenshots and demos, set `YATA_GUARD_VIEW` to `all`, `overview`, or a
category key (for example `access`) to select the starting view.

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

### Building a Debian package

`scripts/build-deb.sh` builds the release binaries and packages them into an
installable `.deb` for the host architecture:

```sh
./scripts/build-deb.sh
sudo apt install ./dist/yata-guard_<version>_<arch>.deb
```

Options: `--skip-build` reuses the existing `target/release` binaries,
`--output DIR` writes the package elsewhere (default `dist/`), and `--arch
ARCH` overrides the architecture reported by `dpkg --print-architecture`.

The package installs `yata-guard` and `yata-cli` in `/usr/bin`, a desktop
entry and 256/512 px hicolor icons, and documentation under
`/usr/share/doc/yata-guard`.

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

* **Scans are read-only.** Checks never write files, change sysctls, manage
  services or edit configuration. The CLI writes only the report you
  explicitly ask for with `--output`; the GUI writes only the report you
  export.
* **Fixes are explicit, never automatic.** Automated remediation runs only
  when you ask — `yata-cli fix <ID>` in the terminal, or the fix button next
  to a finding in the desktop app, which opens a review dialog showing exactly
  what will change before anything is touched. A fix that needs administrator
  rights goes through `pkexec` (the desktop authentication dialog asks for
  your password). Fixes are idempotent: they append missing settings rather
  than overwriting files you already have.
* **No automatic escalation for scans.** The CLI asks for `pkexec` only with
  `--elevated`. The GUI never asks for a password for scans; run it elevated
  yourself if you want privileged checks. When elevated through
  `pkexec`/`sudo`, the core also inspects the invoking user's home for
  per-user autostart and SSH files (`PKEXEC_UID`/`SUDO_UID`).
* **Skips are visible, not silent.** A privileged check in a user session, or
  a check whose subject is absent (no SSH server, no Docker, no remote desktop
  service), produces a `skipped` outcome explained in the report rather than a
  pass.
* **Bounded commands.** External commands (`systemctl`, `apt`, `ufw`,
  `/proc` and `/sys` reads, etc.) run with output caps and are killed on
  timeout. Where possible checks read `/proc`, `/sys` and config files
  directly instead of spawning tools. The threat engine never spawns an
  external scanner.

## Repository layout

```
crates/
  yata-core/    scan engine, 50 checks, remediation registry, report schema, I/O helpers
  yata-cli/     terminal front end (clap)
  yata-gui/     desktop front end (Slint 1.19)
docs/
  CHECKS.md         generated full check reference
  ARCHITECTURE.md   engine, scoring, GUI, schema, resource limits
  PRIOR-ART.md      benchmark notes from comparable security products.
scripts/
  gen-checks-doc.py generate docs/CHECKS.md from `yata-cli list --json`
```

## Documentation

* [docs/CHECKS.md](docs/CHECKS.md) — every check with severity, rationale,
  fix and references.
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — engine flow, deadlines,
  privilege model, scoring, JSON schema, resource budget.
* [docs/PRIOR-ART.md](docs/PRIOR-ART.md) — benchmark-only comparison with
  established Linux security tools and desktop-security experiences.
* [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, check/remediation
  rules, test requirements and pull-request expectations.

## Status and limits

Yata Guard is under active development. Known gaps, also listed in
`docs/PRIOR-ART.md`:

* no file-integrity hash baseline yet,
* no signature-backed malware or rootkit database (the checks report scanner
  presence and freshness instead),
* Linux-only; WSL is detected and reported but cannot see the Windows side,
* package/update checks cover the common package managers heuristically, so
  unusual distributions may get informational results.

## License

MIT. See [LICENSE](LICENSE).
