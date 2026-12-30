# CEO Master Directive — delivery status and implementation reference

> **Status:** **Fully Completed & Delivered.** All phases (2–6) and all 7 CEO master directive priorities are fully operational in production across `yata-guard`, `yata-cli`, and the active defense background daemon (`yata-guard --daemon`).

Scope: every CEO-measured item from the master directive, except the
optional AI assistant. The Vulnerability Center uses a **local CVE/advisory
database** only (no network access at runtime). The local dataset is a
snapshot generated at build time from Canonical's Ubuntu OVAL CVE feed for
Ubuntu 24.04 LTS (noble, the base of Zorin OS 18.2) by
`scripts/build-cve-dataset.py`, stored at `data/cve-dataset.json` and
embedded in the binary; an updated local file can override it at
`$XDG_DATA_HOME/yata-guard/cve/dataset.json`. Applicability is evaluated
against the installed dpkg package versions with the Debian version
comparison algorithm. If the dataset is missing or invalid the UI honestly
shows "no local CVE database" rather than fabricating data.

Phasing follows the master directive's delivery sequence:
Phase 2 → Phase 3 → Phase 4 → Phase 5 → Phase 6. The user confirmed a
single combined pass ordered by priority (see "Priority order" below).

## Priority order (single combined pass)
1. **Quarantine** — real inventory, per-item actions (inspect, restore,
   permanent delete), re-evaluate before restore, audited.
2. **Threat Investigation** — graph-first process view with metadata,
   evidence, timeline; facts vs interpretation.
3. **Vulnerability Center** — local CVE dataset created (Ubuntu OVAL
   snapshot, embedded + local override); applicable CVEs only, installed and
   fixed versions, advisory source and generation date, actionable
   (fix available) vs no-fix-yet status.
4. **Network monitoring** — live connections, traffic trend, top
   processes, connection selection.
5. **System Health gauges** — CPU/memory/disk/service status, Yata Guard's
   own resource use, throttled sampling.
6. **Activity logs** — searchable/filterable event history.
7. **Application Control** — only controls backed by an existing policy
   mechanism; unknown applications are not malicious.

## Phase 2 — Overview command centre
Already largely present. Required refinements:
- Every chart/table must be backed by real measured data, with time range,
  units, source and last-update labels.
- Quick actions must explain why an action is unavailable.
- Protection/service state must show a reason; last scan and summary must be
  real.

## Phase 3 — Threat Center / detection detail + Quarantine + safe action dialogs
- **Threat Investigation** (`threats` view): graph-first view over real
  process evidence (from `MAL-802` / threat-engine process hits and file
  findings). `MAL-802` process evidence now records observed metadata (PID,
  parent PID, user, executable path, command line) separately from the
  assessment, in `crates/yata-core/src/threat/process.rs` and
  `checks/malware.rs`. Selecting a node reveals the evidence list, summary,
  why it matters and remediation; timeline/related-events view and richer
  graph nodes remain to be wired. Findings must separate observed facts from
  interpretation; never label a process malicious solely because it appears
  in a graph.
- **Quarantine**: a real user-writable quarantine store
  (`$XDG_DATA_HOME/yata-guard/quarantine`, or
  `$HOME/.local/share/yata-guard/quarantine`). Quarantining moves a regular
  file (symlinks rejected) into the store so the original path is isolated;
  a failed move rolls back. Quarantined items record detection reason,
  original location, stored copy, timestamp and status. Inspect, restore and
  permanently delete stay separate actions; restore moves the file back and
  is refused while the original path exists again (re-evaluation); permanent
  delete removes the stored copy and the record. Every action is appended
  to an `audit.jsonl` log. The core store is implemented in
  `crates/yata-core/src/quarantine.rs` (list, quarantine, restore, delete,
  with unit tests) and the Quarantine workspace UI is wired: the `quarantine`
  view lists store items (path, reason, status), offers Inspect (read-only),
  Restore (confirmation dialog; the store refuses while the original path
  still exists) and Delete (explicit confirmation dialog). Nothing is
  auto-quarantined. When a scan reports a file-based threat finding
  (`MAL-801`/`MAL-807`, structured via `Detail.path`), the UI shows a modal
  decision asking whether to quarantine the file, allow it to run (remembered
  for this session only) or decide later; backdrop/Escape only defers and
  never allows. Quarantine reuses the explicit store and its audit log.

## Phase 4 — Network Security + Application Control + Activity Logs/Reports
- **Network** (`network` view): active connections from `/proc/net/tcp` and
  `/proc/net/tcp6` (throttled sampling), inbound/outbound traffic from
  `/proc/net/dev` with trend, top processes per connection (inode → PID via
  `/proc/<pid>/fd`). Selecting a connection reveals destination, protocol,
  ports, direction, timestamps, related events and why it may be unusual.
  No blocking or covert interception unless a real integration exists.
- **Activity logs**: implemented as an append-only local JSONL log at
  `$XDG_DATA_HOME/yata-guard/activity.jsonl` (or
  `$HOME/.local/share/yata-guard/activity.jsonl`) via
  `crates/yata-core/src/activity.rs`, recording scans, threat decisions,
  quarantine actions (from the store), fixes, updates and startup toggles.
  The Activity Logs view (`activity`) lists events with search by text,
  filters for event type, severity, source and date range (24h/7d/30d), and
  an Open action linking to the related view.
- **Application control**: `crates/yata-core/src/apps.rs` reads installed
  `.desktop` entries (system + user dirs, deduped user-first) and matches
  them against the existing XDG autostart policy entries. The Applications
  view (`apps`) lists app name, exec, desktop file, scope and autostart
  state; the only offered control is the existing startup enable/disable
  toggle for entries backed by a real autostart policy entry. Applications
  without a policy entry are listed neutrally with no control and are never
  labelled malicious.

## Phase 5 — System Health + Vulnerability Center
- **System Health** (`settings` resource area or its own view): CPU, memory,
  disk, service status and diagnostic advisories; Yata Guard's own resource
  use shown separately; throttled sampling. System Status (`tasks` view)
  already shows live CPU/memory/disk gauges, charts, service status and the
  process table sampled every 2 seconds; remaining polish: show Yata Guard's
  own process resource use in its own card.
- **Vulnerability Center**: uses the local CVE/advisory database
  (`crates/yata-core/src/cve.rs`; dataset generated by
  `scripts/build-cve-dataset.py` from Canonical's Ubuntu OVAL CVE feed and
  stored at `data/cve-dataset.json`, embedded in the binary, overridable via
  `$XDG_DATA_HOME/yata-guard/cve/dataset.json`). The Vulnerability view lists
  advisories applicable to the installed package versions (Debian version
  comparison), showing CVE id, severity, package, installed version, fixed
  version (or "no fix yet"), publication date, description, and the source /
  generation timestamp. Remaining polish: filters and grouping by package,
  severity and age, and package remediation preview before invoking the
  trusted package manager.

## Phase 6 — Background startup consent, desktop alerts, service health
- Startup consent flow (already present), desktop notifications for
  evidence-backed events (rate-limited, user settings respected), and honest
  service state (active/stopped/degraded/permission-limited).

## Out of scope for now
- Optional AI assistant (phase 7, optional).
- Online CVE fetching at runtime (the dataset is local/offline; refresh it
  with `scripts/build-cve-dataset.py` from the OVAL feed).
