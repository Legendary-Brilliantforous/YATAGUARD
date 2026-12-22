# Prior art

Yata Guard is not the first Linux security scanner, and it does not pretend to
be. Each established tool solves one slice of the problem well. This document
records what those tools do, what Yata Guard borrowed, and where it deliberately
differs.

## The tools we studied

### Lynis

Lynis is a shell-based security audit for Unix and Linux. It runs hundreds of
tests across boot, kernel, authentication, logging, firewalls, file permissions,
malware scanners and more, then prints a **hardening index** with suggestions.
It is read-only during scanning and mainly reports findings rather than fixing them.
Yata Guard follows that safe-audit model but adds explicit, confirmed Fix actions
for supported settings. Lynis wants root for full coverage, writes a detailed log,
and is usually run from cron or CI.

Borrowed:

* The idea of a broad audit grouped into security domains.
* A single headline number with per-section detail.
* The "suggestion + test ID" pattern; Yata Guard's `explain <ID>` is the same
  idea with a friendlier name.
* Specific controls: kernel sysctl hardening, umask and login defaults, SSH
  configuration, firewall state, cron permissions, SUID review, pending
  updates, malware scanner freshness.

Differences: Lynis is a large shell program aimed at administrators and
auditors. Yata Guard is a small Rust engine with a typed report schema, a
desktop UI, and a scoring model tuned for a home or small-office machine rather
than a compliance audit.

### rkhunter and chkrootkit

`rkhunter` looks for rootkits: it checks binaries against known-good hashes,
looks for hidden files, suspicious kernel modules, altered commands, promiscuous
interfaces and unusual login records. `chkrootkit` performs a similar set of
local signature checks. Both are read-only and typically run from cron; both
need their databases updated.

Borrowed:

* The rootkit artifact check (`INT-604`) inspects common hiding places:
  suspicious kernel modules, hidden files in system directories, and known
  rootkit paths.
* The idea that a "clean" scan is not proof of cleanliness; results are
  indicators, not a guarantee.

Differences: Yata Guard does not ship a signature database yet. `INT-604` is a
heuristic check, and the report says so. A proper hash baseline is on the
roadmap.

### ClamAV

ClamAV is a full antivirus engine with a signature database, `clamd` daemon and
`freshclam` updater. It scans files and mail; it does not audit system
configuration.

Borrowed:

* The freshness question: `UPD-304` checks whether a malware scanner is
  installed and whether its signatures are recent, rather than duplicating the
  scanner.

Differences: Yata Guard is not an antivirus. It tells you whether you have one
and whether it is current.

### UFW, firewalld and nftables

UFW is a friendly front end for netfilter; firewalld fills the same role on
Fedora-family systems. Both manage default policies and allow rules.

Borrowed:

* `ACC-201` reads UFW's configuration (and checks for firewalld/nftables as a
  fallback) and reports whether a default-deny posture is active.
* `NET-501` reads the kernel's listening sockets directly, so it works even when
  the firewall tool is not installed.

Differences: Yata Guard never edits firewall rules. It reports what is exposed
and leaves the policy change to you.

### fail2ban

fail2ban watches logs for failed authentication and adds temporary firewall
bans. It is reactive protection against brute force.

Borrowed:

* `DIA-704` reads authentication failure records and reports repeated failures,
  which is the signal fail2ban acts on.
* `ACC-202` recommends key-only SSH and no direct root login, the controls that
  make brute force much less useful in the first place.

Differences: no banning, no log tailing daemon. Yata Guard reports the pattern;
fail2ban can act on it.

### AIDE, Tripwire and package verification

AIDE and Tripwire build a hash baseline of files and report changes. `debsums`
and `rpm -Va` compare installed files with package metadata.

Borrowed:

* `INT-602` (world-writable files) and `INT-601` (SUID/SGID binaries) are the
  cheap, high-signal subset of integrity checking that does not need a baseline.
* `INT-603` checks SSH host key permissions, a common tamper indicator.

Differences: no baseline database yet. A baseline mode is the natural next
integrity feature.

### unattended-upgrades and the package manager

Automatic security updates are the single highest-value control on most
desktops.

Borrowed:

* `UPD-301` checks whether automatic security updates are configured.
* `UPD-302` reads pending-update and reboot indicators.
* `UPD-303` compares the OS release with an end-of-life table.
* `UPD-305` reviews package sources for untrusted or duplicate repositories.
* `UPD-306` checks clock synchronization, because signature validation and logs
  depend on correct time.

Differences: Yata Guard reads the distribution's own state instead of
reimplementing an updater.

### systemd, journald and auditd

`systemctl --failed`, `journalctl`, `systemd-analyze security` and `auditd`
expose service health, logging health and sandboxing exposure.

Borrowed:

* `PST-406` checks systemd unit files for writable-by-non-root permissions.
* `DIA-703` lists failed units.
* `DIA-705` checks journal persistence and size.
* `DIA-701` and `DIA-702` cover disk space and memory pressure.

Differences: Yata Guard folds these signals into the same score and report as
the security checks, so a failing service and an exposed port appear in one
place.

### OpenSCAP and CIS benchmarks

OpenSCAP evaluates SCAP content (STIG, CIS, compliance profiles) and can apply
remediation scripts. It is thorough and heavyweight, aimed at fleets and
auditors.

Borrowed:

* The mapping of a control to a severity and a rationale.
* The idea of a stable check ID that can be referenced in documentation.

Differences: Yata Guard has no SCAP content or compliance profiles. It offers
narrow, confirmed fixes for supported findings, rather than blanket remediation scripts.
Yata Guard is a first-pass health check, not an auditor.

### Windows Security (the UX benchmark)

The design was benchmarked against Windows Security UX, where security status
is one screen: a score or shield, a short list of recommended actions, and a
"fix" button per item. Linux tooling usually hands the user a 300-line log.

Borrowed:

* One headline score, one list of things to look at, plain-language reasons.
* The notion that "no action needed" is a valid and reassuring result.

Differences: Yata Guard scans are read-only and never change the system silently.
Supported findings have an explicit Fix action that requires authentication and
confirmation; unsupported findings keep a recommended command and explanation.

## Comparison at a glance

| | Lynis | rkhunter | ClamAV | UFW/fail2ban | OpenSCAP | Yata Guard |
| --- | --- | --- | --- | --- | --- | --- |
| Primary job | Audit | Rootkit signs | Antivirus | Firewall / bans | Compliance | Audit + guidance |
| Read-only | Yes | Yes | Yes (scan) | No (manages rules) | Can remediate | **Scan: yes; fixes: explicit** |
| Single score | Hardening index | No | No | No | Per profile | **0-100 + grade** |
| Guided fixes | Suggestions | Warnings | Quarantine | Commands | Scripts | **Plain-language fix per check** |
| Desktop GUI | No | No | GUI front ends | Some | Some | **Built-in Slint UI** |
| Resource policy | Shell, unbounded | Shell | Daemon | Daemon | Heavy | **4 threads, deadlines, caps** |
| Machine-readable | Log + report | Log | Log | Log | XML/ARF | **Stable JSON** |
| Install footprint | Small | Small | Medium | Small | Large | **Single binary + small libs** |

## What Yata Guard adds

* **A typed engine.** Checks return structured outcomes, not log lines. The
  same finding drives the CLI, the GUI and JSON without re-parsing text.
* **A score a person can read.** Severity-weighted, with reviews counted
  partially and informational/skipped checks excluded. Categories show where
  the score comes from.
* **A real desktop experience.** Dark, quiet, keyboard-friendly enough for a
  first scan; no terminal required to understand the result. The UI carries
  a navy, charcoal and emerald/teal visual system with an eye-style mark.
* **Heuristic threat detection.** Malware, exposure and USB domains are
  covered by read-only heuristics (hidden executables, miner/botnet process
  signatures, ransomware naming, sysctl exposure, udev rule risk, composite
  USB devices) plus optional engines (ClamAV, YARA, debsums, dpkg --verify,
  rpm -Va, smartctl) that degrade to informational when the tool is missing.
  These findings are indicators, not proof: nothing here can confirm a
  machine is clean.
* **Safety as a feature.** Scans are read-only and do not use root by default;
  remediation is separate, explicit and administrator-authenticated. There is
  no telemetry or remote collection. Every privileged check is explicit and
  skippable.
* **Bounded work.** Four workers, ten seconds per check, 120 seconds overall,
  capped reads and killed subprocesses. A scan is safe to run while working.

## Gaps and roadmap

Honest limitations, in rough priority order:

1. **File-integrity baseline.** Record hashes of critical files and report
   changes, with an explicit "accept new baseline" action.
2. **Signature-backed rootkit and malware checks.** Build or integrate a
   maintained signature database as a Yata Guard-owned engine instead of relying
   only on current heuristic packs.
3. **Remediation previews.** Generate a diff and a command list for the operator
   to review, still without applying it automatically.
4. **Live monitoring.** An optional tray/daemon mode for new listening ports,
   new SUID files and failed-login bursts.
5. **More distributions.** Validate package and firewall detection on Fedora,
   Arch and openSUSE, and add their update mechanisms.
6. **Compliance mapping.** Map check IDs to CIS controls for users who need it.
