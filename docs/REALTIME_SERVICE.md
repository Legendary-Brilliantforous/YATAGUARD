# Real-time protection service (`yata-guardd`)

`yata-guardd` is a small privileged native service (run as root) that adds
real-time protection on top of the read-only scan engine. It is offline-first
and uses only Linux kernel facilities and the local filesystem; no external
scanner, firewall tool or network call is involved.

## Architecture

* **`yata-guardd`** — root service. It loads the persistent policy, opens a
  local Unix socket at `/run/yata-guard/guardd.sock` (mode `0666` so desktop
  apps can read status), and starts the watchers.
* **fanotify engine (preferred)** — marks `/` for filesystem-wide
  `FAN_OPEN_EXEC_PERM` and `FAN_CLOSE_WRITE` events. Only paths under the
  configured `watched_roots` are evaluated. Confirmed Critical/High execution
  attempts are denied and logged; lower-severity findings create a pending
  prompt that waits for an operator decision (default: deny on timeout).
  Close-write events under high-risk locations (`/tmp`, `/var/tmp`, `/dev/shm`,
  `/run/media`, `/media`, `/home/*/Downloads`, `/home/*/Desktop`) are scanned
  and logged as detected, but are never blocked mid-write — an executable
  launched from that file is blocked at exec time.
* **monitor-only fallback** — if fanotify initialization or marking fails (or
  `--no-fanotify` is passed), the service reports the actual kernel error and
  falls back to a cheap shallow polling watcher over the same high-risk roots.
  It logs detections only and never pretends to block.
* **process monitor** — snapshots `/proc` at startup (existing processes are
  left alone) and checks newly spawned process executables under the watched
  roots. Confirmed threats are killed with `SIGKILL` after re-verifying the PID
  still points at the same executable; prompts are logged for visibility.
* **`yata-core` shared code** — `realtime.rs` exposes bounded single-file
  scanning with the native threat engine and a 2048-entry metadata cache;
  `service.rs` holds the policy, IPC request/response types, event/audit log
  helpers and the client plus kernel peer-credential check.

The service is deliberately fail-open on internal lookup/read errors (an
unanswered fanotify permission event would hang the system), while genuine
prompt timeouts and explicit block decisions fail closed.

## Enabling

The Debian package installs `/usr/bin/yata-guardd` and the unit
`/usr/lib/systemd/system/yata-guardd.service` but does not enable or start it
automatically:

```sh
sudo systemctl enable --now yata-guardd
systemctl status yata-guardd
```

Useful service options: `--foreground` (default; for systemd),
`--interval <secs>` (fallback/process polling, default 2),
`--no-fanotify` (force monitor-only) and `--prompt-timeout <secs>` (runtime
override of the policy prompt timeout).

## CLI commands

Read-only commands work as a normal user; mutating commands re-execute through
`pkexec`/`sudo` and require root.

```sh
yata-cli protection status
yata-cli protection events --limit 40
yata-cli protection pending
yata-cli protection scan /tmp/suspicious-file

sudo yata-cli protection allow /home/alice/tools/
sudo yata-cli protection block /tmp/untrusted
sudo yata-cli protection unblock /tmp/untrusted
sudo yata-cli protection remove-allow /home/alice/tools/
sudo yata-cli protection respond <pending-id> allow-once
sudo yata-cli protection respond <pending-id> allow-persistent
sudo yata-cli protection respond <pending-id> block
sudo yata-cli protection respond <pending-id> defer
sudo yata-cli protection undo <event-id>
sudo yata-cli protection pause
sudo yata-cli protection resume
```

Decision values: `allow-once`, `allow-persistent` (also adds the path to the
allow list), `block`, `defer` (deny). Blocked exec events with `undoable: true`
can be undone by adding the path to the allow list.

## Policy file

Policy lives at `/etc/yata-guard/policy.json` (directories can be overridden
with `YATA_GUARD_POLICY_DIR`, `YATA_GUARD_STATE_DIR` and
`YATA_GUARD_RUNTIME_DIR`). Missing or invalid files fall back to defaults:

```json
{
  "allowed_paths": [],
  "blocked_paths": [],
  "excluded_paths": [],
  "watched_roots": ["/home", "/tmp", "/var/tmp", "/dev/shm", "/run/media", "/media"],
  "prompt_timeout_secs": 20,
  "auto_block_confirmed": true,
  "monitor_processes": true
}
```

Path entries in `allowed_paths`, `blocked_paths` and `excluded_paths` match an
exact path unless they end in `/`, in which case they match that directory
prefix. Watched roots match themselves and everything beneath them. Requests
update the policy atomically (`policy.json.tmp` then rename).

Events are appended as JSON Lines to `/var/lib/yata-guard/events.jsonl`;
human-readable audit lines (`timestamp kind=... path=... decision=...`) go to
`/var/lib/yata-guard/audit.jsonl`. Live service state is mirrored to
`/var/lib/yata-guard/service.json`.

## Security model

* The socket is world-connectable so unprivileged UIs can query `status`,
  `events`, `pending` and `scan_path`.
* Every mutating request (`respond`, `allow_path`, `block_path`,
  `unblock_path`, `remove_allow`, `undo`, `pause`, `resume`) is authorized by
  the kernel `SO_PEERCRED` peer uid; only uid 0 is accepted. Denied attempts are
  written to the audit/event log and answered with
  `administrator privileges required`.
* The CLI re-executes mutating `protection` commands via `pkexec` or `sudo`.
  Socket permissions are intentionally not a substitute for peer-credential
  checks.
* `yata-guardd` refuses to start unless effective uid is 0, and the socket is
  removed on clean shutdown.

## Limitations

* Execution blocking applies to the `FAN_OPEN_EXEC_PERM` permission event, not
  a global "deny every open" policy; already-running processes are not
  retroactively blocked, and fanotify support depends on the kernel and
  filesystem (some network/FUSE filesystems or restricted containers may
  refuse the mark and fall back to monitor-only).
* Write monitoring is detection-only: writes are not denied because blocking
  arbitrary writes can corrupt data; the resulting executable is blocked at
  exec time. Prompt decisions are handled by the service and shown via
  `pending`; Phase 1 process prompts are logged rather than shown as pending
  UI dialogs.
* Undo is available only for the most recent 500 events held in memory and
  only for blocked exec events; process kills cannot be undone.
* There is no external antivirus/firewall integration and no network access.
