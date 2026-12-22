# Contributing to Yata Guard

Thank you for helping improve Yata Guard. Contributions are welcome for security checks, remediation fixes, the Rust core, the Slint desktop interface, documentation, and tests.

Yata Guard is an actively developed Linux security tool. Stability and safety take priority over adding more findings.

## Before you start

- Open an issue or discussion for a significant feature, behavioral change, or new remediation action.
- Read `README.md` and `docs/ARCHITECTURE.md` to understand the engine, scoring model, privilege boundary, and resource limits.
- Use `docs/CHECKS.md` as the public check catalog; the source registry is the authority for generated documentation.
- Work only on systems you own or are authorized to inspect.
- Do not add secrets, credentials, personal data, proprietary firmware, or activation-gated material.

## Safety and remediation rules

Yata Guard has two distinct paths:

1. **Scanning** is read-only.
2. **Remediation** changes the system only when the user explicitly chooses a fix.

Every automated fix must:

- target exactly one documented finding or check ID;
- show or describe what it will change;
- require administrator authentication for system-level changes;
- be narrowly scoped and avoid deleting files or disabling services unless that behavior is clearly justified;
- be idempotent whenever practical;
- verify the resulting state when possible;
- never run automatically during a scan;
- handle missing tools, unsupported kernels, and permission failures gracefully;
- include unit tests for parsing, configuration merging, and failed-state handling;
- update the CLI, GUI, README, architecture docs, and check reference consistently.

Do not weaken the existing safety model, resource limits, cancellation behavior, privilege skips, or read-only scan guarantees.

## Development setup

Requirements:

- Rust 1.85 or newer;
- a Linux development machine or VM;
- an X11 or Wayland session for GUI work;
- `rustfmt` and Clippy;
- optional platform tools may be needed for targeted tests (for example `systemctl`, `sysctl`, `ufw`, or a maintained signature scanner).

From the repository root:

```sh
cargo fmt --all
cargo test --workspace
cargo clippy --workspace --all-targets
cargo build --release --workspace
```

Run the terminal tool and desktop app with:

```sh
cargo run -p yata-cli -- scan
cargo run -p yata-gui
```

## Adding a security check

A check must provide:

- a stable ID and category;
- severity and privilege requirements;
- a plain-language explanation of why the finding matters;
- evidence details with meaningful status values;
- actionable remediation guidance;
- references and tags;
- bounded reads, subprocesses, and deadlines;
- unit tests for every parser or detector with meaningful edge cases.

Checks should be conservative: a heuristic is an indicator, not proof. Prefer informational or skipped outcomes when the required evidence or tool is unavailable, rather than claiming a false pass or fail.

If an automated fix is planned, implement it in `crates/yata-core/src/remediate.rs` and expose it through the CLI and GUI only after review. A manual fix may remain guidance text until automated remediation is safe to implement.

## Testing

Run the complete relevant test suite after every change:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all --check
```

For a check or fix that requires administrator privileges, test both paths:

- normal user session: no elevation, no system changes;
- administrator/`pkexec` session: explicit approval, successful fix and verification;
- cancelled authentication: no system changes and a clear result;
- unsupported kernel/tool state: visible skip or error, not a false pass.

Never test destructive actions against a live machine unless you own it and intentionally accept the risk.

## Documentation

When behavior changes, update every affected public surface:

- `README.md`;
- `docs/ARCHITECTURE.md`;
- `docs/CHECKS.md`;
- `scripts/gen-checks-doc.py` (for generated check-reference rules);
- CLI help text and GUI labels;
- JSON/report behavior, if the schema changes.

Regenerate the check reference after changing the registry:

```sh
python3 scripts/gen-checks-doc.py target/release/yata-cli
```

Keep commands accurate and avoid documenting a fix as automatic unless it has been implemented and confirmed.

## Pull requests

A pull request should include:

- a short description of the problem and the proposed solution;
- the affected check IDs or modules;
- the test commands run and their results;
- any kernel, distribution, or privilege assumptions;
- screenshots for visible UI changes;
- an explicit risk assessment for remediation changes;
- documentation updates in the same pull request.

Small, focused changes are easier to review. Do not mix unrelated features or silent compatibility changes in one pull request.

## License

By contributing, you agree that your contributions will be licensed under the same MIT license as Yata Guard. See `LICENSE`.
