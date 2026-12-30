# Active Defense Daemon & Rollback Design (Yata Guard)

## Understanding Summary
- **What is being built**: A lightweight background daemon (`yata-guard --daemon`) that continuously monitors system processes and network connections in real time, with interactive user threat prompts and robust rollback capabilities.
- **Why it exists**: To provide proactive real-time security while maintaining low resource overhead and guaranteeing complete user control and undo/rollback safety.
- **Who it is for**: Home and small-server Linux users requiring automated protection with explicit safeguards.
- **Key constraints**: Low CPU/RAM footprint, prompt-based threat mitigation (never silent destructive actions), and full rollback support.
- **Explicit non-goals**: Unsigned kernel-space interceptors or high-overhead sandboxing.

## Decision Log
1. **Daemon Architecture**: Chose user-space periodic polling (`/proc` and netlink socket table inspection every 5–10s) over custom kernel modules to eliminate crash/panic risks and ensure portability across Zorin OS / Ubuntu / Debian.
2. **Threat Mitigation**: Chose interactive decision prompting (quarantine or allow) rather than silent blocking, ensuring zero accidental breakage of legitimate software.
3. **Rollback Strategy**: Leveraged the existing Quarantine store restore capability (`restore()`) combined with transactional audit and rollback journals (`audit.jsonl`), ensuring every mitigation action is 100% reversible.

## Architecture & Components
- `yata_core::daemon`: Polling loop, state delta tracking, and event emission.
- `yata_core::quarantine`: File isolation and one-click restore rollback.
- `audit.jsonl`: Action history and rollback tracking.
