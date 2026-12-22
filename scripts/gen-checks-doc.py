#!/usr/bin/env python3
"""Generate docs/CHECKS.md from the check registry.

Usage:
    python3 scripts/gen-checks-doc.py [path/to/yata-cli]

The default binary is target/debug/yata-cli. Build it first with
`cargo build -p yata-cli`, or point the script at target/release/yata-cli.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "CHECKS.md"

CATEGORY_ORDER = [
    "malware",
    "exposure",
    "system",
    "access",
    "updates",
    "persistence",
    "network",
    "devices",
    "integrity",
    "diagnostics",
]
CATEGORY_LABEL = {
    "malware": "Malware",
    "exposure": "Exposure",
    "system": "System",
    "access": "Access",
    "updates": "Updates",
    "persistence": "Persistence",
    "network": "Network",
    "devices": "Devices",
    "integrity": "Integrity",
    "diagnostics": "Diagnostics",
}
CATEGORY_BLURB = {
    "malware": "Malware, bloatware and active threat indicators",
    "exposure": "Exploit-prone settings and attack surface",
    "system": "Kernel, boot and low-level protections",
    "access": "Accounts, firewall and authentication",
    "updates": "Patching, signatures and time",
    "persistence": "Autostart, cron and suspicious processes",
    "network": "Listening services and name resolution",
    "devices": "USB devices, removable media and udev rules",
    "integrity": "File permissions, corruption and tamper indicators",
    "diagnostics": "Health, storage and failed services",
}
SEVERITY_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}
PRIVILEGE_LABEL = {"user": "normal user", "root": "administrator"}


def load(binary: str) -> list[dict]:
    result = subprocess.run(
        [binary, "list", "--json"], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        sys.exit(f"{binary} list --json failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def escape(text: str) -> str:
    return text.replace("|", "\\|")


def main() -> None:
    binary = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "target" / "debug" / "yata-cli")
    checks = load(binary)
    checks.sort(key=lambda c: (CATEGORY_ORDER.index(c["category"]), c["id"]))

    lines: list[str] = []
    add = lines.append

    add("# Check reference")
    add("")
    add(
        f"Yata Guard ships **{len(checks)} security checks** in ten categories. "
        "Scans are read-only: every check only reads files, configuration and "
        "process state. Findings carry plain-language guidance, and supported "
        "fixes can be applied explicitly through the desktop app or "
        "`yata-cli fix <ID>`."
    )
    add("")
    add(
        "> This file is generated from the check registry. Regenerate it with "
        "`python3 scripts/gen-checks-doc.py` after changing a check."
    )
    add("")
    add("## Summary")
    add("")
    add("| ID | Check | Category | Severity | Runs as |")
    add("| --- | --- | --- | --- | --- |")
    for check in checks:
        add(
            "| `{id}` | {title} | {category} | {severity} | {privilege} |".format(
                id=check["id"],
                title=escape(check["title"]),
                category=CATEGORY_LABEL[check["category"]],
                severity=SEVERITY_LABEL[check["severity"]],
                privilege=PRIVILEGE_LABEL[check["privilege"]],
            )
        )
    add("")

    for category in CATEGORY_ORDER:
        group = [c for c in checks if c["category"] == category]
        if not group:
            continue
        add(f"## {CATEGORY_LABEL[category]}")
        add("")
        add(f"_{CATEGORY_BLURB[category]}._")
        add("")
        for check in group:
            add(f"### `{check['id']}` {check['title']}")
            add("")
            meta = [
                f"**Severity:** {SEVERITY_LABEL[check['severity']]}",
                f"**Runs as:** {PRIVILEGE_LABEL[check['privilege']]}",
            ]
            if check["tags"]:
                meta.append("**Tags:** " + ", ".join(f"`{t}`" for t in check["tags"]))
            add(" · ".join(meta))
            add("")
            add(f"**Why it matters.** {check['why']}")
            add("")
            add(f"**Recommended fix.** {check['remediation']}")
            add("")
            if check["references"]:
                add("**References**")
                add("")
                for reference in check["references"]:
                    add(f"- <{reference}>")
                add("")

    add("## How checks are scored")
    add("")
    add(
        "Each check has a severity weight: Critical 10, High 6, Medium 3, Low 1, "
        "Info 0. A pass earns the full weight, a review earns 45%, and a risk "
        "earns nothing. Informational, skipped and errored checks are excluded "
        "from the score. Grades are A (90-100), B (80-89), C (70-79), D (60-69) "
        "and F (below 60)."
    )
    add("")
    add(
        "Checks marked **administrator** are skipped gracefully during a normal "
        "user scan. Use `yata-cli scan --elevated` (pkexec) or start the desktop "
        "app as administrator to include them."
    )
    add("")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(checks)} checks)")


if __name__ == "__main__":
    main()
