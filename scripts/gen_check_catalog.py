"""Generate docs/check-catalog.md from the rules registry (run: python scripts/gen_check_catalog.py)."""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

from cyberguardian.remediation import ACTIONS
from cyberguardian.rules import all_checks

OUT = Path(__file__).resolve().parent.parent / "docs" / "check-catalog.md"
SCANNERS = {"website": "Website checks", "github": "GitHub repository checks", "windows": "Windows device checks"}


def main() -> int:
    checks = sorted(all_checks(), key=lambda c: (c.scanner, c.id))
    by_scanner: dict[str, list] = defaultdict(list)
    for c in checks:
        by_scanner[c.scanner].append(c)
    lines = [
        "# Check catalogue",
        "",
        "Every check CyberGuardian can run, generated from the rules registry (`python scripts/gen_check_catalog.py`).",
        "Severity is assigned deterministically by the rules engine; it is independent of the confidence column.",
        "Extended checks (website) only run after domain ownership is verified.",
        "",
        f"Total: **{len(checks)} checks** · {len(ACTIONS)} allow-listed remediation actions · scoring policy 1.0.0.",
        "",
    ]
    for scanner, title in SCANNERS.items():
        items = by_scanner.get(scanner, [])
        lines += [
            f"## {title} ({len(items)})",
            "",
            "| Check ID | Title | Severity on fail | Category | Extended |",
            "|---|---|---|---|---|",
        ]
        for c in items:
            sev = c.severity_on_fail.value
            lines.append(f"| `{c.id}` | {c.title} | {sev} | {c.category} | {'yes' if c.extended else '—'} |")
        lines.append("")
    lines += [
        "## Allow-listed remediation actions",
        "",
        "| Action ID | Title | Risk | Admin | Reboot | Rollback | Verifies with |",
        "|---|---|---|---|---|---|---|",
    ]
    for action_id in sorted(ACTIONS):
        meta = ACTIONS[action_id].meta
        lines.append(
            f"| `{action_id}` | {meta.title} | {meta.risk.value} | {'yes' if 'administrator' in meta.required_permissions else '—'} | "
            f"{'may' if meta.requires_reboot else 'no'} | {'yes' if meta.rollback_available else 'no'} | `{meta.verification_check_id}` |"
        )
    lines += [
        "",
        "Only the actions above can ever be executed. Anything else, including anything suggested by the AI assistant, is denied by policy.",
        "",
    ]
    OUT.write_text("\n".join(lines))
    print(f"wrote {OUT} ({len(checks)} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
