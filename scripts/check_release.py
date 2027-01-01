"""Release gate: every version declaration must match the git tag (``vX.Y.Z`` -> ``X.Y.Z``).

Also checks that the tag has an entry in CHANGELOG.md. Exits non-zero on any mismatch.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {
    "pyproject.toml": lambda text: tomllib.loads(text)["project"]["version"],
    "packages/core/pyproject.toml": lambda text: tomllib.loads(text)["project"]["version"],
    "apps/api/pyproject.toml": lambda text: tomllib.loads(text)["project"]["version"],
    "apps/agent/pyproject.toml": lambda text: tomllib.loads(text)["project"]["version"],
    "packages/core/src/cyberguardian/__init__.py": lambda text: re.search(r'__version__ = "([^"]+)"', text).group(1),  # type: ignore[union-attr]
    "apps/web/package.json": lambda text: re.search(r'"version":\s*"([^"]+)"', text).group(1),  # type: ignore[union-attr]
    "apps/web/src/lib/version.ts": lambda text: re.search(r'APP_VERSION = "([^"]+)"', text).group(1),  # type: ignore[union-attr]
}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not argv[1].startswith("v"):
        print("usage: check_release.py vX.Y.Z", file=sys.stderr)
        return 2
    expected = argv[1][1:]
    ok = True
    for rel, extract in SOURCES.items():
        found = extract((ROOT / rel).read_text())
        status = "ok " if found == expected else "BAD"
        if found != expected:
            ok = False
        print(f"{status} {rel}: {found}")
    changelog = (ROOT / "CHANGELOG.md").read_text()
    if not re.search(rf"^##\s+\[?{re.escape(expected)}\]?", changelog, re.M):
        print(f"BAD CHANGELOG.md: no entry for {expected}")
        ok = False
    else:
        print(f"ok  CHANGELOG.md: entry for {expected}")
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv))
