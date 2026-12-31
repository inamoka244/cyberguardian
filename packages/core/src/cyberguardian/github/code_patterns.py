"""Pattern-based source-code checks.

These are heuristics with medium/low confidence by design: they point reviewers at
code worth a manual look and never claim a confirmed vulnerability.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# (check_id, file extensions, regex, optional per-line exclusion regex)
PATTERNS: list[tuple[str, tuple[str, ...], re.Pattern[str], re.Pattern[str] | None]] = [
    (
        "gh.code.shell_injection",
        (".py",),
        re.compile(
            r"(?:subprocess\.(?:run|call|check_output|check_call|Popen)|os\.system|os\.popen|commands\.getoutput)\s*\([^)]*(?:shell\s*=\s*True|f\"|f'|%s|\+)",
            re.S,
        ),
        None,
    ),
    (
        "gh.code.shell_injection",
        (".js", ".ts", ".mjs", ".cjs"),
        re.compile(
            r"(?:child_process\.)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|f?\"[^\"]*\"\s*\+|'[^']*'\s*\+|\w+\s*\+)"
        ),
        None,
    ),
    (
        "gh.code.shell_injection",
        (".php",),
        re.compile(r"\b(?:shell_exec|passthru|system|exec)\s*\(\s*[\"'].*\$"),
        None,
    ),
    (
        "gh.code.dangerous_functions",
        (".py",),
        re.compile(r"\b(?:eval|exec)\s*\(\s*(?:input\(|request|data|args|req\b|params|os\.environ)"),
        None,
    ),
    (
        "gh.code.dangerous_functions",
        (".py",),
        re.compile(r"\b(?:pickle|cPickle|dill|shelve)\.(?:loads?|load)\s*\("),
        None,
    ),
    (
        "gh.code.dangerous_functions",
        (".py",),
        re.compile(r"\byaml\.(?:load|load_all|full_load|unsafe_load)\s*\([^)]*\)\s*(?:#.*)?$", re.M),
        re.compile(r"Loader\s*=\s*yaml\.SafeLoader|SafeLoader|CSafeLoader"),
    ),
    (
        "gh.code.dangerous_functions",
        (".js", ".ts", ".mjs", ".cjs"),
        re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bchild_process\.exec\b"),
        None,
    ),
    (
        "gh.code.insecure_tls",
        (".py",),
        re.compile(r"\bverify\s*=\s*False\b"),
        None,
    ),
    (
        "gh.code.insecure_tls",
        (".js", ".ts", ".mjs", ".cjs", ".json"),
        re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        None,
    ),
    (
        "gh.code.hardcoded_credentials",
        (".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs"),
        re.compile(
            r"(?i)\b(?:password|passwd|secret|api[_\-]?key|auth[_\-]?token)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']",
            re.I,
        ),
        re.compile(
            r"(?i)example|placeholder|your[_-]|changeme|dummy|\$\{|<[^>]+>|\{\{|os\.environ|getenv|config|process\.env|ENV\["
        ),
    ),
    (
        "gh.code.weak_cryptography",
        (".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs"),
        re.compile(
            r"\b(?:hashlib\.(?:md5|sha1)\s*\(|CryptoJS\.MD5\b|CryptoJS\.SHA1\b|MessageDigest\.getInstance\(\s*[\"'](?:MD5|SHA-1)[\"']|md5\(|sha1\()"
        ),
        re.compile(r"(?i)checksum|hashlib\.usedforsecurity\s*=\s*False|etag|fingerprint"),
    ),
    (
        "gh.code.weak_cryptography",
        (".js", ".ts", ".mjs", ".cjs"),
        re.compile(r"Math\.random\(\)"),
        re.compile(r"(?i)(?:shuffle|animation|particle|jitter|game|dice|color|colour)"),
    ),
    (
        "gh.code.sql_interpolation",
        (".py",),
        re.compile(
            r"(?:cursor\.)?(?:execute|executemany|executescript)\s*\(\s*(?:f[\"'][^\"']*\{|[\"'][^\"']*%s[^\"']* [\"']\s*%|[\"'][^\"']* [\"']\s*\+|[\"'][^\"']*\{[^}]*\}[\"']\s*\.format)",
            re.S,
        ),
        None,
    ),
    (
        "gh.code.sql_interpolation",
        (".js", ".ts", ".php", ".java", ".go", ".rb"),
        re.compile(r"(?:query|execute|raw|exec)\s*\(\s*(?:`[^`]*\$\{|f?\"[^\"]*\"\s*\+|'[^']*'\s*\+)", re.I),
        None,
    ),
    (
        "gh.code.debug_enabled",
        (".py",),
        re.compile(r"^\s*DEBUG\s*=\s*True\b", re.M),
        None,
    ),
    (
        "gh.code.debug_enabled",
        (".js", ".ts", ".json"),
        re.compile(r"[\"']?debug[\"']?\s*:\s*true"),
        None,
    ),
]

SKIP_DIRS = (
    "node_modules/",
    "vendor/",
    ".git/",
    "dist/",
    "build/",
    "target/",
    "__pycache__/",
    ".venv/",
    "migrations/",
    "test",
    "spec/",
    "fixtures/",
)


@dataclass(frozen=True)
class CodeMatch:
    check_id: str
    path: str
    line: int
    snippet: str


def scan_code(files: list[tuple[str, str | None]], *, max_matches_per_check: int = 25) -> list[CodeMatch]:
    by_check: dict[str, int] = {}
    out: list[CodeMatch] = []
    for path, text in files:
        if text is None or any(seg in path for seg in SKIP_DIRS) or path.endswith((".min.js", ".lock", ".pb.go")):
            continue
        for check_id, extensions, pattern, exclusion in PATTERNS:
            if not path.endswith(extensions):
                continue
            for m in pattern.finditer(text):
                if by_check.get(check_id, 0) >= max_matches_per_check:
                    break
                if exclusion and exclusion.search(m.group(0)):
                    continue
                line = text.count("\n", 0, m.start()) + 1
                snippet = m.group(0).strip().replace("\n", " ")[:160]
                by_check[check_id] = by_check.get(check_id, 0) + 1
                out.append(CodeMatch(check_id, path, line, snippet))
    return out


__all__ = ["PATTERNS", "CodeMatch", "scan_code"]
