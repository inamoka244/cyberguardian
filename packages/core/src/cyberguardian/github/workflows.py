"""GitHub Actions workflow security analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml

PRIVILEGED_TRIGGERS = ("pull_request_target", "issue_comment", "workflow_run", "discussion")
UNTRUSTED_EXPRESSIONS = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion)\.(?:title|body|message|number|labels|milestone|assignee|assignees|requested_reviewers|head\.ref|head\.repo\.clone_url|head\.repo\.full_name|head\.label|base\.ref)|github\.head_ref|github\.event\.pull_request\.head\.sha|inputs\.[a-zA-Z_]+)\s*\}\}"
)
PR_HEAD_CHECKOUT = re.compile(r"github\.event\.pull_request\.head\.(?:ref|sha|repo)", re.I)
# `VAR="${{ github.event.x.y }}"` is the documented safe hand-off (value goes through an
# environment variable), so lines that only assign an expression to a variable are ignored.
SAFE_ENV_ASSIGNMENT = re.compile(r"""^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*["']\$\{\{[^}]+\}\}["']\s*$""")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
FIRST_PARTY = {"actions", "github"}
GITHUB_HOSTS = ("github.com",)


@dataclass
class WorkflowFindings:
    script_injections: list[dict[str, Any]] = field(default_factory=list)
    unsafe_checkouts: list[dict[str, Any]] = field(default_factory=list)
    excessive_permissions: list[dict[str, Any]] = field(default_factory=list)
    unpinned_actions: list[dict[str, Any]] = field(default_factory=list)
    secrets_in_privileged: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    workflows_scanned: int = 0


def _jobs(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    return jobs if isinstance(jobs, dict) else {}


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _normalize_uses(uses: str) -> tuple[str, str, str]:
    """Return (owner, repo, ref) for a ``uses`` string, ignoring docker:// forms."""
    if not isinstance(uses, str) or uses.startswith("docker://"):
        return "", "", ""
    parts = uses.split("@")
    ref = parts[1] if len(parts) > 1 else ""
    path = parts[0].split("/")
    owner = path[0] if path else ""
    repo = path[1] if len(path) > 1 else ""
    return owner.lower(), repo.lower(), ref


def analyze_workflow(path: str, text: str) -> WorkflowFindings:
    out = WorkflowFindings(workflows_scanned=1)
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        out.errors.append({"path": path, "error": f"YAML parse error: {exc.__class__.__name__}"})
        return out
    if not isinstance(doc, dict):
        out.errors.append({"path": path, "error": "workflow is not a mapping"})
        return out

    triggers_raw = doc.get("on") if "on" in doc else doc.get(True)  # YAML parses bare `on` as True
    triggers: list[str] = []
    if isinstance(triggers_raw, str):
        triggers = [triggers_raw]
    elif isinstance(triggers_raw, list):
        triggers = [t for t in triggers_raw if isinstance(t, str)]
    elif isinstance(triggers_raw, dict):
        triggers = list(triggers_raw.keys())
    privileged = sorted(set(triggers) & set(PRIVILEGED_TRIGGERS))

    top_perms = doc.get("permissions")
    if top_perms == "write-all":
        out.excessive_permissions.append({"path": path, "scope": "workflow", "permissions": "write-all"})

    for job_name, job in _jobs(doc).items():
        job_perms = job.get("permissions", top_perms)
        if job.get("permissions") == "write-all":
            out.excessive_permissions.append({"path": path, "scope": f"job:{job_name}", "permissions": "write-all"})
        if (
            privileged
            and isinstance(job_perms, dict)
            and any(v not in (False, "none", "read") for v in job_perms.values())
        ):
            out.excessive_permissions.append(
                {
                    "path": path,
                    "scope": f"job:{job_name}",
                    "permissions": str(job_perms),
                    "trigger": privileged,
                }
            )
        if (
            privileged
            and isinstance(top_perms, dict)
            and any(v not in (False, "none", "read") for v in top_perms.values())
        ):
            out.excessive_permissions.append(
                {
                    "path": path,
                    "scope": "workflow",
                    "permissions": str(top_perms),
                    "trigger": privileged,
                }
            )

        checks_out_pr_head = False
        for idx, step in enumerate(_steps(job)):
            uses = step.get("uses")
            if isinstance(uses, str):
                owner, repo, ref = _normalize_uses(uses)
                if owner in FIRST_PARTY and repo == "checkout":
                    with_ = step.get("with") or {}
                    ref_val = str(with_.get("ref") or "")
                    repo_val = str(with_.get("repository") or "")
                    if PR_HEAD_CHECKOUT.search(ref_val) or PR_HEAD_CHECKOUT.search(repo_val):
                        checks_out_pr_head = True
                elif owner and not SHA_RE.match(ref) and ref:
                    out.unpinned_actions.append({"path": path, "job": job_name, "step": idx + 1, "action": uses})
            run = step.get("run")
            if isinstance(run, str):
                for line_no, line in enumerate(run.splitlines(), start=1):
                    if SAFE_ENV_ASSIGNMENT.match(line):
                        continue
                    for m in UNTRUSTED_EXPRESSIONS.finditer(line):
                        out.script_injections.append(
                            {
                                "path": path,
                                "job": job_name,
                                "step": idx + 1,
                                "line": line_no,
                                "expression": m.group(0)[:120],
                            }
                        )

        if privileged:
            if checks_out_pr_head:
                out.unsafe_checkouts.append({"path": path, "job": job_name, "trigger": privileged})
            body = yaml.safe_dump(job, default_flow_style=True)
            if "secrets." in body:
                out.secrets_in_privileged.append({"path": path, "job": job_name, "trigger": privileged})
    return out


def merge(into: WorkflowFindings, other: WorkflowFindings) -> WorkflowFindings:
    into.script_injections += other.script_injections
    into.unsafe_checkouts += other.unsafe_checkouts
    into.excessive_permissions += other.excessive_permissions
    into.unpinned_actions += other.unpinned_actions
    into.secrets_in_privileged += other.secrets_in_privileged
    into.errors += other.errors
    into.workflows_scanned += other.workflows_scanned
    return into


__all__ = ["WorkflowFindings", "analyze_workflow", "merge"]
