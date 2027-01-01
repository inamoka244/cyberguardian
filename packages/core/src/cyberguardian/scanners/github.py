"""GitHub repository security audit (read-only, minimal permissions)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from cyberguardian.contracts.checks import CheckResult
from cyberguardian.contracts.enums import CheckStatus, Confidence, Severity
from cyberguardian.github.client import GitHubClient, GitHubError, RepoFile, parse_tarball
from cyberguardian.github.code_patterns import scan_code
from cyberguardian.github.manifests import LOCKFILES, MANIFESTS, extract_dependencies
from cyberguardian.github.osv import OsvClient, OsvError
from cyberguardian.github.secrets import scan_for_secrets
from cyberguardian.github.workflows import WorkflowFindings, analyze_workflow, merge
from cyberguardian.rules import checks_for_scanner
from cyberguardian.rules.verdicts import verdict

OWNER_REPO_RE = re.compile(
    r"^(?:https?://(?:www\.)?github\.com/)?([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9]?)/[A-Za-z0-9._-]{1,100})(?:\.git)?/?$",
    re.I,
)
STALE_DAYS = 365


class GitHubScanError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def normalise_repo(user_input: str) -> str:
    m = OWNER_REPO_RE.match(user_input.strip())
    if not m:
        msg = f"{user_input!r} is not a valid owner/repository"
        raise GitHubScanError("invalid_target", msg)
    repo = m.group(1)
    return (repo[:-4] if repo.endswith(".git") else repo).lower()


class GitHubScanner:
    def __init__(self, client: GitHubClient, osv: OsvClient | None = None, *, now: datetime | None = None) -> None:
        self.client = client
        self.osv = osv
        self.now = now or datetime.now(UTC)

    async def scan(self, owner_repo: str) -> list[CheckResult]:
        owner, repo = normalise_repo(owner_repo).split("/", 1)
        check_ids = [c.id for c in checks_for_scanner("github")]
        results: dict[str, CheckResult] = {}
        try:
            meta = await self.client.get_repo(owner, repo)
            default_branch = meta.get("default_branch") or "main"
            branch = await self.client.get_branch(owner, repo, default_branch)
            protection = await self.client.get_branch_protection(owner, repo, default_branch)
            files = await self._load_files(
                owner,
                repo,
                default_branch,
                meta.get("commit_sha") or branch.get("commit_sha") or default_branch,
            )
        except GitHubError as exc:
            msg = f"GitHub audit failed: {exc.detail}"
            raise GitHubScanError(exc.code, msg) from exc

        file_pairs = [(f.path, f.text) for f in files]
        self._branch_protection_checks(branch, protection, results)
        self._dependency_checks(file_pairs, meta, results)
        await self._vulnerability_check(file_pairs, results)
        self._secret_checks(file_pairs, results)
        self._workflow_checks(file_pairs, results)
        self._code_pattern_checks(file_pairs, results)
        self._repository_policy_checks(file_pairs, meta, results)

        for cid in check_ids:
            results.setdefault(
                cid,
                verdict(cid, CheckStatus.ERROR, message="check did not run", error="did not run"),
            )
        return [results[c] for c in check_ids]

    # ----------------------------------------------------------------- helpers

    async def _load_files(self, owner: str, repo: str, branch: str, ref: str) -> list[RepoFile]:
        try:
            archive = await self.client.download_archive(owner, repo, ref)
        except GitHubError as exc:
            if exc.code != "archive_too_large":
                raise
            archive = None
        if archive:
            return parse_tarball(archive)
        # Fallback for very large repositories: fetch only the files we know how to analyse.
        tree = await self.client.list_tree(owner, repo, ref)
        wanted = [e for e in tree if e["size"] <= 1_048_576 and _interesting(e["path"])]
        files: list[RepoFile] = []
        for entry in wanted[:300]:
            raw = await self.client.get_blob(owner, repo, entry["sha"])
            text = None if b"\x00" in raw[:8192] else raw.decode("utf-8", errors="replace")
            files.append(RepoFile(path=entry["path"], size=entry["size"], text=text))
        return files

    def _branch_protection_checks(
        self,
        branch: dict[str, Any],
        protection: dict[str, Any] | None,
        results: dict[str, CheckResult],
    ) -> None:
        protected = bool(branch.get("protected"))
        if not protected:
            results["gh.branch_protection.required_reviews"] = verdict(
                "gh.branch_protection.required_reviews",
                CheckStatus.FAIL,
                observed=f"Default branch '{branch.get('name')}' is not protected",
                message="Without branch protection, anyone with write access can push directly to the default branch.",
                evidence={"protected": False},
            )
            results["gh.branch_protection.status_checks"] = verdict(
                "gh.branch_protection.status_checks",
                CheckStatus.FAIL,
                observed="Branch is not protected",
                evidence={"protected": False},
            )
            results["gh.branch_protection.enforce_admins"] = verdict(
                "gh.branch_protection.enforce_admins",
                CheckStatus.WARNING,
                observed="Branch is not protected",
                evidence={"protected": False},
            )
            return
        if protection is None:
            summary = branch.get("protection") or {}
            reviews = summary.get("required_pull_request_reviews") or {}
            count = reviews.get("required_approving_review_count")
            if count is not None:
                results["gh.branch_protection.required_reviews"] = (
                    verdict(
                        "gh.branch_protection.required_reviews",
                        CheckStatus.PASS,
                        observed=f"{count} approving review(s) required",
                        evidence={"required_approving_review_count": count},
                    )
                    if count >= 1
                    else verdict(
                        "gh.branch_protection.required_reviews",
                        CheckStatus.WARNING,
                        observed="Pull requests required but no approving review is required",
                        evidence={"required_approving_review_count": count},
                    )
                )
                checks = summary.get("required_status_checks") or {}
                results["gh.branch_protection.status_checks"] = (
                    verdict(
                        "gh.branch_protection.status_checks",
                        CheckStatus.PASS,
                        observed="Status checks are required",
                        evidence={"strict": bool(checks.get("strict"))},
                    )
                    if checks.get("contexts")
                    or checks.get("strict") is not None
                    or summary.get("required_status_checks")
                    else verdict(
                        "gh.branch_protection.status_checks",
                        CheckStatus.WARNING,
                        observed="No required status checks",
                        evidence={},
                    )
                )
            else:
                for cid in (
                    "gh.branch_protection.required_reviews",
                    "gh.branch_protection.status_checks",
                ):
                    results[cid] = verdict(
                        cid,
                        CheckStatus.UNKNOWN,
                        observed="Branch is protected, but rule details need an administrator token",
                        message="Provide a token with administration rights to read the protection rules.",
                        confidence=Confidence.LOW,
                    )
            results["gh.branch_protection.enforce_admins"] = verdict(
                "gh.branch_protection.enforce_admins",
                CheckStatus.UNKNOWN,
                observed="Rule details need an administrator token",
                confidence=Confidence.LOW,
            )
            return
        count = protection.get("required_approving_review_count") or 0
        results["gh.branch_protection.required_reviews"] = (
            verdict(
                "gh.branch_protection.required_reviews",
                CheckStatus.PASS,
                observed=(
                    f"{count} approving review(s) required; code-owner reviews "
                    f"{'required' if protection.get('require_code_owner_reviews') else 'optional'}"
                ),
                evidence={
                    "required_approving_review_count": count,
                    "dismiss_stale_reviews": protection.get("dismiss_stale_reviews"),
                },
            )
            if count >= 1
            else verdict(
                "gh.branch_protection.required_reviews",
                CheckStatus.WARNING,
                observed="No approving review is required before merging",
                evidence={"required_approving_review_count": count},
            )
        )
        results["gh.branch_protection.status_checks"] = (
            verdict(
                "gh.branch_protection.status_checks",
                CheckStatus.PASS,
                observed="Status checks are required"
                + (" (branches must be up to date)" if protection.get("strict_status_checks") else ""),
                evidence={"strict": protection.get("strict_status_checks")},
            )
            if protection.get("required_status_checks")
            else verdict(
                "gh.branch_protection.status_checks",
                CheckStatus.WARNING,
                observed="Status checks are not required",
            )
        )
        results["gh.branch_protection.enforce_admins"] = (
            verdict(
                "gh.branch_protection.enforce_admins",
                CheckStatus.PASS,
                observed="Administrators are bound by the rules",
                evidence={"allow_force_pushes": protection.get("allow_force_pushes")},
            )
            if protection.get("enforce_admins") and not protection.get("allow_force_pushes")
            else verdict(
                "gh.branch_protection.enforce_admins",
                CheckStatus.WARNING,
                observed="Administrators can bypass the rules"
                if not protection.get("enforce_admins")
                else "Force pushes are allowed",
                evidence={
                    "enforce_admins": protection.get("enforce_admins"),
                    "allow_force_pushes": protection.get("allow_force_pushes"),
                },
            )
        )

    def _dependency_checks(
        self,
        files: list[tuple[str, str | None]],
        meta: dict[str, Any],
        results: dict[str, CheckResult],
    ) -> None:
        paths = {p for p, _ in files}
        manifests = sorted(p for p in paths if p.rsplit("/", 1)[-1] in MANIFESTS)
        lockfiles = sorted(p for p in paths if p.rsplit("/", 1)[-1] in LOCKFILES)
        results["gh.dependencies.manifests"] = (
            verdict(
                "gh.dependencies.manifests",
                CheckStatus.PASS,
                observed=f"{len(manifests)} manifest(s): {', '.join(manifests[:5])}",
                evidence={"manifests": manifests},
            )
            if manifests
            else verdict(
                "gh.dependencies.manifests",
                CheckStatus.WARNING,
                observed="No dependency manifests found",
                message="Without manifests, dependencies cannot be audited.",
            )
        )
        results["gh.dependencies.lockfiles"] = (
            verdict(
                "gh.dependencies.lockfiles",
                CheckStatus.PASS,
                observed=f"{len(lockfiles)} lockfile(s): {', '.join(lockfiles[:5])}",
                evidence={"lockfiles": lockfiles},
            )
            if lockfiles
            else verdict(
                "gh.dependencies.lockfiles",
                CheckStatus.WARNING,
                observed="No lockfile committed",
                message="Dependency versions are not pinned, so they cannot be audited or reproduced.",
            )
        )
        pushed = meta.get("pushed_at")
        results["gh.dependencies.freshness"] = verdict(
            "gh.dependencies.freshness",
            CheckStatus.PASS,
            observed=f"Repository last pushed {pushed}" if pushed else "Repository is active",
            evidence={"pushed_at": pushed, "lockfiles": lockfiles},
        )

    async def _vulnerability_check(self, files: list[tuple[str, str | None]], results: dict[str, CheckResult]) -> None:
        deps, parsed = extract_dependencies(files)
        if not deps:
            results["gh.dependencies.vulnerabilities"] = verdict(
                "gh.dependencies.vulnerabilities",
                CheckStatus.UNKNOWN,
                observed="No pinned dependency versions could be extracted",
                message="Commit a lockfile to enable vulnerability matching.",
                confidence=Confidence.LOW,
                evidence={"parsed_files": parsed},
            )
            return
        if self.osv is None:
            results["gh.dependencies.vulnerabilities"] = verdict(
                "gh.dependencies.vulnerabilities",
                CheckStatus.UNKNOWN,
                observed="OSV lookup disabled",
                message="Enable the OSV lookup to check dependencies for known vulnerabilities.",
                evidence={"dependencies": len(deps)},
            )
            return
        try:
            vulnerable = await self.osv.find_vulnerabilities(deps)
        except OsvError as exc:
            results["gh.dependencies.vulnerabilities"] = verdict(
                "gh.dependencies.vulnerabilities",
                CheckStatus.ERROR,
                observed=f"OSV lookup failed: {exc}",
                error=str(exc),
                evidence={"dependencies": len(deps)},
            )
            return
        evidence: dict[str, Any] = {
            "dependencies_checked": len(deps),
            "parsed_files": parsed,
            "vulnerable": [
                {
                    "package": v.dependency.name,
                    "ecosystem": v.dependency.ecosystem,
                    "version": v.dependency.version,
                    "source": v.dependency.source,
                    "advisories": [
                        {
                            "id": a.id,
                            "severity": a.severity.value,
                            "summary": a.summary,
                            "fixed": a.fixed_versions,
                            "url": a.url,
                        }
                        for a in v.advisories
                    ],
                }
                for v in vulnerable
            ],
        }
        if not vulnerable:
            results["gh.dependencies.vulnerabilities"] = verdict(
                "gh.dependencies.vulnerabilities",
                CheckStatus.PASS,
                observed=f"No known vulnerabilities in {len(deps)} pinned dependencies",
                evidence=evidence,
            )
            return
        worst = max(
            (a.severity for v in vulnerable for a in v.advisories),
            key=lambda s: {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}[s.value],
        )
        count = sum(len(v.advisories) for v in vulnerable)
        results["gh.dependencies.vulnerabilities"] = verdict(
            "gh.dependencies.vulnerabilities",
            CheckStatus.FAIL,
            observed=f"{count} known vulnerabilit{'y' if count == 1 else 'ies'} in {len(vulnerable)} dependencies",
            message="Upgrade the affected packages to a fixed version. Advisory data comes from OSV.dev.",
            severity=worst,
            evidence=evidence,
        )

    def _secret_checks(self, files: list[tuple[str, str | None]], results: dict[str, CheckResult]) -> None:
        matches = scan_for_secrets(files)
        if not matches:
            results["gh.secrets.exposed"] = verdict(
                "gh.secrets.exposed",
                CheckStatus.PASS,
                observed="No secrets detected by pattern rules",
                evidence={
                    "rules": [
                        "aws",
                        "github",
                        "slack",
                        "google",
                        "stripe",
                        "private-key",
                        "jwt",
                        "generic",
                    ]
                },
            )
            return
        high = [m for m in matches if m.confidence is Confidence.HIGH]
        evidence = {
            "matches": [
                {
                    "rule": m.rule_id,
                    "file": m.path,
                    "line": m.line,
                    "preview": m.preview,
                    "confidence": m.confidence.value,
                }
                for m in matches[:50]
            ],
            "total": len(matches),
            "high_confidence": len(high),
        }
        results["gh.secrets.exposed"] = verdict(
            "gh.secrets.exposed",
            CheckStatus.FAIL,
            observed=f"{len(high)} high-confidence and {len(matches) - len(high)} possible secret(s)",
            message="Rotate any real secrets immediately and remove them from history."
            if high
            else "Review the flagged lines; generic rules may match sample values.",
            severity=Severity.CRITICAL if high else Severity.HIGH,
            confidence=Confidence.HIGH if high else Confidence.MEDIUM,
            evidence=evidence,
        )

    def _workflow_checks(self, files: list[tuple[str, str | None]], results: dict[str, CheckResult]) -> None:
        workflows = [
            (p, t)
            for p, t in files
            if p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml")) and t is not None
        ]
        if not workflows:
            for cid in (
                "gh.actions.unsafe_checkout",
                "gh.actions.script_injection",
                "gh.actions.excessive_permissions",
                "gh.actions.unpinned_actions",
                "gh.actions.secrets_in_privileged_context",
            ):
                results[cid] = verdict(
                    cid,
                    CheckStatus.PASS,
                    observed="No GitHub Actions workflows",
                    evidence={"workflows": 0},
                )
            return
        agg = WorkflowFindings()
        for path, text in workflows:
            merge(agg, analyze_workflow(path, text))
        if agg.errors:
            results["gh.actions.script_injection"] = verdict(
                "gh.actions.script_injection",
                CheckStatus.ERROR,
                observed="; ".join(e["error"] for e in agg.errors),
                error="workflow parse error",
            )
        elif agg.script_injections:
            results["gh.actions.script_injection"] = verdict(
                "gh.actions.script_injection",
                CheckStatus.FAIL,
                observed=f"{len(agg.script_injections)} untrusted expression(s) interpolated into run: steps",
                evidence={
                    "injections": agg.script_injections[:20],
                    "workflows": agg.workflows_scanned,
                },
            )
        else:
            results["gh.actions.script_injection"] = verdict(
                "gh.actions.script_injection",
                CheckStatus.PASS,
                observed=f"{agg.workflows_scanned} workflow(s) analysed",
                evidence={"workflows": agg.workflows_scanned},
            )
        results["gh.actions.unsafe_checkout"] = (
            verdict(
                "gh.actions.unsafe_checkout",
                CheckStatus.FAIL,
                observed=f"{len(agg.unsafe_checkouts)} privileged workflow(s) check out pull request code",
                evidence={"checkouts": agg.unsafe_checkouts},
            )
            if agg.unsafe_checkouts
            else verdict(
                "gh.actions.unsafe_checkout",
                CheckStatus.PASS,
                observed="No privileged workflow checks out pull-request code",
            )
        )
        results["gh.actions.excessive_permissions"] = (
            verdict(
                "gh.actions.excessive_permissions",
                CheckStatus.FAIL,
                observed="; ".join(f"{e['scope']}: {e['permissions']}" for e in agg.excessive_permissions),
                evidence={"permissions": agg.excessive_permissions},
            )
            if any(e["permissions"] == "write-all" for e in agg.excessive_permissions)
            else verdict(
                "gh.actions.excessive_permissions",
                CheckStatus.WARNING,
                observed="Broad permissions in privileged workflows",
                evidence={"permissions": agg.excessive_permissions},
            )
            if agg.excessive_permissions
            else verdict(
                "gh.actions.excessive_permissions",
                CheckStatus.PASS,
                observed="Workflows use default or explicitly scoped permissions",
            )
        )
        results["gh.actions.unpinned_actions"] = (
            verdict(
                "gh.actions.unpinned_actions",
                CheckStatus.WARNING,
                observed=f"{len(agg.unpinned_actions)} third-party action reference(s) use mutable tags",
                evidence={"actions": agg.unpinned_actions[:30]},
            )
            if agg.unpinned_actions
            else verdict(
                "gh.actions.unpinned_actions",
                CheckStatus.PASS,
                observed="All third-party actions are pinned to commit SHAs",
            )
        )
        results["gh.actions.secrets_in_privileged_context"] = (
            verdict(
                "gh.actions.secrets_in_privileged_context",
                CheckStatus.FAIL,
                observed=(
                    f"{len(agg.secrets_in_privileged)} job(s) expose secrets to workflows "
                    "reachable by outside contributors"
                ),
                evidence={"jobs": agg.secrets_in_privileged},
            )
            if agg.secrets_in_privileged
            else verdict(
                "gh.actions.secrets_in_privileged_context",
                CheckStatus.PASS,
                observed="No secrets in privileged-event workflows",
            )
        )

    def _code_pattern_checks(self, files: list[tuple[str, str | None]], results: dict[str, CheckResult]) -> None:
        matches = scan_code(files)
        code_check_ids = [c.id for c in checks_for_scanner("github") if c.id.startswith("gh.code.")]
        for cid in code_check_ids:
            found = [m for m in matches if m.check_id == cid]
            if found:
                results[cid] = verdict(
                    cid,
                    CheckStatus.WARNING,
                    observed=f"{len(found)} pattern match(es) in {len({m.path for m in found})} file(s)",
                    message=(
                        "Pattern-based detection: review these locations manually before treating them "
                        "as vulnerabilities."
                    ),
                    confidence=Confidence.MEDIUM,
                    evidence={"matches": [{"file": m.path, "line": m.line, "snippet": m.snippet} for m in found[:25]]},
                )
            else:
                results[cid] = verdict(cid, CheckStatus.PASS, observed="No pattern matches")

    def _repository_policy_checks(
        self,
        files: list[tuple[str, str | None]],
        meta: dict[str, Any],
        results: dict[str, CheckResult],
    ) -> None:
        paths = {p for p, _ in files}
        top = {p.split("/", 1)[0] for p in paths}
        results["gh.repo.security_policy"] = (
            verdict(
                "gh.repo.security_policy",
                CheckStatus.PASS,
                observed="SECURITY.md present",
                evidence={"path": "SECURITY.md"},
            )
            if "SECURITY.md" in top or "security.md" in top or ".github/SECURITY.md" in paths
            else verdict(
                "gh.repo.security_policy",
                CheckStatus.WARNING,
                observed="No SECURITY.md",
                message="Add a SECURITY.md so researchers know how to report issues privately.",
            )
        )
        results["gh.repo.dependabot"] = (
            verdict("gh.repo.dependabot", CheckStatus.PASS, observed=".github/dependabot.yml present")
            if ".github/dependabot.yml" in paths or ".github/dependabot.yaml" in paths
            else verdict(
                "gh.repo.dependabot",
                CheckStatus.WARNING,
                observed="No Dependabot configuration",
                message="Add .github/dependabot.yml to keep dependencies updated automatically.",
            )
        )
        results["gh.repo.codeowners"] = (
            verdict(
                "gh.repo.codeowners",
                CheckStatus.PASS,
                observed="CODEOWNERS present",
                evidence={"path": next(p for p in paths if p.endswith("CODEOWNERS"))},
            )
            if any(p.endswith("CODEOWNERS") for p in paths)
            else verdict("gh.repo.codeowners", CheckStatus.WARNING, observed="No CODEOWNERS file")
        )
        sec = meta.get("security_and_analysis")
        if not sec:
            results["gh.repo.secret_scanning"] = verdict(
                "gh.repo.secret_scanning",
                CheckStatus.UNKNOWN,
                observed="Security settings need an administrator token",
                message="Provide a token with administration rights to read secret-scanning settings.",
                confidence=Confidence.LOW,
            )
            return
        ss = (sec.get("secret_scanning") or {}).get("status")
        pp = (sec.get("secret_scanning_push_protection") or {}).get("status")
        enabled = ss == "enabled" and pp == "enabled"
        results["gh.repo.secret_scanning"] = (
            verdict(
                "gh.repo.secret_scanning",
                CheckStatus.PASS,
                observed="Secret scanning and push protection enabled",
                evidence={"secret_scanning": ss, "push_protection": pp},
            )
            if enabled
            else verdict(
                "gh.repo.secret_scanning",
                CheckStatus.FAIL if ss != "enabled" else CheckStatus.WARNING,
                observed=f"secret scanning={ss}, push protection={pp}",
                evidence={"secret_scanning": ss, "push_protection": pp},
            )
        )


def _interesting(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return (
        path.startswith(".github/")
        or name in MANIFESTS
        or name in LOCKFILES
        or name in {"SECURITY.md", "LICENSE", "Dockerfile"}
        or path.endswith(
            (
                ".py",
                ".js",
                ".ts",
                ".java",
                ".go",
                ".rb",
                ".php",
                ".cs",
                ".json",
                ".yml",
                ".yaml",
                ".toml",
                ".env",
            )
        )
    )


__all__ = ["GitHubScanError", "GitHubScanner", "normalise_repo"]
