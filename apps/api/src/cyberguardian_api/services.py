"""Application services: scan orchestration, pairing, remediation, dashboard aggregation."""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
from collections.abc import Coroutine
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from cyberguardian.ai import AIService, ProviderError
from cyberguardian.collectors import evaluate
from cyberguardian.contracts import (
    CheckStatus,
    Finding,
    FindingStatus,
    RemediationJob,
    RemediationJobStatus,
    Scan,
    ScanDelta,
    ScanStatus,
    ScanType,
    Severity,
    utcnow,
)
from cyberguardian.contracts.agent import (
    AgentTask,
    AgentTaskKind,
    Device,
    PairingChallenge,
    RemediationOutcome,
)
from cyberguardian.contracts.assets import Asset, AssetType, compare_scans
from cyberguardian.contracts.remediation import RemediationApproval
from cyberguardian.github.client import GitHubClient
from cyberguardian.github.osv import OsvClient
from cyberguardian.net.client import SafeHttpClient
from cyberguardian.net.ssrf import BlockedTargetError, GuardPolicy
from cyberguardian.remediation import (
    ACTIONS,
    PolicyConfig,
    build_preview,
    evaluate_action,
    snapshot_from_scan_results,
    validate_approval_binding,
)
from cyberguardian.rules import get_check
from cyberguardian.rules.scoring import grade_for, overall_score, score_results
from cyberguardian.scanners.github import GitHubScanError, GitHubScanner
from cyberguardian.scanners.website import ScanError, WebsiteScanner, normalise_target
from cyberguardian.storage.base import StorageBackend

logger = logging.getLogger("cyberguardian.services")


def results_to_dicts(results: list[Any]) -> list[dict[str, Any]]:
    return [r.model_dump(mode="json") for r in results]


def findings_from_results(results: list[Any], *, scan: Scan, asset: Asset, demo: bool = False) -> list[Finding]:
    out: list[Finding] = []
    for r in results:
        if r.status not in (CheckStatus.FAIL, CheckStatus.WARNING) or r.severity is None:
            continue
        check = get_check(r.check_id)
        out.append(
            Finding(
                asset_id=asset.id,
                asset_label=asset.name,
                asset_type=asset.type.value,
                scanner=r.check_id.split(".")[0]
                .replace("web", "website")
                .replace("gh", "github")
                .replace("win", "windows"),
                scan_id=scan.id,
                check_id=r.check_id,
                title=r.title,
                description=check.description,
                severity=r.severity,
                confidence=r.confidence,
                evidence=r.evidence,
                observed=r.observed,
                remediation_available=bool(r.remediation and r.remediation.action_id),
                remediation=r.remediation,
                references=list(r.references),
                demo=demo,
            )
        )
    return out


def open_severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        if f.status in (FindingStatus.OPEN, FindingStatus.IN_PROGRESS):
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


@dataclass
class AppState:
    settings: Any
    storage: StorageBackend
    ai: AIService
    api_token: str
    secret_box: Any = None
    agent_secrets: dict[str, str] = field(default_factory=dict)
    tasks: set[asyncio.Task[None]] = field(default_factory=set)
    scan_semaphore: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(3))
    started_at: datetime = field(default_factory=utcnow)
    version: str = "0.1.0"

    def spawn(self, coro: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task


class ScanService:
    def __init__(self, state: AppState) -> None:
        self.state = state

    def website_scanner(self) -> WebsiteScanner:
        policy = GuardPolicy(
            allowed_ports=frozenset(self.state.settings.website.allowed_ports),
            min_request_interval=self.state.settings.website.request_interval,
        )
        return WebsiteScanner(SafeHttpClient(policy=policy))

    def github_scanner(self, token: str | None) -> GitHubScanner:
        settings = self.state.settings
        effective = token or (settings.github.token.get_secret_value() if settings.github.token else None)
        return GitHubScanner(GitHubClient(token=effective), OsvClient() if settings.github.osv_enabled else None)

    async def run(self, scan_id: str) -> None:
        scan = await self.state.storage.get_scan(scan_id)
        if scan is None:
            return
        scan.status = ScanStatus.RUNNING
        scan.started_at = utcnow()
        await self.state.storage.put_scan(scan)
        asset = await self.state.storage.get_asset(scan.asset_id)
        token = scan.meta.get("github_token") if scan.meta else None
        try:
            async with self.state.scan_semaphore:
                if scan.type is ScanType.WEBSITE:
                    scanner = self.website_scanner()
                    extended = bool(scan.options.get("extended")) and asset is not None and asset.verified
                    scan.extended = extended
                    results = await scanner.scan(scan.target, extended=extended)
                elif scan.type is ScanType.GITHUB:
                    results = await self.github_scanner(token).scan(scan.target)
                else:
                    msg = "device scans are executed by the agent"
                    raise ValueError(msg)
            await self.complete(scan, asset, results)
        except Exception as exc:
            logger.exception("scan failed", extra={"scan_id": scan_id})
            scan.status = ScanStatus.FAILED
            scan.finished_at = utcnow()
            scan.error = self._public_error(exc)
            await self.state.storage.put_scan(scan)

    @staticmethod
    def _public_error(exc: Exception) -> str:
        if isinstance(exc, (ScanError, GitHubScanError, BlockedTargetError)):
            detail = getattr(exc, "detail", str(exc))
            code = getattr(exc, "code", "error")
            return f"{code}: {detail}"[:2000]
        return f"{exc.__class__.__name__}: scan did not complete"

    async def complete(self, scan: Scan, asset: Asset | None, results: list[Any]) -> None:
        results_dicts = results_to_dicts(results)
        summary = score_results(results)
        scan.results = results_dicts
        scan.summary = summary
        scan.status = ScanStatus.COMPLETED
        scan.finished_at = utcnow()
        await self.state.storage.put_scan(scan)
        if asset is not None:
            # Findings are "latest state per asset": previous findings are superseded, but manual
            # dispositions (accepted risk / false positive) carry over to the same check.
            previous = {p.check_id: p for p in await self.state.storage.list_findings(asset_id=asset.id, limit=5000)}
            await self.state.storage.delete_findings(asset_id=asset.id)
            findings = findings_from_results(results, scan=scan, asset=asset, demo=scan.demo)
            for f in findings:
                prev = previous.get(f.check_id)
                if prev is not None and prev.status in (
                    FindingStatus.ACCEPTED_RISK,
                    FindingStatus.FALSE_POSITIVE,
                ):
                    f.status = prev.status
                    f.status_note = prev.status_note
                    f.status_updated_at = prev.status_updated_at
            await self.state.storage.put_findings(findings)
            asset.last_scan_id = scan.id
            asset.last_scan_at = scan.finished_at
            asset.latest_score = summary.score
            asset.latest_grade = summary.grade
            asset.open_findings = open_severity_counts(
                await self.state.storage.list_findings(asset_id=asset.id, limit=2000)
            )
            await self.state.storage.put_asset(asset)

    async def start(self, asset: Asset, *, extended: bool = False, token: str | None = None) -> Scan:
        scan = Scan(
            type=ScanType(asset.type.value if asset.type is not AssetType.DEVICE else "device"),
            asset_id=asset.id,
            target=asset.target,
            status=ScanStatus.QUEUED,
            options={"extended": extended},
            demo=asset.demo,
            meta={"github_token": token} if token else {},
        )
        if scan.type is ScanType.WEBSITE:
            scan.target = normalise_target(asset.target)
            if extended and not asset.verified:
                extended = False
                scan.options = {"extended": False}
        await self.state.storage.put_scan(scan)
        if scan.type is ScanType.DEVICE:
            device = await self.state.storage.get_device(asset.target)
            if device is None:
                scan.status = ScanStatus.FAILED
                scan.error = "device is not paired"
                await self.state.storage.put_scan(scan)
                return scan
            task = AgentTask(
                device_id=device.id,
                kind=AgentTaskKind.SCAN,
                payload={"scan_id": scan.id},
                expires_at=utcnow() + timedelta(seconds=self.state.settings.agent.task_ttl),
            )
            scan.agent_task_id = task.id
            scan.status = ScanStatus.WAITING_FOR_AGENT
            await self.state.storage.put_scan(scan)
            await self.state.storage.put_task(task)
            return scan
        self.state.spawn(self.run(scan.id))
        return scan

    async def complete_device_scan(self, task: AgentTask, data: dict[str, Any]) -> Scan:
        # The scan is bound by the task payload, never by agent-supplied data.
        scan = await self.state.storage.get_scan(str(task.payload.get("scan_id") or ""))
        if scan is None:
            msg = "scan not found for task"
            raise ValueError(msg)
        asset = await self.state.storage.get_asset(scan.asset_id)
        results = evaluate(data.get("raw") or {})
        await self.complete(scan, asset, results)
        return scan

    async def compare(self, base_id: str, head_id: str) -> ScanDelta:
        base = await self.state.storage.get_scan(base_id)
        head = await self.state.storage.get_scan(head_id)
        if base is None or head is None:
            msg = "scan not found"
            raise LookupError(msg)
        fixed, introduced, still = compare_scans(base.results, head.results)
        return ScanDelta(
            base_scan_id=base_id,
            head_scan_id=head_id,
            score_before=base.summary.score,
            score_after=head.summary.score,
            fixed=fixed,
            introduced=introduced,
            still_failing=still,
        )


class PairingService:
    def __init__(self, state: AppState) -> None:
        self.state = state

    async def create(self, label: str = "") -> tuple[PairingChallenge, str]:
        code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
        formatted = f"{code[:4]}-{code[4:]}"
        from cyberguardian_api.auth import sha256_hex

        challenge = PairingChallenge(
            id=f"pair_{secrets.token_hex(8)}",
            code_hash=sha256_hex(code),
            expires_at=utcnow() + timedelta(seconds=self.state.settings.agent.pairing_ttl),
            label=label,
        )
        await self.state.storage.put_pairing(challenge)
        return challenge, formatted

    async def pair(
        self,
        pairing_id: str,
        code: str,
        device_info: dict[str, Any],
        agent_version: str,
        protocol_version: int,
    ) -> tuple[Device, str, str]:
        challenge = await self.state.storage.get_pairing(pairing_id)
        from cyberguardian_api.auth import sha256_hex, verify_pairing_code

        if challenge is None or challenge.consumed or challenge.expires_at < utcnow():
            msg = "invalid_or_expired"
            raise PermissionError(msg)
        if not verify_pairing_code(code, challenge.code_hash):
            msg = "invalid_code"
            raise PermissionError(msg)
        if protocol_version != 1:
            msg = "unsupported_protocol"
            raise ValueError(msg)
        agent_token = secrets.token_urlsafe(32)
        hmac_secret = secrets.token_urlsafe(32)
        device_id = f"dev_{secrets.token_hex(8)}"
        encrypted = self.state.secret_box.encrypt(json.dumps({"agent_token": agent_token, "hmac_secret": hmac_secret}))
        device = Device(
            id=device_id,
            name=str(device_info.get("hostname") or "Windows device")[:253],
            hostname=str(device_info.get("hostname") or "unknown")[:253],
            info=device_info,
            agent_version=agent_version,
            is_admin=bool(device_info.get("is_admin")),
            token_hash=sha256_hex(agent_token),
            encrypted_secrets=encrypted,
            last_seen=utcnow(),
            demo=False,
        )
        device.remediation_enabled = False
        await self.state.storage.put_device(device)
        challenge.consumed_at = utcnow()
        challenge.device_id = device_id
        await self.state.storage.put_pairing(challenge)
        self.state.agent_secrets[device_id] = hmac_secret
        asset = Asset(type=AssetType.DEVICE, name=device.name, target=device_id)
        await self.state.storage.put_asset(asset)
        return device, agent_token, hmac_secret

    async def load_secrets(self) -> None:
        for device in await self.state.storage.list_devices():
            if device.encrypted_secrets:
                data = self.state.secret_box.decrypt(device.encrypted_secrets)
                if data:
                    self.state.agent_secrets[device.id] = json.loads(data).get("hmac_secret", "")


class RemediationService:
    def __init__(self, state: AppState) -> None:
        self.state = state

    def config(self) -> PolicyConfig:
        r = self.state.settings.remediation
        return PolicyConfig(enabled=r.enabled, max_risk=r.max_risk, allow_reboot_requiring=r.allow_reboot_requiring)

    async def preview(self, action_id: str, device_id: str, finding_id: str | None) -> Any:
        device = await self.state.storage.get_device(device_id)
        finding = await self.state.storage.get_finding(finding_id) if finding_id else None
        if finding_id and finding is None:
            msg = "finding not found"
            raise LookupError(msg)
        snapshot: dict[str, Any] | None = None
        # The latest device scan provides the current-state snapshot for the preview.
        device_asset = next((a for a in await self.state.storage.list_assets() if a.target == device_id), None)
        scans = await self.state.storage.list_scans(asset_id=device_asset.id, limit=1) if device_asset else []
        if scans:
            snapshot = snapshot_from_scan_results(action_id, scans[0].results)
        decision = evaluate_action(action_id, device=device, finding=finding, snapshot=snapshot, config=self.config())
        return build_preview(
            action_id,
            device_id=device_id,
            finding_id=finding_id,
            decision=decision,
            snapshot=snapshot,
        )

    async def approve(self, preview: Any) -> RemediationApproval:
        if not preview.decision.allowed:
            raise PermissionError(preview.decision.reasons[0] if preview.decision.reasons else "denied")
        approval = RemediationApproval(
            id=f"apr_{secrets.token_hex(8)}",
            preview_hash=preview.preview_hash,
            action_id=preview.action_id,
            device_id=preview.device_id,
            finding_id=preview.finding_id,
            expires_at=preview.expires_at,
        )
        await self.state.storage.put_approval(approval)
        return approval

    async def create_job(self, approval_id: str) -> RemediationJob:
        approval = await self.state.storage.get_approval(approval_id)
        if approval is None:
            msg = "approval not found"
            raise LookupError(msg)
        spec = ACTIONS.get(approval.action_id)
        reason = validate_approval_binding(
            approval_hash=approval.preview_hash,
            expected_hash=approval.preview_hash,
            action_id=approval.action_id,
            expected_action_id=approval.action_id,
            device_id=approval.device_id,
            expected_device_id=approval.device_id,
            expires_at=approval.expires_at,
            used=approval.used,
            now=utcnow(),
        )
        if reason is None and spec is None:
            reason = "action is no longer available"
        if reason is not None:
            msg = reason
            raise PermissionError(msg)
        if spec is None:
            msg = f"Action {approval.action_id!r} is not allow-listed"
            raise PermissionError(msg)
        device = await self.state.storage.get_device(approval.device_id)
        decision = evaluate_action(approval.action_id, device=device, finding=None, snapshot=None, config=self.config())
        if not decision.allowed:
            msg = decision.reasons[0] if decision.reasons else "denied"
            raise PermissionError(msg)
        job = RemediationJob(
            id=f"job_{secrets.token_hex(8)}",
            approval_id=approval.id,
            action_id=approval.action_id,
            device_id=approval.device_id,
            finding_id=approval.finding_id,
            rollback_available=spec.meta.rollback_available,
            risk=spec.meta.risk,
        )
        task = AgentTask(
            device_id=job.device_id,
            kind=AgentTaskKind.REMEDIATE,
            payload={
                "job_id": job.id,
                "action_id": job.action_id,
                "approval_id": approval.id,
                "finding_id": approval.finding_id,
                "verification_check_id": spec.meta.verification_check_id,
            },
            expires_at=utcnow() + timedelta(seconds=self.state.settings.agent.task_ttl),
        )
        job.task_id = task.id
        approval.used_job_id = job.id
        await self.state.storage.put_approval(approval)
        await self.state.storage.put_task(task)
        await self.state.storage.put_job(job)
        return job

    async def complete_job(self, task: AgentTask, data: dict[str, Any]) -> RemediationJob:
        job = await self.state.storage.get_job(str(task.payload.get("job_id") or ""))
        if job is None:
            msg = "job not found for task"
            raise ValueError(msg)
        outcome = RemediationOutcome.model_validate(data)
        spec = ACTIONS.get(job.action_id)
        verification = spec.interpret_verify(outcome.after) if spec else CheckStatus.ERROR
        job.started_at = job.started_at or task.delivered_at or utcnow()
        job.finished_at = utcnow()
        job.before = outcome.before
        job.after = outcome.after
        job.verification_status = verification
        job.output = outcome.output[-4000:]
        job.error = (outcome.outcome == "failed" and outcome.output) or None
        if outcome.outcome == "applied" and verification is CheckStatus.PASS:
            job.status = RemediationJobStatus.SUCCEEDED
        elif outcome.outcome == "applied":
            job.status = RemediationJobStatus.VERIFICATION_FAILED
        else:
            job.status = RemediationJobStatus.FAILED
        await self.state.storage.put_job(job)
        if job.finding_id and job.status is RemediationJobStatus.SUCCEEDED:
            finding = await self.state.storage.get_finding(job.finding_id)
            if finding is not None:
                finding.status = FindingStatus.IN_PROGRESS
                finding.status_note = "Remediation applied; waiting for the next scan to confirm."
                finding.status_updated_at = utcnow()
                await self.state.storage.update_finding(finding)
        return job

    async def rollback(self, job: RemediationJob, approval: RemediationApproval) -> RemediationJob:
        spec = ACTIONS.get(job.action_id)
        if spec is None or not job.rollback_available or not job.before:
            msg = "rollback_not_available"
            raise ValueError(msg)
        rollback_job = RemediationJob(
            id=f"job_{secrets.token_hex(8)}",
            approval_id=approval.id,
            action_id=job.action_id,
            device_id=job.device_id,
            finding_id=None,
            rollback_available=False,
            risk=spec.meta.risk,
            is_rollback=True,
        )
        task = AgentTask(
            device_id=job.device_id,
            kind=AgentTaskKind.ROLLBACK,
            payload={
                "job_id": rollback_job.id,
                "action_id": job.action_id,
                "approval_id": approval.id,
                "snapshot": job.before,
            },
            expires_at=utcnow() + timedelta(seconds=self.state.settings.agent.task_ttl),
        )
        rollback_job.task_id = task.id
        approval.used_job_id = rollback_job.id
        job.rollback_job_id = rollback_job.id
        await self.state.storage.put_approval(approval)
        await self.state.storage.put_task(task)
        await self.state.storage.put_job(rollback_job)
        await self.state.storage.put_job(job)
        return rollback_job


class DashboardService:
    def __init__(self, state: AppState) -> None:
        self.state = state

    async def build(self) -> dict[str, Any]:
        storage = self.state.storage
        assets = await storage.list_assets()
        scans = await storage.list_scans(limit=10)
        open_findings = await storage.list_findings(status="open", limit=500)
        in_progress = await storage.list_findings(status="in_progress", limit=500)
        findings = open_findings + in_progress
        devices = await storage.list_devices()
        jobs = [
            j
            for j in await storage.list_jobs(limit=20)
            if j.status in (RemediationJobStatus.AWAITING_AGENT, RemediationJobStatus.RUNNING)
        ]
        scores = [a.latest_score for a in assets]
        overall = overall_score(scores)
        severity: dict[str, int] = {}
        for f in findings:
            severity[f.severity.value] = severity.get(f.severity.value, 0) + 1
        recommended = _recommendations(findings)
        ai_ok, ai_detail = None, None
        if self.state.ai.configured:
            try:
                ai_ok, ai_detail = await asyncio.wait_for(self.state.ai.test_connection(), timeout=8)
            except (TimeoutError, ProviderError, Exception) as exc:
                ai_ok, ai_detail = False, str(exc)[:200]
        return {
            "overall_score": overall,
            "grade": grade_for(overall),
            "assets": {
                "total": len(assets),
                "websites": sum(1 for a in assets if a.type is AssetType.WEBSITE),
                "repositories": sum(1 for a in assets if a.type is AssetType.GITHUB_REPOSITORY),
                "devices": sum(1 for a in assets if a.type is AssetType.DEVICE),
                "scanned": sum(1 for a in assets if a.latest_score is not None),
            },
            "devices": {
                "paired": len(devices),
                "online": sum(1 for d in devices if d.last_seen and (utcnow() - d.last_seen).total_seconds() < 90),
            },
            "recent_scans": [
                {
                    "id": s.id,
                    "type": s.type.value,
                    "target": s.target,
                    "status": s.status.value,
                    "score": s.summary.score,
                    "grade": s.summary.grade,
                    "created_at": s.created_at.isoformat(),
                    "finished_at": s.finished_at.isoformat() if s.finished_at else None,
                }
                for s in scans
            ],
            "open_findings": {
                "total": len(findings),
                "by_severity": severity,
                "remediable": sum(1 for f in findings if f.remediation_available),
            },
            "remediation": {
                "pending_jobs": len(jobs),
                "actions_available": sum(
                    1 for a in ACTIONS.values() if a.meta.risk.value <= self.state.settings.remediation.max_risk.value
                ),
            },
            "ai": {
                "configured": self.state.ai.configured,
                "reachable": ai_ok,
                "detail": ai_detail,
                "provider": self.state.ai.provider_kind().value,
            },
            "reports": [
                {"id": r.id, "title": r.title, "generated_at": r.generated_at.isoformat()}
                for r in await storage.list_reports(limit=5)
            ],
            "recommended_actions": recommended,
            "demo": any(a.demo for a in assets),
        }


def _recommendations(findings: list[Finding]) -> list[dict[str, Any]]:
    """Deterministic top-5 actions: highest severity first, automated actions before manual ones."""
    order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFORMATIONAL: 4,
    }
    chosen: dict[str, Finding] = {}
    for f in sorted(
        findings,
        key=lambda f: (order.get(f.severity, 9), 0 if f.remediation_available else 1, f.check_id),
    ):
        if f.check_id not in chosen:
            chosen[f.check_id] = f
    return [
        {
            "finding_id": f.id,
            "check_id": f.check_id,
            "title": f.title,
            "severity": f.severity.value,
            "asset": f.asset_label,
            "asset_id": f.asset_id,
            "remediation_available": f.remediation_available,
            "action_id": f.remediation.action_id if f.remediation else None,
            "summary": f.remediation.summary if f.remediation else "",
        }
        for f in list(chosen.values())[:5]
    ]


__all__ = [
    "AppState",
    "DashboardService",
    "PairingService",
    "RemediationService",
    "ScanService",
    "findings_from_results",
    "open_severity_counts",
    "results_to_dicts",
]
