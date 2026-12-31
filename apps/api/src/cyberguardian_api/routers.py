"""API v1 routers. Every endpoint except ``/health`` requires authentication."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

from cyberguardian.ai import (
    AnthropicProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
    ProviderError,
)
from cyberguardian.contracts import (
    ChatMessage,
    Conversation,
    Finding,
    FindingStatus,
    RemediationJobStatus,
    Scan,
    ScanStatus,
    utcnow,
)
from cyberguardian.contracts.agent import (
    AgentTask,
    AgentTaskKind,
    AgentTaskStatus,
    PairRequest,
    TaskResult,
)
from cyberguardian.contracts.assets import Asset, AssetType, DomainVerification
from cyberguardian.contracts.remediation import (
    APPROVAL_TTL_SECONDS,
    POLICY_VERSION,
    RemediationApproval,
    RemediationJob,
)
from cyberguardian.contracts.reports import AIConnectionStatus
from cyberguardian.remediation import ACTIONS, evaluate_action
from cyberguardian.reports import make_report
from cyberguardian.scanners.github import normalise_repo
from cyberguardian.scanners.website import ScanError, normalise_target
from cyberguardian_api.auth import AgentIdentity, public_device, require_agent, require_user
from cyberguardian_api.schemas import (
    AISettingsUpdate,
    AssetOut,
    ChatRequest,
    DeviceOut,
    DeviceUpdate,
    FindingOut,
    FindingUpdate,
    GithubAssetCreate,
    PairingCreate,
    PairingOut,
    ProviderTestRequest,
    RemediationActionOut,
    RemediationApproveRequest,
    RemediationJobOut,
    RemediationPreviewRequest,
    RemediationSettingsUpdate,
    ReportCreate,
    ScanCompareOut,
    ScanCreate,
    ScanDetail,
    ScanOut,
    SettingsOut,
    SummarizeRequest,
    WebsiteAssetCreate,
)
from cyberguardian_api.services import (
    AppState,
    DashboardService,
    PairingService,
    RemediationService,
    ScanService,
)

user = Depends(require_user)


def _scan_out(scan: Scan) -> ScanOut:
    return ScanOut(
        **{
            **scan.model_dump(mode="json", exclude={"results", "options", "agent_task_id", "meta", "summary"}),
            "score": scan.summary.score,
            "grade": scan.summary.grade,
            "coverage": scan.summary.coverage,
            "status_counts": scan.summary.status_counts,
            "severity_counts": scan.summary.severity_counts,
            "findings_total": scan.summary.findings_total,
            "checks_total": scan.summary.checks_total,
            "scoring_version": scan.summary.scoring_version,
        }
    )


def _asset_out(asset: Asset) -> AssetOut:
    verification_record = token = None
    if asset.verification is not None and not asset.verified:
        verification_record = f"_cyberguardian-verify.{asset.target}"
        token = asset.verification.token
    return AssetOut(
        **asset.model_dump(mode="json", exclude={"verification"}),
        verified=asset.verified,
        verification_record=verification_record,
        verification_token=token,
    )


def _finding_out(f: Finding) -> FindingOut:
    d = f.model_dump(mode="json", exclude={"remediation", "status_updated_at", "meta"})
    return FindingOut(
        **d,
        remediation=f.remediation.summary if f.remediation else None,
        manual_steps=f.remediation.manual_steps if f.remediation else [],
        remediation_action_id=f.remediation.action_id if f.remediation else None,
    )


def _job_out(j: RemediationJob) -> RemediationJobOut:
    return RemediationJobOut(**j.model_dump(mode="json", exclude={"task_id"}))


def _action_out(spec: Any) -> RemediationActionOut:
    m = spec.meta
    return RemediationActionOut(
        id=m.id,
        title=m.title,
        description=m.description,
        category=m.category,
        risk=m.risk.value,
        requires_admin="administrator" in m.required_permissions,
        requires_reboot=m.requires_reboot,
        rollback_available=m.rollback_available,
        expected_impact=m.expected_impact,
        execution_summary=m.execution_summary,
        preconditions=m.preconditions,
        verification_check_id=m.verification_check_id,
        related_check_ids=m.related_check_ids,
        references=m.references,
    )


def register_routers(app: Any, state: AppState) -> None:
    scans = ScanService(state)
    pairing = PairingService(state)
    remediation = RemediationService(state)
    dashboard = DashboardService(state)
    api = APIRouter(prefix="/api/v1", dependencies=[user])

    # ------------------------------------------------------------- dashboard

    @api.get("/dashboard")
    async def dashboard_endpoint() -> dict[str, Any]:
        return await dashboard.build()

    @api.get("/system/status")
    async def system_status() -> dict[str, Any]:
        s = state.settings
        health = await state.storage.health()
        ai_ok = None
        if state.ai.configured:
            try:
                ai_ok = (await asyncio.wait_for(state.ai.test_connection(), timeout=6))[0]
            except Exception:
                ai_ok = False
        return {
            "version": state.version,
            "uptime_seconds": int((utcnow() - state.started_at).total_seconds()),
            "storage": health,
            "config": s.public_summary(),
            "ai_reachable": ai_ok,
            "checks_available": 80,
            "remediation_actions": len(ACTIONS),
            "scoring_version": "1.0.0",
            "active_background_tasks": len(state.tasks),
            "agent_protocol_version": 1,
        }

    # ---------------------------------------------------------------- assets

    @api.get("/assets")
    async def list_assets() -> list[AssetOut]:
        return [_asset_out(a) for a in await state.storage.list_assets()]

    @api.post("/assets", status_code=201)
    async def create_asset(body: WebsiteAssetCreate | GithubAssetCreate) -> AssetOut:
        if body.type == "website":
            try:
                target = normalise_target(body.target)
            except ScanError as exc:
                raise HTTPException(403 if exc.code == "blocked_target" else 422, exc.detail) from exc
        else:
            from cyberguardian.scanners.github import GitHubScanError

            try:
                target = normalise_repo(body.target)
            except GitHubScanError as exc:
                raise HTTPException(422, exc.detail) from exc
        existing = [a for a in await state.storage.list_assets() if a.target == target]
        if existing:
            raise HTTPException(409, "An asset with this target already exists")
        asset = Asset(
            type=AssetType.WEBSITE if body.type == "website" else AssetType.GITHUB_REPOSITORY,
            name=body.name,
            target=target,
        )
        await state.storage.put_asset(asset)
        return _asset_out(asset)

    @api.get("/assets/{asset_id}")
    async def get_asset(asset_id: str) -> AssetOut:
        asset = await state.storage.get_asset(asset_id)
        if asset is None:
            raise HTTPException(404, "asset not found")
        return _asset_out(asset)

    @api.delete("/assets/{asset_id}", status_code=204)
    async def delete_asset(asset_id: str) -> Response:
        asset = await state.storage.get_asset(asset_id)
        if asset is None:
            raise HTTPException(404, "asset not found")
        await state.storage.delete_asset(asset_id)
        return Response(status_code=204)

    @api.post("/assets/{asset_id}/verify-domain", status_code=201)
    async def start_verification(asset_id: str) -> dict[str, Any]:
        asset = await state.storage.get_asset(asset_id)
        if asset is None or asset.type is not AssetType.WEBSITE:
            raise HTTPException(404, "website asset not found")
        if asset.verified:
            raise HTTPException(409, "domain already verified")
        token = f"cg-verify-{secrets.token_hex(16)}"
        asset.verification = DomainVerification(record=f"_cyberguardian-verify.{asset.target}", token=token)
        await state.storage.put_asset(asset)
        return {
            "record": asset.verification.record,
            "token": token,
            "verified": False,
            "instructions": (
                f"Create a TXT record {asset.verification.record} with the value {asset.verification.token}, "
                "then call the check endpoint."
            ),
        }

    @api.post("/assets/{asset_id}/check-verification")
    async def check_verification(asset_id: str, request: Request) -> dict[str, Any]:
        asset = await state.storage.get_asset(asset_id)
        if asset is None or asset.verification is None:
            raise HTTPException(404, "no verification started for this asset")
        from cyberguardian.scanners.dns import SystemDnsQuerier

        answers = await SystemDnsQuerier().query(asset.verification.record, "TXT")
        verified = any(asset.verification.token in a for a in answers)
        # DomainVerification is frozen: build the updated record instead of mutating it.
        update: dict[str, Any] = {"attempted_at": utcnow()}
        if verified:
            update["verified_at"] = utcnow()
        asset.verification = asset.verification.model_copy(update=update)
        await state.storage.put_asset(asset)
        if verified:
            return {"verified": True, "record": asset.verification.record}
        return {
            "verified": False,
            "record": asset.verification.record,
            "hint": "TXT record not found yet; DNS propagation can take a few minutes.",
        }

    # ----------------------------------------------------------------- scans

    @api.post("/scans", status_code=202)
    async def create_scan(body: ScanCreate) -> ScanDetail:
        asset = await state.storage.get_asset(body.asset_id)
        if asset is None:
            raise HTTPException(404, "asset not found")
        if body.extended and asset.type is AssetType.WEBSITE and not asset.verified:
            raise HTTPException(409, "Extended checks require domain ownership verification.")
        scan = await scans.start(
            asset,
            extended=body.extended,
            token=body.token if asset.type is AssetType.GITHUB_REPOSITORY else None,
        )
        return ScanDetail(**_scan_out(scan).model_dump(), results=[], asset_name=asset.name)

    @api.get("/scans")
    async def list_scans(
        asset_id: str | None = None,
        scan_type: str | None = Query(default=None, pattern=r"^(website|github|device)$"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[ScanOut]:
        return [
            _scan_out(s)
            for s in await state.storage.list_scans(asset_id=asset_id, scan_type=scan_type, limit=limit, offset=offset)
        ]

    @api.get("/scans/export", response_class=Response)
    async def export_scans(
        format: str = Query(default="json", pattern=r"^(json|csv)$"),
    ) -> Response:
        items = await state.storage.list_scans(limit=500)
        if format == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["id", "type", "target", "status", "score", "grade", "coverage", "created_at"])
            for s in items:
                writer.writerow(
                    _csv_row(
                        [
                            s.id,
                            s.type.value,
                            s.target,
                            s.status.value,
                            s.summary.score,
                            s.summary.grade,
                            s.summary.coverage,
                            s.created_at.isoformat(),
                        ]
                    )
                )
            return Response(
                content=buf.getvalue(),
                media_type="text/csv",
                headers={"Content-Disposition": "attachment; filename=scans.csv"},
            )
        return Response(
            content=json.dumps([_scan_out(s).model_dump(mode="json") for s in items], indent=2),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=scans.json"},
        )

    @api.get("/scans/{scan_id}")
    async def get_scan(scan_id: str) -> ScanDetail:
        scan = await state.storage.get_scan(scan_id)
        if scan is None:
            raise HTTPException(404, "scan not found")
        asset = await state.storage.get_asset(scan.asset_id)
        return ScanDetail(
            **_scan_out(scan).model_dump(),
            results=scan.results,
            asset_name=asset.name if asset else None,
        )

    @api.get("/scans/{scan_id}/findings")
    async def scan_findings(scan_id: str) -> list[FindingOut]:
        return [_finding_out(f) for f in await state.storage.list_findings(scan_id=scan_id, limit=1000)]

    @api.get("/scans/{scan_id}/compare/{other_id}")
    async def compare_scans(scan_id: str, other_id: str) -> ScanCompareOut:
        try:
            delta = await scans.compare(other_id, scan_id)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        return ScanCompareOut(**delta.model_dump(exclude={"severity_delta", "unchanged"}), improved=delta.improved)

    @api.delete("/scans/{scan_id}", status_code=204)
    async def delete_scan(scan_id: str) -> Response:
        if await state.storage.get_scan(scan_id) is None:
            raise HTTPException(404, "scan not found")
        await state.storage.delete_scan(scan_id)
        return Response(status_code=204)

    # -------------------------------------------------------------- findings

    @api.get("/findings")
    async def list_findings(
        asset_id: str | None = None,
        severity: str | None = Query(default=None, pattern=r"^(critical|high|medium|low|informational)$"),
        status: str | None = Query(default=None, pattern=r"^(open|accepted_risk|in_progress|resolved|false_positive)$"),
        scanner: str | None = None,
        limit: int = Query(default=200, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> list[FindingOut]:
        return [
            _finding_out(f)
            for f in await state.storage.list_findings(
                asset_id=asset_id,
                severity=severity,
                status=status,
                scanner=scanner,
                limit=limit,
                offset=offset,
            )
        ]

    @api.get("/findings/export", response_class=Response)
    async def export_findings(
        format: str = Query(default="csv", pattern=r"^(json|csv)$"), status: str | None = "open"
    ) -> Response:
        items = await state.storage.list_findings(status=status, limit=5000)
        if format == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "id",
                    "asset",
                    "check_id",
                    "title",
                    "severity",
                    "confidence",
                    "status",
                    "observed",
                    "detected_at",
                    "remediation",
                ]
            )
            for f in items:
                writer.writerow(
                    _csv_row(
                        [
                            f.id,
                            f.asset_label,
                            f.check_id,
                            f.title,
                            f.severity.value,
                            f.confidence.value,
                            f.status.value,
                            f.observed,
                            f.detected_at.isoformat(),
                            f.remediation.summary if f.remediation else "",
                        ]
                    )
                )
            return Response(
                content=buf.getvalue(),
                media_type="text/csv",
                headers={"Content-Disposition": "attachment; filename=findings.csv"},
            )
        return Response(
            content=json.dumps([_finding_out(f).model_dump(mode="json") for f in items], indent=2),
            media_type="application/json",
        )

    @api.get("/findings/{finding_id}")
    async def get_finding(finding_id: str) -> FindingOut:
        f = await state.storage.get_finding(finding_id)
        if f is None:
            raise HTTPException(404, "finding not found")
        return _finding_out(f)

    @api.patch("/findings/{finding_id}")
    async def update_finding(finding_id: str, body: FindingUpdate) -> FindingOut:
        f = await state.storage.get_finding(finding_id)
        if f is None:
            raise HTTPException(404, "finding not found")
        f.status = FindingStatus(body.status)
        f.status_note = body.note
        f.status_updated_at = utcnow()
        await state.storage.update_finding(f)
        assets = [a for a in await state.storage.list_assets() if a.id == f.asset_id]
        if assets:
            from cyberguardian_api.services import open_severity_counts

            assets[0].open_findings = open_severity_counts(
                await state.storage.list_findings(asset_id=f.asset_id, limit=2000)
            )
            await state.storage.put_asset(assets[0])
        return _finding_out(f)

    # ------------------------------------------------------- devices/pairing

    @api.get("/devices")
    async def list_devices() -> list[DeviceOut]:
        out = []
        for d in await state.storage.list_devices():
            asset = next((a for a in await state.storage.list_assets() if a.target == d.id), None)
            out.append(DeviceOut(**public_device(d, latest_score=asset.latest_score if asset else None)))
        return out

    @api.get("/devices/{device_id}")
    async def get_device(device_id: str) -> DeviceOut:
        d = await state.storage.get_device(device_id)
        if d is None:
            raise HTTPException(404, "device not found")
        assets = [a for a in await state.storage.list_assets() if a.target == device_id]
        asset = assets[0] if assets else None
        return DeviceOut(**public_device(d, latest_score=asset.latest_score if asset else None))

    @api.patch("/devices/{device_id}")
    async def update_device(device_id: str, body: DeviceUpdate) -> DeviceOut:
        d = await state.storage.get_device(device_id)
        if d is None:
            raise HTTPException(404, "device not found")
        if body.name is not None:
            d.name = body.name
        if body.remediation_enabled is not None:
            if body.remediation_enabled and not state.settings.remediation.enabled:
                raise HTTPException(409, "Remediation is disabled on this server.")
            d.remediation_enabled = body.remediation_enabled
        await state.storage.put_device(d)
        return DeviceOut(**public_device(d))

    @api.delete("/devices/{device_id}", status_code=204)
    async def delete_device(device_id: str) -> Response:
        d = await state.storage.get_device(device_id)
        if d is None:
            raise HTTPException(404, "device not found")
        d.revoked = True
        await state.storage.put_device(d)
        state.agent_secrets.pop(device_id, None)
        return Response(status_code=204)

    @api.post("/devices/{device_id}/forget", status_code=204)
    async def forget_device(device_id: str) -> Response:
        d = await state.storage.get_device(device_id)
        if d is None:
            raise HTTPException(404, "device not found")
        state.agent_secrets.pop(device_id, None)
        await state.storage.delete_device(device_id)
        for a in [a for a in await state.storage.list_assets() if a.target == device_id]:
            await state.storage.delete_asset(a.id)
        return Response(status_code=204)

    @api.get("/pairings")
    async def list_pairings() -> list[PairingOut]:
        return [
            PairingOut(
                id=p.id,
                label=p.label,
                created_at=p.created_at,
                expires_at=p.expires_at,
                consumed=p.consumed,
            )
            for p in await state.storage.list_pairings()
        ]

    @api.post("/pairings", status_code=201)
    async def create_pairing(body: PairingCreate) -> PairingOut:
        challenge, code = await pairing.create(body.label)
        host = state.settings.host if state.settings.host not in ("0.0.0.0", "::") else "127.0.0.1"  # noqa: S104 - comparison, not a bind address  # nosec B104 - reviewed
        scheme = "https" if state.settings.environment == "production" else "http"
        command = (
            f"cyberguardian-agent pair --server {scheme}://{host}:{state.settings.port} "
            f"--pairing-id {challenge.id} --pairing-code {code}"
        )
        return PairingOut(
            id=challenge.id,
            label=challenge.label,
            created_at=challenge.created_at,
            expires_at=challenge.expires_at,
            consumed=False,
            code=code,
            command=command,
        )

    @api.delete("/pairings/{pairing_id}", status_code=204)
    async def delete_pairing(pairing_id: str) -> Response:
        await state.storage.delete_pairing(pairing_id)
        return Response(status_code=204)

    # ------------------------------------------------------------ remediation

    @api.get("/remediation/actions")
    async def remediation_actions() -> list[RemediationActionOut]:
        return [_action_out(ACTIONS[k]) for k in sorted(ACTIONS)]

    @api.post("/remediation/preview")
    async def remediation_preview(body: RemediationPreviewRequest) -> dict[str, Any]:
        try:
            preview = await remediation.preview(body.action_id, body.device_id, body.finding_id)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError:
            # Action not in the allow-list: still answer with the policy decision so the UI can explain it.
            decision = evaluate_action(
                body.action_id,
                device=await state.storage.get_device(body.device_id),
                finding=None,
                snapshot=None,
                config=remediation.config(),
            )
            return {
                "action_id": body.action_id,
                "device_id": body.device_id,
                "finding_id": body.finding_id,
                "action": None,
                "decision": decision.model_dump(mode="json"),
                "changes": [],
                "risk": "high",
                "requires_admin": True,
                "rollback_available": False,
                "verification_check_id": "",
                "requires_reboot": False,
                "current_state": {},
                "preview_hash": "0" * 64,
                "expires_at": (utcnow() + timedelta(seconds=1)).isoformat(),
                "created_at": utcnow().isoformat(),
            }
        await state.storage.kv_put(
            f"preview:{preview.preview_hash}",
            {
                "action_id": preview.action_id,
                "device_id": preview.device_id,
                "finding_id": preview.finding_id,
                "expires_at": preview.expires_at.isoformat(),
                "allowed": preview.decision.allowed,
            },
        )
        d: dict[str, Any] = dict(preview.model_dump(mode="json"))
        d["action"] = _action_out(ACTIONS[preview.action_id]).model_dump()
        return d

    @api.post("/remediation/approvals", status_code=201)
    async def remediation_approve(body: RemediationApproveRequest) -> dict[str, Any]:
        stored = await state.storage.kv_get(f"preview:{body.preview_hash}")
        if not isinstance(stored, dict):
            raise HTTPException(409, "Unknown preview. Request a remediation preview first.")
        if (
            stored.get("action_id") != body.action_id
            or stored.get("device_id") != body.device_id
            or stored.get("finding_id") != body.finding_id
            or stored.get("expires_at") != body.expires_at.isoformat()
        ):
            raise HTTPException(409, "The approval does not match the previewed action, device or finding.")
        if datetime.fromisoformat(str(stored.get("expires_at"))) < utcnow():
            raise HTTPException(409, "This preview has expired. Request a new preview and review it again.")
        if not stored.get("allowed"):
            raise HTTPException(403, "Policy denied this action; nothing was approved.")
        try:
            preview = await remediation.preview(body.action_id, body.device_id, body.finding_id)
            preview.expires_at = datetime.fromisoformat(str(stored.get("expires_at")))
            preview.preview_hash = body.preview_hash
            approval = await remediation.approve(preview)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        await state.storage.kv_delete(f"preview:{body.preview_hash}")
        return {
            "approval_id": approval.id,
            "expires_at": approval.expires_at.isoformat(),
            "preview_hash": approval.preview_hash,
        }

    @api.post("/remediation/jobs", status_code=202)
    async def remediation_create_job(approval_id: str = Query(...)) -> RemediationJobOut:
        try:
            job = await remediation.create_job(approval_id)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(409, str(exc)) from exc
        return _job_out(job)

    @api.get("/remediation/jobs")
    async def remediation_jobs(
        device_id: str | None = None, limit: int = Query(default=100, ge=1, le=500)
    ) -> list[RemediationJobOut]:
        return [_job_out(j) for j in await state.storage.list_jobs(device_id=device_id, limit=limit)]

    @api.get("/remediation/jobs/{job_id}")
    async def remediation_job(job_id: str) -> RemediationJobOut:
        job = await state.storage.get_job(job_id)
        if job is None:
            raise HTTPException(404, "job not found")
        return _job_out(job)

    @api.get("/remediation/jobs/{job_id}/rollback/preview")
    async def remediation_rollback_preview(job_id: str) -> dict[str, Any]:
        job = await state.storage.get_job(job_id)
        if job is None:
            raise HTTPException(404, "job not found")
        if (
            job.status not in (RemediationJobStatus.SUCCEEDED, RemediationJobStatus.VERIFICATION_FAILED)
            or not job.rollback_available
            or not job.before
        ):
            raise HTTPException(409, "Rollback is not available for this job.")
        spec = ACTIONS.get(job.action_id)
        expires = utcnow() + timedelta(seconds=APPROVAL_TTL_SECONDS)
        from cyberguardian.remediation.policy import compute_preview_hash

        preview_hash = compute_preview_hash("rollback:" + job.action_id, job.device_id, job.id, job.before, expires)
        await state.storage.kv_put(
            f"rollback_preview:{job.id}",
            {"preview_hash": preview_hash, "expires_at": expires.isoformat()},
        )
        return {
            "job_id": job.id,
            "action_id": job.action_id,
            "device_id": job.device_id,
            "risk": spec.meta.risk.value if spec else "unknown",
            "rollback_summary": spec.meta.rollback_summary if spec else None,
            "restore": job.before,
            "preview_hash": preview_hash,
            "expires_at": expires.isoformat(),
            "decision": {"allowed": True, "reasons": [], "policy_version": POLICY_VERSION},
        }

    @api.post("/remediation/jobs/{job_id}/rollback", status_code=202)
    async def remediation_rollback(job_id: str, body: RemediationApproveRequest) -> RemediationJobOut:
        job = await state.storage.get_job(job_id)
        if job is None:
            raise HTTPException(404, "job not found")
        stored = await state.storage.kv_get(f"rollback_preview:{job.id}")
        if not isinstance(stored, dict) or stored.get("preview_hash") != body.preview_hash:
            raise HTTPException(409, "Request a rollback preview first; the approval must match it.")
        device = await state.storage.get_device(job.device_id)
        decision = evaluate_action(
            job.action_id, device=device, finding=None, snapshot=None, config=remediation.config()
        )
        if not decision.allowed:
            raise HTTPException(403, decision.reasons[0] if decision.reasons else "denied")
        approval = RemediationApproval(
            id=f"apr_{secrets.token_hex(8)}",
            preview_hash=body.preview_hash,
            action_id=job.action_id,
            device_id=job.device_id,
            finding_id=None,
            expires_at=utcnow() + timedelta(seconds=APPROVAL_TTL_SECONDS),
        )
        try:
            rollback_job = await remediation.rollback(job, approval)
        except ValueError as exc:
            raise HTTPException(409, "Rollback is not available for this job.") from exc
        await state.storage.kv_delete(f"rollback_preview:{job.id}")
        return _job_out(rollback_job)

    # -------------------------------------------------------------------- AI

    @api.get("/ai/providers")
    async def ai_providers() -> dict[str, Any]:
        s = state.settings
        return {
            "default_provider": s.ai.default_provider.value,
            "configured": state.ai.configured,
            "providers": {
                "ollama": {
                    "base_url": s.ai.ollama.base_url,
                    "model": s.ai.ollama.model,
                    "requires_key": False,
                },
                "openai_compatible": {
                    "base_url": s.ai.openai_compatible.base_url,
                    "model": s.ai.openai_compatible.model,
                    "api_key_set": s.ai.openai_compatible.api_key is not None,
                },
                "anthropic": {
                    "model": s.ai.anthropic.model,
                    "api_key_set": s.ai.anthropic.api_key is not None,
                },
            },
        }

    @api.post("/ai/test")
    async def ai_test(body: ProviderTestRequest) -> AIConnectionStatus:
        try:
            provider = _provider_for(state.settings, body.provider)
        except ValueError as exc:
            return AIConnectionStatus(ok=False, provider=body.provider, detail=f"Configuration invalid: {exc}")
        started = datetime.now(UTC)
        try:
            ok, detail = await asyncio.wait_for(provider.test_connection(), timeout=35)
        except Exception as exc:
            ok, detail = False, f"{exc.__class__.__name__}"
        return AIConnectionStatus(
            ok=ok,
            provider=body.provider,
            model=provider.model,
            latency_ms=int((datetime.now(UTC) - started).total_seconds() * 1000),
            detail=detail,
        )

    @api.get("/ai/conversations")
    async def ai_conversations() -> list[dict[str, Any]]:
        return [c.model_dump(mode="json") for c in await state.storage.list_conversations(limit=50)]

    @api.post("/ai/conversations")
    async def ai_conversation_create() -> dict[str, Any]:
        c = Conversation()
        await state.storage.put_conversation(c)
        return c.model_dump(mode="json")

    @api.get("/ai/conversations/{conversation_id}")
    async def ai_conversation_get(conversation_id: str) -> dict[str, Any]:
        c = await state.storage.get_conversation(conversation_id)
        if c is None:
            raise HTTPException(404, "conversation not found")
        return c.model_dump(mode="json")

    @api.delete("/ai/conversations/{conversation_id}", status_code=204)
    async def ai_conversation_delete(conversation_id: str) -> Response:
        await state.storage.delete_conversation(conversation_id)
        return Response(status_code=204)

    @api.post("/ai/chat")
    async def ai_chat(body: ChatRequest) -> dict[str, Any]:
        if not state.ai.configured:
            raise HTTPException(409, "No AI provider configured. Configure one in Settings.")
        findings = await _context_findings(state, body)
        scan = None
        scan_results: list[dict[str, Any]] = []
        if body.scan_id:
            scan = await state.storage.get_scan(body.scan_id)
            if scan is None:
                raise HTTPException(404, "scan not found")
            scan_results = scan.results
        history: list[dict[str, str]] = []
        if body.conversation_id:
            conversation = await state.storage.get_conversation(body.conversation_id)
            if conversation is None:
                raise HTTPException(404, "conversation not found")
            history = [{"role": m.role, "content": m.content} for m in conversation.messages]
        else:
            conversation = Conversation()
            await state.storage.put_conversation(conversation)
        try:
            answer = await state.ai.answer(
                body.question,
                findings=findings,
                scan=scan,
                scan_results=scan_results,
                history=history,
            )
        except ProviderError as exc:
            raise HTTPException(503, f"AI provider error: {exc.detail}") from exc
        if conversation is not None:
            conversation.messages += [
                ChatMessage(role="user", content=body.question),
                ChatMessage(role="assistant", content=answer.answer),
            ]
            conversation.updated_at = utcnow()
            if conversation.title == "New conversation":
                conversation.title = body.question[:60]
            conversation.last_provider = answer.provider
            await state.storage.put_conversation(conversation)
        return {
            **answer.model_dump(mode="json"),
            "conversation_id": conversation.id if conversation else None,
        }

    @api.post("/ai/summarize")
    async def ai_summarize(body: SummarizeRequest) -> dict[str, Any]:
        if not state.ai.configured:
            raise HTTPException(409, "No AI provider configured")
        scan = await state.storage.get_scan(body.scan_id)
        if scan is None:
            raise HTTPException(404, "scan not found")
        findings = await state.storage.list_findings(scan_id=scan.id, limit=200)
        try:
            summary = await state.ai.summarize(scan, scan.results, findings)
        except ProviderError as exc:
            raise HTTPException(503, f"AI provider error: {exc.detail}") from exc
        return {"scan_id": scan.id, "summary": summary, "provider": state.ai.provider_kind().value}

    @api.post("/ai/prioritize")
    async def ai_prioritize(asset_id: str | None = None) -> dict[str, Any]:
        if not state.ai.configured:
            raise HTTPException(409, "No AI provider configured")
        findings = await state.storage.list_findings(asset_id=asset_id, status="open", limit=200)
        try:
            result = await state.ai.prioritize(findings)
        except ProviderError as exc:
            raise HTTPException(503, f"AI provider error: {exc.detail}") from exc
        return result.model_dump(mode="json")

    # --------------------------------------------------------------- reports

    @api.get("/reports")
    async def list_reports(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
        return [
            {**r.model_dump(mode="json", exclude={"content"}), "size_bytes": r.size_bytes()}
            for r in await state.storage.list_reports(limit=limit)
        ]

    @api.post("/reports", status_code=201)
    async def create_report(body: ReportCreate) -> dict[str, Any]:
        scans_list = []
        for sid in body.scan_ids:
            found = await state.storage.get_scan(sid)
            if found is not None:
                scans_list.append(found)
        if not scans_list:
            raise HTTPException(404, "no scans found for the given ids")
        asset_ids = {s.asset_id for s in scans_list}
        assets = [a for a in await state.storage.list_assets() if a.id in asset_ids]
        findings = []
        for s in scans_list:
            findings.extend(await state.storage.list_findings(scan_id=s.id, limit=2000))
        ai_summary = None
        if body.include_ai_summary:
            if not state.ai.configured:
                raise HTTPException(409, "No AI provider configured for AI summaries")
            try:
                ai_summary = await state.ai.summarize(
                    scans_list[0],
                    scans_list[0].results,
                    findings,
                )
            except ProviderError as exc:
                raise HTTPException(503, f"AI provider error: {exc.detail}") from exc
        report = make_report(
            scans_list,
            findings,
            assets,
            title=body.title,
            formats=[str(f) for f in body.formats],
            subtitle=body.subtitle,
            ai_summary=ai_summary,
            demo=any(s.demo for s in scans_list),
        )
        await state.storage.put_report(report)
        return {
            **report.model_dump(mode="json", exclude={"content"}),
            "size_bytes": report.size_bytes(),
        }

    @api.get("/reports/{report_id}")
    async def get_report(report_id: str) -> dict[str, Any]:
        r = await state.storage.get_report(report_id)
        if r is None:
            raise HTTPException(404, "report not found")
        return r.model_dump(mode="json", exclude={"content"})

    @api.get("/reports/{report_id}/download")
    async def download_report(
        report_id: str, format: str = Query(default="markdown", pattern=r"^(markdown|html|json)$")
    ) -> Response:
        r = await state.storage.get_report(report_id)
        if r is None:
            raise HTTPException(404, "report not found")
        content = r.content.get(format)
        if content is None:
            raise HTTPException(404, "format not available for this report")
        media = {
            "markdown": "text/markdown; charset=utf-8",
            "html": "text/html; charset=utf-8",
            "json": "application/json",
        }[format]
        ext = {"markdown": "md", "html": "html", "json": "json"}[format]
        return Response(
            content=content,
            media_type=media,
            headers={
                "Content-Disposition": f'attachment; filename="{_slug(r.title)}.{ext}"',
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            },
        )

    @api.delete("/reports/{report_id}", status_code=204)
    async def delete_report(report_id: str) -> Response:
        await state.storage.delete_report(report_id)
        return Response(status_code=204)

    # --------------------------------------------------------------- settings

    @api.get("/settings")
    async def get_settings() -> SettingsOut:
        s = state.settings
        return SettingsOut(
            ai=await ai_providers(),
            remediation={
                "enabled": s.remediation.enabled,
                "max_risk": s.remediation.max_risk.value,
                "allow_reboot_requiring": s.remediation.allow_reboot_requiring,
            },
            system=s.public_summary(),
        )

    @api.put("/settings/ai")
    async def update_ai_settings(body: AISettingsUpdate) -> dict[str, Any]:
        from cyberguardian.config import AISettings as AIS

        current = state.settings.model_dump()["ai"]
        updated = dict(current)
        updated["default_provider"] = body.default_provider.value
        if body.ollama_base_url:
            updated["ollama"] = {**updated["ollama"], "base_url": body.ollama_base_url}
        if body.ollama_model:
            updated["ollama"] = {**updated["ollama"], "model": body.ollama_model}
        if body.openai_base_url:
            updated["openai_compatible"] = {
                **updated["openai_compatible"],
                "base_url": body.openai_base_url,
            }
        if body.openai_api_key:
            updated["openai_compatible"] = {
                **updated["openai_compatible"],
                "api_key": body.openai_api_key,
            }
        if body.openai_model:
            updated["openai_compatible"] = {
                **updated["openai_compatible"],
                "model": body.openai_model,
            }
        if body.anthropic_api_key:
            updated["anthropic"] = {**updated["anthropic"], "api_key": body.anthropic_api_key}
        if body.anthropic_model:
            updated["anthropic"] = {**updated["anthropic"], "model": body.anthropic_model}
        try:
            new_ai = AIS(**dict(updated.items()))
        except Exception as exc:
            raise HTTPException(422, f"Invalid AI settings: {exc}") from exc
        if new_ai.default_provider.value == "openai_compatible" and new_ai.openai_compatible.api_key is None:
            raise HTTPException(422, "An API key is required for the OpenAI-compatible provider")
        if new_ai.default_provider.value == "anthropic" and new_ai.anthropic.api_key is None:
            raise HTTPException(422, "An API key is required for the Anthropic provider")
        state.settings.ai = new_ai
        from cyberguardian_api.app import build_ai_service

        state.ai = build_ai_service(state.settings)
        app.state.ai = state.ai
        # Persist non-secret parts; API keys are encrypted at rest and never returned.
        to_store = {
            "ai": {
                **updated,
                "openai_compatible": {
                    **updated["openai_compatible"],
                    "api_key": _enc(state, updated["openai_compatible"].get("api_key")),
                },
                "anthropic": {
                    **updated["anthropic"],
                    "api_key": _enc(state, updated["anthropic"].get("api_key")),
                },
            }
        }
        await state.storage.kv_put("settings", to_store)
        return await ai_providers()

    @api.put("/settings/remediation")
    async def update_remediation_settings(body: RemediationSettingsUpdate) -> dict[str, Any]:
        from cyberguardian.config import RemediationSettings

        state.settings.remediation = RemediationSettings(
            enabled=body.enabled,
            max_risk=body.max_risk,
            allow_reboot_requiring=body.allow_reboot_requiring,
        )
        await state.storage.kv_put("settings_remediation", body.model_dump(mode="json"))
        return {
            "enabled": body.enabled,
            "max_risk": body.max_risk.value,
            "allow_reboot_requiring": body.allow_reboot_requiring,
        }

    # ---------------------------------------------------------------- agent

    agent = APIRouter(prefix="/api/v1/agent", tags=["agent"])

    @agent.post("/pair")
    async def agent_pair(body: PairRequest) -> JSONResponse:
        try:
            device, agent_token, hmac_secret = await pairing.pair(
                body.pairing_id,
                body.pairing_code,
                body.device.model_dump(),
                body.agent_version,
                body.protocol_version,
            )
        except PermissionError as exc:
            raise HTTPException(401, f"Pairing failed: {exc}") from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return JSONResponse(
            {
                "device_id": device.id,
                "agent_token": agent_token,
                "hmac_secret": hmac_secret,
                "server_version": state.version,
                "poll_interval_seconds": state.settings.agent.poll_interval,
                "remediation_enabled": False,
            }
        )

    @agent.get("/tasks")
    async def agent_tasks(identity: AgentIdentity = Depends(require_agent)) -> dict[str, Any]:
        tasks = [
            t
            for t in await state.storage.list_tasks(device_id=identity.device.id, status="pending")
            if t.expires_at > utcnow()
        ]
        for t in tasks:
            t.status = AgentTaskStatus.DELIVERED
            t.delivered_at = utcnow()
            await state.storage.put_task(t)
        identity.device.last_seen = utcnow()
        await state.storage.put_device(identity.device)
        return {"tasks": [t.model_dump(mode="json") for t in tasks]}

    @agent.post("/tasks/{task_id}/result")
    async def agent_task_result(
        task_id: str, body: TaskResult, identity: AgentIdentity = Depends(require_agent)
    ) -> dict[str, Any]:
        task = await state.storage.get_task(task_id)
        if task is None or task.device_id != identity.device.id:
            raise HTTPException(404, "task not found")
        if task.status is AgentTaskStatus.COMPLETED:
            raise HTTPException(409, "task already completed")
        task.status = AgentTaskStatus.COMPLETED if body.status == "completed" else AgentTaskStatus.FAILED
        task.completed_at = utcnow()
        task.result = body.data
        task.error = body.error
        await state.storage.put_task(task)
        identity.device.last_seen = utcnow()
        identity.device.is_admin = body.is_admin or identity.device.is_admin
        await state.storage.put_device(identity.device)
        if body.status != "completed":
            if task.kind is AgentTaskKind.SCAN:
                scan = await state.storage.get_scan(str(task.payload.get("scan_id") or ""))
                if scan is not None:
                    scan.status = ScanStatus.FAILED
                    scan.error = body.error or "agent reported failure"
                    await state.storage.put_scan(scan)
            elif task.kind in (AgentTaskKind.REMEDIATE, AgentTaskKind.ROLLBACK):
                await _fail_job_for_task(state, task, body.error or "agent reported failure")
            return {"accepted": True, "scan_id": None}
        if task.kind is AgentTaskKind.SCAN:
            try:
                scan = await scans.complete_device_scan(task, body.data)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from exc
            return {"accepted": True, "scan_id": scan.id}
        if task.kind is AgentTaskKind.REMEDIATE:
            job = await remediation.complete_job(task, body.data)
            return {"accepted": True, "job_id": job.id, "status": job.status.value}
        if task.kind is AgentTaskKind.ROLLBACK:
            job = await _complete_rollback(state, task, body.data)
            return {"accepted": True, "job_id": job.id, "status": job.status.value}

    @agent.post("/heartbeat")
    async def agent_heartbeat(body: dict[str, Any], identity: AgentIdentity = Depends(require_agent)) -> dict[str, Any]:
        identity.device.last_seen = utcnow()
        if body.get("agent_version"):
            identity.device.agent_version = str(body["agent_version"])[:32]
        identity.device.is_admin = bool(body.get("is_admin", identity.device.is_admin))
        identity.device.remediation_enabled = (
            bool(body.get("remediation_enabled", identity.device.remediation_enabled))
            and identity.device.remediation_enabled
        )
        await state.storage.put_device(identity.device)
        return {
            "ok": True,
            "poll_interval_seconds": state.settings.agent.poll_interval,
            "server_time": utcnow().isoformat(),
        }

    app.include_router(api)
    app.include_router(agent)


def _enc(state: AppState, value: Any) -> str | None:
    if not value:
        return None
    encrypted = state.secret_box.encrypt(str(value))
    return str(encrypted)


async def _context_findings(state: AppState, body: ChatRequest) -> list[Finding]:
    if body.finding_ids:
        found = []
        for fid in body.finding_ids:
            f = await state.storage.get_finding(fid)
            if f is not None:
                found.append(f)
        if found:
            return found
    if body.asset_id:
        return await state.storage.list_findings(asset_id=body.asset_id, limit=100)
    if body.scan_id:
        return await state.storage.list_findings(scan_id=body.scan_id, limit=100)
    return await state.storage.list_findings(status="open", limit=60)


async def _fail_job_for_task(state: AppState, task: AgentTask, error: str) -> None:
    job = await state.storage.get_job(str(task.payload.get("job_id") or ""))
    if job is None:
        return
    job.status = RemediationJobStatus.FAILED
    job.error = error[:2000]
    job.finished_at = utcnow()
    await state.storage.put_job(job)


async def _complete_rollback(state: AppState, task: AgentTask, data: dict[str, Any]) -> RemediationJob:
    job = await state.storage.get_job(str(task.payload.get("job_id") or ""))
    if job is None:
        msg = "rollback job not found"
        raise ValueError(msg)
    spec = ACTIONS.get(job.action_id)
    job.finished_at = utcnow()
    job.before = data.get("before") or job.before
    job.after = data.get("after") or {}
    job.output = str(data.get("output") or "")[-4000:]
    job.verification_status = spec.interpret_verify(job.after) if spec else None
    job.status = (
        RemediationJobStatus.ROLLED_BACK if data.get("outcome") == "applied" else RemediationJobStatus.ROLLBACK_FAILED
    )
    await state.storage.put_job(job)
    return job


def _csv(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in exported cells."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _csv_row(values: list[Any]) -> list[Any]:
    return [_csv(v) for v in values]


def _slug(text: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "-" for c in text.lower()).strip("-")[:60] or "report"


__all__ = ["register_routers"]


def _provider_for(settings: Any, kind: str) -> Any:
    """Build a single provider for a connection test (API keys never leave the backend)."""
    ai = settings.ai
    if kind == "ollama":
        return OllamaProvider(
            base_url=ai.ollama.base_url,
            model=ai.ollama.model,
            timeout=min(ai.ollama.timeout, 35.0),
            num_ctx=ai.ollama.num_ctx,
        )
    if kind == "openai_compatible":
        key = ai.openai_compatible.api_key
        if key is None:
            raise ValueError("no API key configured for the OpenAI-compatible provider")
        return OpenAICompatibleProvider(
            base_url=ai.openai_compatible.base_url,
            api_key=key.get_secret_value(),
            model=ai.openai_compatible.model,
            timeout=min(ai.openai_compatible.timeout, 35.0),
        )
    if kind == "anthropic":
        key = ai.anthropic.api_key
        if key is None:
            raise ValueError("no API key configured for the Anthropic provider")
        return AnthropicProvider(
            api_key=key.get_secret_value(),
            model=ai.anthropic.model,
            base_url=ai.anthropic.base_url,
            timeout=min(ai.anthropic.timeout, 35.0),
        )
    msg = f"unknown provider {kind}"
    raise ValueError(msg)
