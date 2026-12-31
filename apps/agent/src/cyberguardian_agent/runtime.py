"""Windows local agent runtime: pairing, outbound-only polling, read-only collection
and policy-controlled remediation.

The agent never listens for inbound connections. It stores its credentials with
Windows DPAPI (when available) and refuses to execute anything that is not one of the
allow-listed actions from ``cyberguardian.remediation``.
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import hashlib
import json
import os
import platform
import re
import secrets
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import httpx

from cyberguardian.collectors import COLLECTOR_VERSION
from cyberguardian.contracts.agent import AGENT_PROTOCOL_VERSION, AgentTask, AgentTaskKind
from cyberguardian.remediation import ACTIONS, get_action, validate_snapshot

# ctypes.windll only exists on Windows; every use is guarded by a platform check.
_windll: Any = getattr(ctypes, "windll", None)

USER_AGENT = f"CyberGuardian-Agent/0.1 (Python {platform.python_version()})"
POWERSHELL = "powershell.exe" if platform.system() == "Windows" else "pwsh"
POWERSHELL_TIMEOUT = 180


class AgentError(Exception):
    pass


# ------------------------------------------------------------------- storage


class CredentialStore:
    """Stores the pairing credentials. Values are protected with DPAPI on Windows."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _protect(self, value: str) -> str:
        if platform.system() != "Windows":
            return base64.b64encode(value.encode()).decode()
        return _dpapi_protect(value)

    def _unprotect(self, value: str) -> str | None:
        if platform.system() != "Windows":
            try:
                return base64.b64decode(value.encode()).decode()
            except ValueError:
                return None
        return _dpapi_unprotect(value)

    def save(self, data: dict[str, str]) -> None:
        protected = {k: self._protect(v) for k, v in data.items()}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(protected), encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:  # pragma: no cover - Windows
            pass

    def load(self) -> dict[str, str] | None:
        if not self.path.exists():
            return None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        out = {}
        for k, v in raw.items():
            value = self._unprotect(v)
            if value is None:
                return None
            out[k] = value
        return out or None

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)


class _DATA_BLOB(ctypes.Structure):  # pragma: no cover - Windows only
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(value: str) -> str:  # pragma: no cover - Windows only
    blob_in = _DATA_BLOB(
        len(value), ctypes.cast(ctypes.create_string_buffer(value.encode(), len(value)), ctypes.POINTER(ctypes.c_char))
    )
    blob_out = _DATA_BLOB()
    if not _windll.crypt32.CryptProtectData(
        ctypes.byref(blob_in), "CyberGuardian", None, None, None, 0, ctypes.byref(blob_out)
    ):
        msg = "DPAPI protection failed"
        raise AgentError(msg)
    try:
        return base64.b64encode(ctypes.string_at(blob_out.pbData, blob_out.cbData)).decode()
    finally:
        _windll.kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(value: str) -> str | None:  # pragma: no cover - Windows only
    data = base64.b64decode(value)
    blob_in = _DATA_BLOB(
        len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char))
    )
    blob_out = _DATA_BLOB()
    if not _windll.crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        return None
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode()
    finally:
        _windll.kernel32.LocalFree(blob_out.pbData)


# ------------------------------------------------------------------ commands


class CommandRunner:
    """Runs PowerShell snippets. Only the agent's own fixed snippets are ever passed here."""

    def __init__(self, *, runner: Any = None, timeout: int = POWERSHELL_TIMEOUT) -> None:
        self._runner = runner
        self.timeout = timeout
        self.history: list[str] = []

    async def run(self, snippet: str, *, timeout: int | None = None) -> tuple[int, str, str]:
        self.history.append(snippet[:200])
        if self._runner is not None:
            result = self._runner(snippet)
            if asyncio.iscoroutine(result):
                return cast(tuple[int, str, str], await result)
            return cast(tuple[int, str, str], result)
        if platform.system() != "Windows":
            return 1, "", "PowerShell collection is only available on Windows"
        proc = await asyncio.create_subprocess_exec(
            POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            snippet,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout or self.timeout)
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            return 124, "", "PowerShell timed out"
        return proc.returncode or 0, stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace")


def _json_from_output(text: str) -> Any:
    text = text.strip()
    if text.startswith("@{"):
        # PowerShell converts single-element arrays to bare objects; normalise via ConvertTo-Json already applied.
        pass
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"[\[{].*[\]}]", text, re.S)
        if match:
            return json.loads(match.group(0))
    raise AgentError(f"PowerShell did not return JSON: {text[:200]!r}")


async def collect(runner: CommandRunner) -> dict[str, Any]:
    """Run the read-only collector script and return its normalised payload."""
    script = Path(__file__).parent / "resources" / "collect.ps1"
    if not script.exists():
        from importlib.resources import files

        script_path = files("cyberguardian.collectors").joinpath("collect.ps1")
        text = script_path.read_text(encoding="utf-8")
    else:
        text = script.read_text(encoding="utf-8")
    with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8") as fh:
        fh.write(text)
        path = fh.name
    try:
        code, stdout, stderr = await runner.run(f"& '{path}'", timeout=POWERSHELL_TIMEOUT)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if "__CG_JSON_START__" not in stdout:
        raise AgentError(f"Collector failed (exit {code}): {stderr.strip()[:400] or stdout[:400]}")
    payload = json.loads(stdout.split("__CG_JSON_START__", 1)[1].split("__CG_JSON_END__", 1)[0])
    sections: dict[str, Any] = dict(payload.get("sections") or {})
    sections["admin"] = bool(payload.get("admin"))
    sections["collector_version"] = payload.get("collector_version")
    sections["collected_at"] = payload.get("collected_at")
    if sections["collector_version"] != COLLECTOR_VERSION:
        msg = "collector version mismatch; update the agent"
        raise AgentError(msg)
    return sections


def device_info(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    info = {
        "hostname": os.environ.get("COMPUTERNAME") or platform.node() or "unknown",
        "os_name": platform.system(),
        "os_version": platform.version(),
        "os_arch": platform.machine(),
        "is_admin": _is_admin(),
    }
    if payload:
        os_sec = payload.get("os") or {}
        dev = payload.get("device") or {}
        if isinstance(os_sec, dict) and os_sec.get("caption"):
            info.update(
                {
                    "os_name": os_sec.get("caption"),
                    "os_version": os_sec.get("version"),
                    "os_build": os_sec.get("build_number"),
                }
            )
        if isinstance(dev, dict) and dev.get("hostname"):
            info["hostname"] = dev["hostname"]
    return info


def _is_admin() -> bool:
    if platform.system() == "Windows":
        try:
            return bool(_windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


# ---------------------------------------------------------------- remediation


@dataclass
class RemediationResult:
    outcome: str
    before: dict[str, Any]
    after: dict[str, Any]
    verification: str
    output: str


async def execute_action(
    runner: CommandRunner,
    action_id: str,
    *,
    rollback_snapshot: dict[str, Any] | None = None,
    is_admin: bool | None = None,
) -> RemediationResult:
    """Execute an allow-listed action (or its rollback). Refuses anything else."""
    spec = get_action(action_id)
    if spec is None:
        return RemediationResult(
            "rejected_by_policy", {}, {}, "unknown", f"Action {action_id!r} is not allow-listed on this agent."
        )
    is_admin = _is_admin() if is_admin is None else is_admin
    if "administrator" in spec.meta.required_permissions and not is_admin:
        return RemediationResult(
            "precondition_failed", {}, {}, "unknown", "The agent must run as administrator for this action."
        )
    try:
        code, out, err = await runner.run(spec.snapshot_ps)
        if code != 0:
            return RemediationResult("precondition_failed", {}, {}, "unknown", f"Snapshot failed: {err.strip()[:300]}")
        before_raw = _json_from_output(out)
        before = _normalise_snapshot(action_id, before_raw)
    except AgentError as exc:
        return RemediationResult("precondition_failed", {}, {}, "unknown", str(exc))
    if rollback_snapshot is not None:
        try:
            validate_snapshot(action_id, rollback_snapshot)
            snippet = spec.build_rollback(rollback_snapshot)
        except Exception as exc:
            return RemediationResult("rejected_by_policy", before, {}, "unknown", f"Rollback snapshot rejected: {exc}")
        mode = "rollback"
    else:
        if spec.desired_state_reached(before):
            return RemediationResult(
                "precondition_failed", before, before, "unknown", "Device is already in the desired state."
            )
        snippet = spec.apply_ps
        mode = "apply"
    code, out, err = await runner.run(snippet)
    output = (out + ("\n" + err if err.strip() else "")).strip()[-4000:]
    if code != 0:
        return RemediationResult("failed", before, {}, "error", f"{mode} command failed (exit {code}): {output[-800:]}")
    try:
        after = _normalise_snapshot(action_id, _json_from_output(out))
    except AgentError:
        after = before
    code_v, out_v, _err = await runner.run(spec.verify_ps)
    try:
        verification_raw = _json_from_output(out_v) if code_v == 0 else {}
        verification = spec.interpret_verify(_normalise_snapshot(action_id, verification_raw)).value
    except AgentError:
        verification = "error"
    outcome = "applied"
    return RemediationResult(outcome, before, after, verification, output)


def _normalise_snapshot(action_id: str, raw: Any) -> dict[str, Any]:
    """Coerce PowerShell JSON quirks (property casing, single-element arrays, string booleans)."""
    if not isinstance(raw, dict):
        raise AgentError("unexpected snapshot shape")
    raw = _lower_keys(raw)
    out: dict[str, Any] = dict(raw)
    if "profiles" in raw and isinstance(raw["profiles"], dict):
        out["profiles"] = [raw["profiles"]]
    for key in ("enable_lua", "user_authentication"):
        if key in out:
            try:
                out[key] = int(out[key])
            except (TypeError, ValueError):
                pass
    for key in ("smb1_enabled", "real_time_protection_enabled"):
        if key in out and isinstance(out[key], str):
            out[key] = out[key].strip().lower() in ("true", "1")
    if "profiles" in out and isinstance(out["profiles"], list):
        out["profiles"] = [
            {"name": str(p.get("name", "")), "enabled": _as_bool(p.get("enabled"))}
            for p in out["profiles"]
            if isinstance(p, dict)
        ]
    return out


def _lower_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k).lower(): _lower_keys(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_lower_keys(v) for v in value]
    return value


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes")


# -------------------------------------------------------------------- client


class AgentClient:
    def __init__(
        self, server_url: str, *, transport: httpx.AsyncBaseTransport | None = None, timeout: float = 30.0
    ) -> None:
        self.base_url = server_url.rstrip("/")
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self.timeout = timeout
        self.credentials: dict[str, str] = {}

    def http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.timeout, transport=self._transport, headers={"User-Agent": USER_AGENT}
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()

    def _signed(self, method: str, path: str, body: bytes = b"") -> dict[str, str]:
        device_id = self.credentials["device_id"]
        ts = str(int(time.time()))
        nonce = secrets.token_hex(16)
        body_hash = hashlib.sha256(body).hexdigest()
        message = f"{device_id}\n{ts}\n{nonce}\n{method.upper()}\n{path}\n{body_hash}"
        digest = hmac_digest(self.credentials["hmac_secret"], message)
        return {
            "Authorization": f"Bearer {self.credentials['agent_token']}",
            "X-CG-Device": device_id,
            "X-CG-Timestamp": ts,
            "X-CG-Nonce": nonce,
            "X-CG-Signature": digest,
            "Content-Type": "application/json",
        }

    async def pair(self, pairing_id: str, pairing_code: str, device: dict[str, Any]) -> dict[str, Any]:
        body = {
            "pairing_id": pairing_id,
            "pairing_code": pairing_code,
            "agent_version": "0.1.0",
            "protocol_version": AGENT_PROTOCOL_VERSION,
            "device": device,
        }
        resp = await self.http().post(f"{self.base_url}/api/v1/agent/pair", json=body)
        if resp.status_code != 200:
            raise AgentError(f"Pairing failed ({resp.status_code}): {resp.text[:200]}")
        return cast(dict[str, Any], resp.json())

    async def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> httpx.Response:
        raw = json.dumps(body).encode() if body is not None else b""
        resp = await self.http().request(
            method, f"{self.base_url}{path}", content=raw, headers=self._signed(method, path, raw)
        )
        return resp

    async def fetch_tasks(self) -> list[dict[str, Any]]:
        resp = await self._call("GET", "/api/v1/agent/tasks")
        if resp.status_code == 401:
            raise AgentError("Authentication rejected by server; run 'cyberguardian-agent pair' again.")
        if resp.status_code != 200:
            raise AgentError(f"Task poll failed ({resp.status_code})")
        return cast(list[dict[str, Any]], resp.json().get("tasks", []))

    async def submit_result(
        self, task_id: str, status: str, data: dict[str, Any], error: str | None = None, duration_ms: int | None = None
    ) -> None:
        body = {
            "task_id": task_id,
            "status": status,
            "data": data,
            "error": error,
            "agent_version": "0.1.0",
            "is_admin": _is_admin(),
            "duration_ms": duration_ms,
        }
        resp = await self._call("POST", f"/api/v1/agent/tasks/{task_id}/result", body)
        if resp.status_code != 200:
            raise AgentError(f"Result rejected ({resp.status_code}): {resp.text[:200]}")

    async def heartbeat(self, remediation_enabled: bool) -> None:
        await self._call(
            "POST",
            "/api/v1/agent/heartbeat",
            {"agent_version": "0.1.0", "is_admin": _is_admin(), "remediation_enabled": remediation_enabled},
        )


def hmac_digest(secret: str, message: str) -> str:
    import hmac

    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------- runtime


@dataclass
class AgentConfig:
    server_url: str
    poll_interval: int = 15
    remediation_enabled: bool = False
    once: bool = False


class AgentRuntime:
    def __init__(self, client: AgentClient, config: AgentConfig, runner: CommandRunner | None = None) -> None:
        self.client = client
        self.config = config
        self.runner = runner or CommandRunner()

    async def run_forever(self) -> None:
        while True:
            try:
                await self.tick()
            except AgentError as exc:
                _log(str(exc))
            if self.config.once:
                return
            await asyncio.sleep(self.config.poll_interval)

    async def tick(self) -> int:
        tasks = await self.client.fetch_tasks()
        processed = 0
        for t in tasks:
            await self.process(AgentTask.model_validate(t))
            processed += 1
        await self.client.heartbeat(self.config.remediation_enabled)
        return processed

    async def process(self, task: AgentTask) -> None:
        started = time.monotonic()
        try:
            if task.kind is AgentTaskKind.SCAN:
                payload = await collect(self.runner)
                await self.client.submit_result(
                    task.id,
                    "completed",
                    {"raw": payload, "collector_version": COLLECTOR_VERSION},
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            elif task.kind is AgentTaskKind.REMEDIATE:
                if not self.config.remediation_enabled:
                    await self.client.submit_result(
                        task.id,
                        "failed",
                        {},
                        error="Remediation is not enabled on this agent (run with --allow-remediation).",
                    )
                    return
                action_id = str(task.payload.get("action_id") or "")
                if action_id not in ACTIONS:
                    await self.client.submit_result(
                        task.id, "failed", {}, error=f"Action '{action_id}' is not allow-listed on this agent."
                    )
                    return
                result = await execute_action(self.runner, action_id)
                await self.client.submit_result(
                    task.id, "completed", _outcome_payload(action_id, result, rollback_snapshot=result.before)
                )
            elif task.kind is AgentTaskKind.ROLLBACK:
                action_id = str(task.payload.get("action_id") or "")
                if action_id not in ACTIONS:
                    await self.client.submit_result(
                        task.id, "failed", {}, error=f"Action '{action_id}' is not allow-listed on this agent."
                    )
                    return
                result = await execute_action(
                    self.runner, action_id, rollback_snapshot=task.payload.get("snapshot") or None
                )
                await self.client.submit_result(
                    task.id, "completed", _outcome_payload(action_id, result, rollback_snapshot=None)
                )
            else:  # pragma: no cover - defensive: every kind is handled above
                await self.client.submit_result(  # type: ignore[unreachable]
                    task.id, "unsupported", {}, error=f"Unsupported task kind {task.kind!r}"
                )
        except AgentError as exc:
            await self.client.submit_result(task.id, "failed", {}, error=str(exc)[:1500])
        except Exception as exc:
            await self.client.submit_result(task.id, "failed", {}, error=f"{exc.__class__.__name__}: {exc}"[:1500])


def _outcome_payload(
    action_id: str, r: RemediationResult, *, rollback_snapshot: dict[str, Any] | None
) -> dict[str, Any]:
    spec = get_action(action_id)
    return {
        "action_id": action_id,
        "outcome": r.outcome,
        "before": r.before,
        "after": r.after,
        "verification_status": r.verification,
        "output": r.output,
        "rollback_snapshot": rollback_snapshot or {},
        "reboot_required": bool(spec.meta.requires_reboot) if spec else False,
    }


def _log(message: str) -> None:
    print(f"[cyberguardian-agent] {message}", file=sys.stderr, flush=True)  # noqa: T201


def validate_server_url(url: str) -> str:
    """The agent must talk to its server over HTTPS unless it is a loopback address."""
    parsed = httpx.URL(url)
    if parsed.scheme not in ("http", "https") or not parsed.host:
        msg = "server URL must be http(s)://host[:port]"
        raise AgentError(msg)
    if parsed.scheme == "http" and parsed.host not in ("127.0.0.1", "localhost", "::1"):
        msg = "refusing to send agent credentials over plain HTTP to a non-loopback address; use https://"
        raise AgentError(msg)
    return str(parsed).rstrip("/")


__all__ = [
    "AGENT_PROTOCOL_VERSION",
    "AgentClient",
    "AgentConfig",
    "AgentError",
    "AgentRuntime",
    "CommandRunner",
    "CredentialStore",
    "RemediationResult",
    "collect",
    "device_info",
    "execute_action",
    "validate_server_url",
]
