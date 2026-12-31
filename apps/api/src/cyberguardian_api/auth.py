"""Authentication: user bearer token and signed, replay-protected agent requests."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

from cyberguardian.contracts.agent import MAX_SKEW_SECONDS, NONCE_TTL_SECONDS, Device

BEARER_RE = re.compile(r"^Bearer\s+([A-Za-z0-9\-._~+/]+=*)$")
NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")
PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def generate_pairing_code() -> str:
    code = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(8))
    return f"{code[:4]}-{code[4:]}"


def normalise_pairing_code(code: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", code).upper()


def verify_pairing_code(code: str, code_hash: str) -> bool:
    return hmac.compare_digest(sha256_hex(normalise_pairing_code(code)), code_hash)


async def require_user(request: Request) -> str:
    """Dependency: valid bearer token for the web UI / API clients."""
    auth = request.headers.get("authorization", "")
    m = BEARER_RE.match(auth)
    if not m:
        raise HTTPException(
            status_code=401,
            detail="Missing or malformed bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = m.group(1)
    expected = request.app.state.api_token
    if not hmac.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid bearer token", headers={"WWW-Authenticate": "Bearer"})
    return "user"


def sign_agent_request(
    secret: str, device_id: str, timestamp: str, nonce: str, method: str, path: str, body: bytes
) -> str:
    body_hash = hashlib.sha256(body).hexdigest()
    message = f"{device_id}\n{timestamp}\n{nonce}\n{method.upper()}\n{path}\n{body_hash}"
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


@dataclass
class AgentIdentity:
    device: Device
    hmac_secret: str


async def require_agent(request: Request) -> AgentIdentity:
    """Dependency for ``/api/v1/agent/*``: bearer token + HMAC signature + fresh timestamp + unseen nonce."""
    state = request.app.state
    device_id = request.headers.get("x-cg-device", "")
    timestamp = request.headers.get("x-cg-timestamp", "")
    nonce = request.headers.get("x-cg-nonce", "")
    signature = request.headers.get("x-cg-signature", "")
    if not device_id or not timestamp or not nonce or not signature:
        raise HTTPException(status_code=401, detail="Missing agent authentication headers")
    if not NONCE_RE.match(nonce) or not re.match(r"^[0-9a-f]{64}$", signature):
        raise HTTPException(status_code=401, detail="Malformed agent authentication headers")
    try:
        ts = int(timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Malformed timestamp") from exc
    import time

    if abs(time.time() - ts) > MAX_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="Request timestamp is outside the accepted window")

    auth = request.headers.get("authorization", "")
    m = BEARER_RE.match(auth)
    if not m:
        raise HTTPException(status_code=401, detail="Missing agent token")
    device = await state.storage.get_device(device_id)
    if device is None or device.revoked:
        raise HTTPException(status_code=401, detail="Unknown or revoked device")
    if not hmac.compare_digest(sha256_hex(m.group(1)), device.token_hash):
        raise HTTPException(status_code=401, detail="Invalid agent token")
    secret = state.agent_secrets.get(device_id)
    if secret is None:
        raise HTTPException(status_code=401, detail="Agent session is not active; pair the device again")
    body = await request.body()
    path = request.url.path
    expected = sign_agent_request(secret, device_id, timestamp, nonce, request.method, path, body)
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=401, detail="Invalid request signature")
    if not await state.storage.remember_nonce(f"{device_id}:{nonce}", NONCE_TTL_SECONDS):
        raise HTTPException(status_code=409, detail="Replayed request detected")
    return AgentIdentity(device=device, hmac_secret=secret)


def public_device(device: Device, *, latest_score: int | None = None) -> dict[str, Any]:

    from datetime import UTC, datetime

    data = device.public()
    now = datetime.now(UTC)
    if device.last_seen is None:
        status = "never_connected"
    elif (now - device.last_seen).total_seconds() < 90:
        status = "online"
    else:
        status = "offline"
    data["status"] = status
    data["latest_score"] = latest_score
    return data


__all__ = [
    "AgentIdentity",
    "generate_pairing_code",
    "normalise_pairing_code",
    "public_device",
    "require_agent",
    "require_user",
    "sha256_hex",
    "sign_agent_request",
    "verify_pairing_code",
]
