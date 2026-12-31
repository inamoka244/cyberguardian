"""At-rest encryption for secrets the server must be able to use again (agent credentials).

A random 256-bit key is created in ``<data_dir>/server.key`` (mode 0600) on first use.
Authenticated encryption (AES-128-CBC + HMAC-SHA256 via Fernet) protects the stored
values; losing the key simply requires devices to pair again.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


class SecretBox:
    def __init__(self, key: bytes) -> None:
        self._fernet = Fernet(Fernet.generate_key() if not key else _to_fernet_key(key))

    @classmethod
    def from_data_dir(cls, data_dir: Path) -> SecretBox:
        path = Path(data_dir) / "server.key"
        if path.exists():
            key = path.read_bytes()
            if len(key) == 32:
                return cls(key)
        key = secrets.token_bytes(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - Windows
            pass
        return cls(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str | None:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except (InvalidToken, ValueError):
            return None


def _to_fernet_key(key: bytes) -> bytes:
    import base64

    return base64.urlsafe_b64encode(key.ljust(32, b"\0")[:32])


__all__ = ["SecretBox"]
