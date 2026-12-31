"""Storage abstraction: JSON files (default), SQLite, PostgreSQL."""

from __future__ import annotations

from cyberguardian.config.settings import Settings
from cyberguardian.storage.base import StorageBackend
from cyberguardian.storage.json_store import JsonFileStorage
from cyberguardian.storage.sqlite_store import SqliteStorage


def build_storage(settings: Settings) -> StorageBackend:
    """Instantiate the configured backend. PostgreSQL requires the ``postgres`` extra."""
    if settings.storage.backend == "json":
        return JsonFileStorage(settings.data_dir)
    if settings.storage.backend == "sqlite":
        return SqliteStorage(settings.storage.path or (settings.data_dir / "cyberguardian.db"))
    from cyberguardian.storage.postgres_store import PostgresStorage

    if settings.storage.url is None:
        raise RuntimeError("storage.url is required for the postgres backend")
    return PostgresStorage(settings.storage.url.get_secret_value())


__all__ = ["JsonFileStorage", "SqliteStorage", "StorageBackend", "build_storage"]
