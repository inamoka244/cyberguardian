"""Minimal asynchronous GitHub REST client (read-only).

Only the endpoints CyberGuardian needs are implemented. Tokens are optional for
public repositories and are never persisted by the scanner.
"""

from __future__ import annotations

import base64
import io
import tarfile
from dataclasses import dataclass, field
from typing import Any

import httpx

GITHUB_API = "https://api.github.com"
ALLOWED_DOWNLOAD_HOSTS = (
    "codeload.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "raw.githubusercontent.com",
)


class GitHubError(Exception):
    def __init__(self, code: str, detail: str, status: int | None = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.status = status


@dataclass
class GitHubClient:
    token: str | None = None
    base_url: str = GITHUB_API
    timeout: float = 30.0
    max_archive_bytes: int = 60 * 1024 * 1024
    user_agent: str = "CyberGuardian/0.1 (+https://github.com/inamoka244/cyberguardian)"
    _client: httpx.AsyncClient | None = field(default=None, init=False, repr=False)
    rate_limit_remaining: int | None = field(default=None, init=False)

    def headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": self.user_agent,
        }
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout, follow_redirects=False, headers=self.headers())
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _get_json(self, path: str, *, allow_status: tuple[int, ...] = ()) -> tuple[int, Any]:
        resp = await self.http().get(f"{self.base_url}{path}")
        remaining = resp.headers.get("x-ratelimit-remaining")
        if remaining is not None:
            self.rate_limit_remaining = int(remaining)
        if resp.status_code in allow_status:
            return resp.status_code, None
        if resp.status_code == 404:
            msg = "Repository or resource not found (404). Check owner/repo and token access."
            raise GitHubError("not_found", msg, 404)
        if resp.status_code in (401, 403):
            unauthenticated = not (self.token or "")
            if remaining == "0" or unauthenticated:
                # Without a token GitHub refuses requests once the hourly anonymous quota is used.
                msg = "GitHub API rate limit exhausted; try again later or configure a token."
                raise GitHubError("rate_limited", msg, resp.status_code)
            msg = f"GitHub API returned {resp.status_code}; the token may lack the required permission."
            raise GitHubError("forbidden", msg, resp.status_code)
        if resp.status_code >= 400:
            msg = f"GitHub API returned {resp.status_code}"
            raise GitHubError("api_error", msg, resp.status_code)
        return resp.status_code, resp.json()

    async def get_repo(self, owner: str, repo: str) -> dict[str, Any]:
        _, data = await self._get_json(f"/repos/{owner}/{repo}")
        return {
            "full_name": data.get("full_name"),
            "private": data.get("private"),
            "visibility": data.get("visibility"),
            "default_branch": data.get("default_branch"),
            "archived": data.get("archived"),
            "fork": data.get("fork"),
            "permissions": data.get("permissions") or {},
            "security_and_analysis": data.get("security_and_analysis"),
            "pushed_at": data.get("pushed_at"),
            "stargazers_count": data.get("stargazers_count"),
            "language": data.get("language"),
        }

    async def get_branch(self, owner: str, repo: str, branch: str) -> dict[str, Any]:
        _, data = await self._get_json(f"/repos/{owner}/{repo}/branches/{branch}")
        return {
            "name": data.get("name"),
            "protected": data.get("protected"),
            "protection": data.get("protection") or {},
            "commit_sha": (data.get("commit") or {}).get("sha"),
        }

    async def get_branch_protection(self, owner: str, repo: str, branch: str) -> dict[str, Any] | None:
        """Full protection rules (requires admin). Returns None when not readable."""
        status, data = await self._get_json(
            f"/repos/{owner}/{repo}/branches/{branch}/protection", allow_status=(403, 404)
        )
        if status != 200 or data is None:
            return None
        reviews = data.get("required_pull_request_reviews") or {}
        return {
            "required_approving_review_count": reviews.get("required_approving_review_count"),
            "dismiss_stale_reviews": reviews.get("dismiss_stale_reviews"),
            "require_code_owner_reviews": reviews.get("require_code_owner_reviews"),
            "required_status_checks": bool(data.get("required_status_checks")),
            "strict_status_checks": bool((data.get("required_status_checks") or {}).get("strict")),
            "enforce_admins": bool((data.get("enforce_admins") or {}).get("enabled")),
            "required_linear_history": bool((data.get("required_linear_history") or {}).get("enabled")),
            "allow_force_pushes": bool((data.get("allow_force_pushes") or {}).get("enabled")),
        }

    async def list_tree(self, owner: str, repo: str, ref: str) -> list[dict[str, Any]]:
        """Return every blob path with size using the recursive tree API (one request)."""
        _, data = await self._get_json(f"/repos/{owner}/{repo}/git/trees/{ref}?recursive=1")
        if data.get("truncated"):
            msg = "Repository tree is too large to enumerate"
            raise GitHubError("tree_truncated", msg)
        return [
            {"path": e["path"], "size": e.get("size", 0), "sha": e["sha"]}
            for e in data.get("tree", [])
            if e.get("type") == "blob"
        ]

    async def get_blob(self, owner: str, repo: str, sha: str) -> bytes:
        _, data = await self._get_json(f"/repos/{owner}/{repo}/git/blobs/{sha}")
        return base64.b64decode(data.get("content") or "")

    async def get_file(self, owner: str, repo: str, path: str, ref: str) -> bytes | None:
        status, data = await self._get_json(f"/repos/{owner}/{repo}/contents/{path}?ref={ref}", allow_status=(404,))
        if status != 200 or data is None or isinstance(data, list):
            return None
        return base64.b64decode(data.get("content") or "")

    async def download_archive(self, owner: str, repo: str, ref: str) -> bytes | None:
        """Download the repository tarball, following only GitHub-owned redirect hosts."""
        client = self.http()
        url = f"{self.base_url}/repos/{owner}/{repo}/tarball/{ref}"
        for _ in range(3):
            resp = await client.get(url)
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location", "")
                host = httpx.URL(location).host or ""
                if not any(host == h or host.endswith("." + h) for h in ALLOWED_DOWNLOAD_HOSTS):
                    msg = f"refusing to follow archive redirect to {host}"
                    raise GitHubError("unsafe_redirect", msg)
                url = location
                continue
            if resp.status_code == 404:
                return None
            if resp.status_code >= 400:
                msg = f"archive download failed ({resp.status_code})"
                raise GitHubError("api_error", msg, resp.status_code)
            length = resp.headers.get("content-length")
            if length and int(length) > self.max_archive_bytes:
                msg = "repository archive exceeds the size limit"
                raise GitHubError("archive_too_large", msg)
            if len(resp.content) > self.max_archive_bytes:
                msg = "repository archive exceeds the size limit"
                raise GitHubError("archive_too_large", msg)
            return resp.content
        msg = "too many redirects while downloading the archive"
        raise GitHubError("unsafe_redirect", msg)


@dataclass
class RepoFile:
    path: str
    size: int
    text: str | None  # None for binary files
    truncated: bool = False


MAX_FILE_BYTES = 1024 * 1024
MAX_FILES = 4000


def parse_tarball(data: bytes) -> list[RepoFile]:
    """Extract text files from a repository tarball without writing to disk."""
    files: list[RepoFile] = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for member in tf:
            if len(files) >= MAX_FILES:
                break
            if not member.isfile():
                continue
            name = member.name.split("/", 1)[1] if "/" in member.name else member.name
            if member.size > MAX_FILE_BYTES * 4:
                files.append(RepoFile(path=name, size=member.size, text=None, truncated=True))
                continue
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            raw = fobj.read(MAX_FILE_BYTES + 1)
            truncated = len(raw) > MAX_FILE_BYTES
            raw = raw[:MAX_FILE_BYTES]
            if b"\x00" in raw[:8192]:
                files.append(RepoFile(path=name, size=member.size, text=None))
                continue
            files.append(
                RepoFile(
                    path=name,
                    size=member.size,
                    text=raw.decode("utf-8", errors="replace"),
                    truncated=truncated,
                )
            )
    return files


__all__ = [
    "ALLOWED_DOWNLOAD_HOSTS",
    "GitHubClient",
    "GitHubError",
    "RepoFile",
    "parse_tarball",
]
