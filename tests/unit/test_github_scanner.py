"""GitHub audit component tests (no network except the marked live tests)."""

from __future__ import annotations

import io
import json
import tarfile
from typing import Any

import httpx
import pytest

from cyberguardian.contracts import CheckStatus, Confidence, Severity
from cyberguardian.github.client import GitHubClient, GitHubError, parse_tarball
from cyberguardian.github.code_patterns import scan_code
from cyberguardian.github.manifests import extract_dependencies
from cyberguardian.github.osv import OsvClient, severity_from_advisory
from cyberguardian.github.secrets import scan_for_secrets
from cyberguardian.github.workflows import analyze_workflow
from cyberguardian.rules import checks_for_scanner
from cyberguardian.rules.scoring import score_results
from cyberguardian.scanners.github import GitHubScanError, GitHubScanner, normalise_repo

# ------------------------------------------------------------------- manifests


def test_extract_dependencies_from_common_lockfiles():
    files = [
        (
            "requirements.txt",
            "requests==2.19.0\nflask>=1.0  # not pinned\n-e .\ndjango==3.2 ; python_version>'3'\n",
        ),
        (
            "package-lock.json",
            json.dumps(
                {
                    "packages": {
                        "": {"version": "1.0.0"},
                        "node_modules/lodash": {"version": "4.17.4"},
                        "node_modules/@scope/pkg": {"version": "2.0.0"},
                    }
                }
            ),
        ),
        ("poetry.lock", '[[package]]\nname = "certifi"\nversion = "2023.7.22"\n'),
        (
            "yarn.lock",
            'lodash@npm:4.17.20:\n  version "4.17.20"\n"@scope/pkg@npm:1.2.3, @scope/pkg@npm:1.2.3":\n  version "1.2.3"\n',
        ),
        (
            "Gemfile.lock",
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.6.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n",
        ),
        ("Cargo.lock", '[[package]]\nname = "openssl"\nversion = "0.10.55"\n'),
        ("go.mod", "module x\n\ngo 1.21\n\nrequire (\n\tgithub.com/foo/bar v1.2.3\n)\n"),
        (
            "composer.lock",
            json.dumps({"packages": [{"name": "symfony/http-foundation", "version": "v4.4.0"}]}),
        ),
    ]
    deps, parsed = extract_dependencies(files)
    got = {(d.ecosystem, d.name.lower(), d.version) for d in deps}
    assert ("PyPI", "requests", "2.19.0") in got and ("PyPI", "flask", "1.0") not in got
    assert ("npm", "lodash", "4.17.4") in got and ("npm", "@scope/pkg", "2.0.0") in got
    assert ("npm", "@scope/pkg", "1.2.3") in got and ("PyPI", "certifi", "2023.7.22") in got
    assert ("RubyGems", "rack", "1.6.0") in got and ("crates.io", "openssl", "0.10.55") in got
    assert ("Go", "github.com/foo/bar", "1.2.3") in got and (
        "Packagist",
        "symfony/http-foundation",
        "v4.4.0",
    ) in got
    assert set(parsed) == {f for f, _ in files}


def test_extract_dependencies_ignores_malformed_files():
    deps, parsed = extract_dependencies(
        [
            ("package-lock.json", "{not json"),
            ("requirements.txt", "not a requirement!!!"),
            ("pyproject.toml", "[broken"),
        ]
    )
    assert deps == [] and parsed == ["requirements.txt"]


# --------------------------------------------------------------------- secrets


def test_secret_rules_detect_known_token_formats_without_leaking_them():
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    gh = "ghp_" + "a" * 36
    text = f"line one\nAWS_KEY={aws}\nGITHUB={gh}\n-----BEGIN RSA PRIVATE KEY-----\n"
    matches = scan_for_secrets([("config/settings.py", text)])
    rules = {m.rule_id for m in matches}
    assert {"aws-access-key", "github-pat", "private-key"} <= rules
    assert all(aws not in m.preview and gh not in m.preview for m in matches)
    assert all(m.line >= 2 for m in matches)
    assert next(m for m in matches if m.rule_id == "github-pat").confidence is Confidence.HIGH


def test_generic_rule_skips_placeholders_and_low_entropy_values():
    text = 'API_KEY="your_api_key_here"\npassword = "hunter2hunter2"\nSECRET="xxxxxxxxxxxx"\nTOKEN="<insert here>"\n'
    matches = scan_for_secrets([("app.py", text)])
    assert [m.line for m in matches if m.rule_id == "generic-api-secret"] == [2]


def test_secret_scan_skips_lockfiles_and_examples():
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    text = f"key = '{aws}'"
    matches = scan_for_secrets([("package-lock.json", text), (".env.example", text), ("src/app.py", text)])
    assert [m.path for m in matches] == ["src/app.py"]


# ------------------------------------------------------------------- workflows


def test_workflow_privileged_checkout_and_injection_are_flagged():
    doc = """
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.ref }}
      - run: echo "${{ github.event.pull_request.title }}"
      - run: some-tool ${{ secrets.DEPLOY_KEY }}
      - uses: peter-evans/foo@v2
"""
    f = analyze_workflow(".github/workflows/ci.yml", doc)
    assert f.unsafe_checkouts and f.unsafe_checkouts[0]["trigger"] == ["pull_request_target"]
    assert f.script_injections and "pull_request.title" in f.script_injections[0]["expression"]
    assert f.secrets_in_privileged and f.secrets_in_privileged[0]["job"] == "build"
    assert any(p["permissions"] == "write-all" for p in f.excessive_permissions)
    assert f.unpinned_actions == [
        {
            "path": ".github/workflows/ci.yml",
            "job": "build",
            "step": 4,
            "action": "peter-evans/foo@v2",
        }
    ]


def test_workflow_with_pinned_actions_and_env_handoff_is_clean():
    doc = """
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - run: |
          TITLE="${{ github.event.pull_request.title }}"
          echo "$TITLE"
      - uses: docker://alpine:3.19
"""
    f = analyze_workflow(".github/workflows/ci.yml", doc)
    assert (
        not f.unsafe_checkouts
        and not f.script_injections
        and not f.excessive_permissions
        and not f.unpinned_actions
        and not f.secrets_in_privileged
    )
    assert f.workflows_scanned == 1


def test_workflow_yaml_error_is_reported_not_raised():
    f = analyze_workflow(".github/workflows/bad.yml", 'on: [unclosed\n  - "x')
    assert f.errors and "YAML" in f.errors[0]["error"]


# --------------------------------------------------------------- code patterns


def test_code_patterns_flag_dangerous_calls_and_ignore_safe_loader():
    py = "import subprocess, yaml, hashlib\ndef f(user):\n    subprocess.run('ls ' + user, shell=True)\n    yaml.load(data)\n    yaml.load(data, Loader=yaml.SafeLoader)\n    hashlib.md5(x)\n"
    m = scan_code([("app.py", py)])
    ids = [x.check_id for x in m]
    assert ids.count("gh.code.shell_injection") == 1
    assert ids.count("gh.code.dangerous_functions") == 1
    assert ids.count("gh.code.weak_cryptography") == 1
    assert all("SafeLoader" not in x.snippet for x in m)


def test_code_patterns_skip_tests_and_node_modules():
    m = scan_code([("node_modules/x/index.js", "eval(input)"), ("tests/test_x.py", "eval(input)")])
    assert m == []


# -------------------------------------------------------------------- tarball


def _tarball(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(f"owner-repo-abc123/{name}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_parse_tarball_extracts_text_and_skips_binary():
    data = _tarball(
        {
            "README.md": b"hello",
            "src/app.py": b"print(1)",
            "img.png": b"\x89PNG\x00\x00\x00",
            "bin": b"abc\x00def",
        }
    )
    files = parse_tarball(data)
    by = {f.path: f for f in files}
    assert by["README.md"].text == "hello" and by["src/app.py"].text == "print(1)"
    assert by["img.png"].text is None and by["bin"].text is None


# ------------------------------------------------------------------------- OSV


def test_osv_query_and_severity_mapping():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            body = json.loads(request.content)
            assert body["queries"][0] == {
                "package": {"ecosystem": "PyPI", "name": "django"},
                "version": "1.11.0",
            }
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-xxx"}]}, {}]})
        if request.url.path == "/v1/vulns/GHSA-xxx":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-xxx",
                    "summary": "SQL injection",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"ranges": [{"events": [{"fixed": "1.11.23"}]}]}],
                    "aliases": ["CVE-2019-1"],
                },
            )
        return httpx.Response(404)

    client = OsvClient(transport=httpx.MockTransport(handler))
    import asyncio

    deps, _ = extract_dependencies([("requirements.txt", "django==1.11.0\ncertifi==2023.7.22\n")])
    vulnerable = asyncio.run(client.find_vulnerabilities(deps))
    assert len(vulnerable) == 1 and vulnerable[0].dependency.name == "django"
    adv = vulnerable[0].advisories[0]
    assert adv.severity is Severity.HIGH and adv.fixed_versions == ["1.11.23"] and adv.id == "GHSA-xxx"


def test_severity_from_cvss_when_no_ghsa_label():
    assert (
        severity_from_advisory({"severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]})
        is Severity.CRITICAL
    )
    assert severity_from_advisory({"database_specific": {"cvss": {"score": 6.5}}}) is Severity.MEDIUM
    assert severity_from_advisory({}) is Severity.MEDIUM
    assert severity_from_advisory({"database_specific": {"severity": "MODERATE"}}) is Severity.MEDIUM


def test_osv_server_error_is_typed():
    client = OsvClient(transport=httpx.MockTransport(lambda r: httpx.Response(503, json={})))
    import asyncio

    from cyberguardian.github.manifests import Dependency
    from cyberguardian.github.osv import OsvError

    with pytest.raises(OsvError):
        asyncio.run(client.query_batch([Dependency("PyPI", "x", "1.0", "f")]))


# ------------------------------------------------------------------ GitHub API


async def test_github_client_refuses_redirects_to_foreign_hosts():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"location": "https://evil.example/repo.tgz"})
        return httpx.Response(200, content=b"x")

    client = GitHubClient(token=None)
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)
    with pytest.raises(GitHubError) as exc:
        await client.download_archive("o", "r", "main")
    assert exc.value.code == "unsafe_redirect"


async def test_github_client_follows_codeload_and_caps_size():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"location": "https://codeload.github.com/o/r/tar.gz/main"})
        return httpx.Response(200, content=b"DATA", headers={"content-length": "4"})

    client = GitHubClient()
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)
    assert await client.download_archive("o", "r", "main") == b"DATA"
    client.max_archive_bytes = 2
    with pytest.raises(GitHubError) as exc:
        await client.download_archive("o", "r", "main")
    assert exc.value.code == "archive_too_large"


def test_normalise_repo_accepts_urls_and_slashes():
    assert normalise_repo("https://github.com/Inamoka244/CyberGuardian") == "inamoka244/cyberguardian"
    assert normalise_repo("owner/repo.git/") == "owner/repo"
    with pytest.raises(GitHubScanError):
        normalise_repo("just-a-name")
    with pytest.raises(GitHubScanError):
        normalise_repo("https://gitlab.com/owner/repo")


# ------------------------------------------------------------------ orchestrator


class FakeGitHub(GitHubClient):
    def __init__(
        self,
        repo: dict[str, Any],
        branch: dict[str, Any],
        protection: dict[str, Any] | None,
        archive: bytes | None,
    ) -> None:
        super().__init__()
        self.repo = repo
        self.branch = branch
        self.protection = protection
        self.archive = archive
        self.blob_calls = 0

    async def get_repo(self, owner: str, repo: str) -> dict[str, Any]:
        return self.repo

    async def get_branch(self, owner: str, repo: str, branch: str) -> dict[str, Any]:
        return self.branch

    async def get_branch_protection(self, owner: str, repo: str, branch: str) -> dict[str, Any] | None:
        return self.protection

    async def download_archive(self, owner: str, repo: str, ref: str) -> bytes | None:
        return self.archive

    async def list_tree(self, owner: str, repo: str, ref: str) -> list[dict[str, Any]]:
        return [{"path": "requirements.txt", "size": 20, "sha": "s1"}]

    async def get_blob(self, owner: str, repo: str, sha: str) -> bytes:
        self.blob_calls += 1
        return b"requests==2.19.0\n"


def _archive(files: dict[str, bytes]) -> bytes:
    return _tarball(files)


async def test_audit_of_unprotected_repo_without_token():
    archive = _archive(
        {
            "README.md": b"# hi",
            "requirements.txt": b"requests==2.19.0\n",
            "app.py": b"import subprocess\nsubprocess.run(cmd, shell=True)\n",
        }
    )
    client = FakeGitHub(
        {
            "default_branch": "main",
            "security_and_analysis": None,
            "pushed_at": "2025-01-01T00:00:00Z",
        },
        {"name": "main", "protected": False, "commit_sha": "abc"},
        None,
        archive,
    )
    results = await GitHubScanner(client, osv=None).scan("owner/repo")
    by = {r.check_id: r for r in results}
    assert [r.check_id for r in results] == [c.id for c in checks_for_scanner("github")]
    assert (
        by["gh.branch_protection.required_reviews"].status is CheckStatus.FAIL
        and by["gh.branch_protection.required_reviews"].severity is Severity.HIGH
    )
    assert by["gh.branch_protection.status_checks"].status is CheckStatus.FAIL
    assert by["gh.repo.security_policy"].status is CheckStatus.WARNING
    assert by["gh.repo.secret_scanning"].status is CheckStatus.UNKNOWN
    assert by["gh.dependencies.vulnerabilities"].status is CheckStatus.UNKNOWN  # OSV disabled
    assert (
        by["gh.code.shell_injection"].status is CheckStatus.WARNING
        and by["gh.code.shell_injection"].confidence is Confidence.MEDIUM
    )
    assert by["gh.actions.unsafe_checkout"].status is CheckStatus.PASS
    assert score_results(results).score < 65


async def test_audit_of_hardened_repo_scores_high():
    files = {
        "SECURITY.md": b"# Security",
        ".github/dependabot.yml": b"version: 2\nupdates: []\n",
        ".github/CODEOWNERS": b"* @owner",
        ".github/workflows/ci.yml": b"on: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803\n",
        "package-lock.json": json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.21"}}}).encode(),
        "src/index.js": b"console.log('ok')\n",
    }
    protection = {
        "required_approving_review_count": 2,
        "require_code_owner_reviews": True,
        "required_status_checks": True,
        "strict_status_checks": True,
        "enforce_admins": True,
        "allow_force_pushes": False,
    }
    client = FakeGitHub(
        {
            "default_branch": "main",
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
        },
        {"name": "main", "protected": True, "commit_sha": "abc"},
        protection,
        _archive(files),
    )

    class NoVulns(OsvClient):
        async def find_vulnerabilities(self, deps, **kw):
            return []

    results = await GitHubScanner(client, NoVulns()).scan("owner/repo")
    summary = score_results(results)
    failing = [r.check_id for r in results if r.status is CheckStatus.FAIL]
    assert failing == []
    assert summary.score >= 95, [(r.check_id, r.status) for r in results if r.status is not CheckStatus.PASS]


async def test_audit_with_vulnerable_dependency_sets_worst_severity():
    files = {
        "requirements.txt": b"requests==2.19.0\n",
        "SECURITY.md": b"x",
        ".github/dependabot.yml": b"version: 2",
        ".github/CODEOWNERS": b"* @o",
    }
    client = FakeGitHub(
        {
            "default_branch": "main",
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
        },
        {"name": "main", "protected": True},
        {
            "required_approving_review_count": 1,
            "required_status_checks": True,
            "enforce_admins": True,
            "allow_force_pushes": False,
        },
        _archive(files),
    )

    class OneVuln(OsvClient):
        async def find_vulnerabilities(self, deps, **kw):
            from cyberguardian.github.manifests import Dependency
            from cyberguardian.github.osv import Advisory, VulnerableDependency

            return [
                VulnerableDependency(
                    Dependency("PyPI", "requests", "2.19.0", "requirements.txt"),
                    [
                        Advisory(
                            "GHSA-1",
                            "bad",
                            Severity.CRITICAL,
                            ["2.20.0"],
                            "https://osv.dev/vulnerability/GHSA-1",
                        )
                    ],
                )
            ]

    results = await GitHubScanner(client, OneVuln()).scan("owner/repo")
    r = next(r for r in results if r.check_id == "gh.dependencies.vulnerabilities")
    assert r.status is CheckStatus.FAIL and r.severity is Severity.CRITICAL
    assert r.evidence["vulnerable"][0]["advisories"][0]["id"] == "GHSA-1"


async def test_audit_with_secrets_and_unsafe_workflow():
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    files = {
        "src/config.py": f'AWS_KEY = "{aws}"\n'.encode(),
        ".github/workflows/x.yml": b"on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.ref }}\n      - run: npm test\n",
    }
    client = FakeGitHub(
        {"default_branch": "main", "security_and_analysis": None},
        {"name": "main", "protected": True, "protection": {}},
        None,
        _archive(files),
    )
    results = {r.check_id: r for r in await GitHubScanner(client).scan("owner/repo")}
    assert (
        results["gh.secrets.exposed"].status is CheckStatus.FAIL
        and results["gh.secrets.exposed"].severity is Severity.CRITICAL
    )
    assert aws not in json.dumps(results["gh.secrets.exposed"].model_dump(mode="json"))
    assert (
        results["gh.actions.unsafe_checkout"].status is CheckStatus.FAIL
        and results["gh.actions.unsafe_checkout"].severity is Severity.CRITICAL
    )


async def test_audit_surfaces_github_errors_as_scan_errors():
    client = FakeGitHub({}, {"name": "main", "protected": False}, None, None)

    async def boom(owner, repo):
        raise GitHubError("rate_limited", "rate limit exhausted", 403)

    client.get_repo = boom  # type: ignore[method-assign]
    with pytest.raises(GitHubScanError) as exc:
        await GitHubScanner(client).scan("owner/repo")
    assert exc.value.code == "rate_limited"


async def test_large_repo_falls_back_to_blobs():
    client = FakeGitHub(
        {"default_branch": "main", "security_and_analysis": None},
        {"name": "main", "protected": False, "commit_sha": "abc"},
        None,
        None,
    )
    results = await GitHubScanner(client).scan("owner/repo")
    assert client.blob_calls == 1
    assert {r.check_id for r in results} == {c.id for c in checks_for_scanner("github")}


# --------------------------------------------------------------------- live


@pytest.mark.network
async def test_live_osv_lookup_finds_old_django():
    deps, _ = extract_dependencies([("requirements.txt", "django==1.11.0\n")])
    vulnerable = await OsvClient().find_vulnerabilities(deps)
    assert vulnerable and vulnerable[0].advisories
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    worst = max(rank[a.severity.value] for a in vulnerable[0].advisories)
    assert worst >= rank["high"], worst


@pytest.mark.network
async def test_live_audit_of_small_public_repo_without_token():
    try:
        results = await GitHubScanner(GitHubClient(), OsvClient()).scan("octocat/Hello-World")
    except GitHubScanError as exc:
        if exc.code == "rate_limited":
            pytest.skip("unauthenticated GitHub API rate limit exhausted")
        raise
    by = {r.check_id: r for r in results}
    assert by["gh.dependencies.manifests"].status is CheckStatus.WARNING  # no manifests in that repo
    assert by["gh.branch_protection.required_reviews"].status is CheckStatus.FAIL
    assert by["gh.secrets.exposed"].status is CheckStatus.PASS


# ----------------------------------------------------------------------- CVSS


def test_cvss_base_score_matches_published_values():
    from cyberguardian.github.cvss import score_from_vector

    assert score_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert score_from_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 8.8
    assert score_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N") == 7.2
    assert score_from_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N") == 7.1  # v3.0 rounding
    assert score_from_vector("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N") == 0.0
    assert score_from_vector("not a vector") is None
    assert score_from_vector("CVSS:3.1/AV:N/AC:L") is None  # incomplete


def test_pipfile_lock_parser_builds_complete_dependencies():
    text = json.dumps({"default": {"requests": {"version": "==2.31.0"}, "broken": {"hash": "x"}}})
    deps, parsed = extract_dependencies([("Pipfile.lock", text)])
    assert parsed == ["Pipfile.lock"]
    assert [(d.ecosystem, d.name, d.version, d.source) for d in deps] == [
        ("PyPI", "requests", "==2.31.0", "Pipfile.lock")
    ]
