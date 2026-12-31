# Development

## Prerequisites and setup

Follow the development setup in [installation.md](installation.md#development-setup-recommended-first-run).
The Python workspace is managed by uv; run tools with `uv run <tool>` or `make <target>`.

```
make help          list tasks
make dev           API (demo mode) + web app
make check         lint + typecheck + python tests + web unit tests (what CI runs)
make test-e2e      Playwright end-to-end suite (builds the web app first)
```

## Conventions

| Area | Rule |
|---|---|
| Python | 3.12+, full type annotations, `mypy --strict` clean, ruff lint and format clean, bandit clean at medium+. |
| Web | TypeScript strict, ESLint (`core-web-vitals`, TypeScript rules) clean, Tailwind 4 tokens from `globals.css`, Radix primitives for dialogs/tabs/tooltips. |
| Server/browser boundary | Anything that needs the API token imports `@/lib/api` (server-only). Browser components use `@/lib/api-client` (`proxySend` / `proxyGet`). Never import `@/lib/api` from a client component. |
| Contracts | Pydantic models with `extra="forbid"`; update `apps/web/src/lib/types.ts` when an API schema changes. |
| Errors | Domain errors are typed exceptions (`ScanError`, `GitHubScanError`, `BlockedTargetError`, `AgentError`); the API maps them to HTTP codes. |
| Logging | Structured logs via `logging.getLogger("cyberguardian.…")`; never log bodies, tokens or headers. |
| Commits | Conventional Commits (`feat:`, `fix:`, `docs:`, `ci:`, …). |

## Adding a check

See [scanner-architecture.md](scanner-architecture.md#adding-a-check). Summary: register a
`CheckRef`, produce a `CheckResult` through `verdict()`, regenerate the catalogue, add a unit test
with a fixed payload.

## Adding a remediation action

1. Define an `ActionSpec` in `packages/core/src/cyberguardian/remediation/actions.py` with fixed
   `snapshot_ps`, `apply_ps`, `verify_ps`, `rollback_ps`, an `interpret_*` function, desired-state
   predicate, risk, permissions and the verifying check id.
2. Register it in `ACTIONS`; never widen `DENIED_ACTION_IDS` away from controls that reduce security.
3. Add policy tests in `tests/security/test_remediation_policy.py`: denied without opt-in, denied
  above max risk, preview hash changes when the snapshot changes, approval cannot be reused.
4. The web app, API and agent pick the action up automatically through `ACTIONS`.

## Quality gates (all enforced in CI)

| Gate | Command |
|---|---|
| Python lint + format | `uv run ruff check . && uv run ruff format --check .` |
| Python types | `uv run mypy packages apps` |
| Python security lint | `uv run bandit -q -r packages apps -ll -ii` |
| Python tests | `uv run pytest -q` (PostgreSQL tests need `CYBERGUARDIAN_TEST_POSTGRES_DSN`) |
| Web lint / types | `cd apps/web && npm run lint && npm run typecheck` |
| Web unit tests | `cd apps/web && npm test` |
| Web build + e2e | `cd apps/web && npm run build && npm run test:e2e` |
| Dependency audit | `make security` |

## Generated documentation

| Document | Generator |
|---|---|
| `docs/check-catalog.md` | `python scripts/gen_check_catalog.py` |
| `docs/api-reference.md` | `python scripts/gen_api_reference.py` |

Run both after changing checks or routes and commit the result.

## Release process

1. Update the version in every file listed in `scripts/check_release.py` and add an entry to
   `CHANGELOG.md`.
2. Tag `vX.Y.Z` and push the tag. The release workflow validates that every version matches the
   tag, runs the tests and uploads the built distributions.
3. Docker images are built by CI on every push to `main`; publishing to a registry is left to the
   maintainer.

## Project layout

See [architecture.md](architecture.md#repository-layout).
