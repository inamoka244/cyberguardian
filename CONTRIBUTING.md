# Contributing to CyberGuardian

Thank you for helping make security tooling accessible. This document explains how to set up a
development environment, the standards every change must meet and how to submit it.

## Getting started

1. Fork and clone the repository, then follow the
   [development setup](docs/installation.md#development-setup-recommended-first-run).
2. Run `make check` once to confirm everything passes before you change anything.
3. Pick an issue labelled `good first issue` or `help wanted`, or open one to discuss a larger idea
   before writing code.

## Ground rules

- **Evidence over invention.** Never add simulated findings, scores or statistics. Demo data must
  be labelled `demo=true` and never mixed with real results.
- **AI never acts.** The assistant reads findings and explains them. Do not add code paths that let
  model output become a command, a score, a finding or a setting.
- **Remediation is allow-listed.** New automated actions need fixed scripts, snapshot/verify/rollback,
  a policy test and a clear justification. Never add an action that weakens a security control.
- **One HTTP client.** Outbound requests go through `SafeHttpClient`; never call `httpx` or
  `urllib` directly for user-supplied targets.
- **Secrets stay on the server.** The browser talks to the same-origin proxy; client components
  import `@/lib/api-client`, never `@/lib/api`.
- **No secrets in the repository.** Use `.env.example` for templates. Real tokens, even test ones,
  are rejected by gitleaks in CI.
- **Be honest about verification.** Say "tested with a mocked runner", not "works on Windows". Mock
  results are not proof of live behaviour.

## Development workflow

1. Create a branch (`feat/…`, `fix/…`, `docs/…`).
2. Make the change with tests. Bug fixes need a regression test that fails without the fix.
3. Keep the quality gates green: `make check` (ruff, strict mypy, bandit, pytest, eslint, typecheck,
   vitest) and, for UI changes, `npm run test:e2e` in `apps/web`.
4. Update documentation when behaviour changes. If you add or change a check or an endpoint,
   regenerate `docs/check-catalog.md` and `docs/api-reference.md`.
5. Open a pull request describing **what** changed, **why**, and **how you verified it** — including
   what you could not verify.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org): `feat:`, `fix:`, `docs:`,
`ci:`, `refactor:`, `test:`, `chore:`. Keep the subject under 72 characters and explain the
motivation in the body.

## Pull request checks

CI runs on every pull request: frontend lint/typecheck/unit/build and Playwright, backend ruff/
mypy/bandit/pytest with PostgreSQL, secret scanning, dependency audits and CodeQL. A maintainer
will review within a few days. By contributing you agree that your contributions are licensed under
the Apache-2.0 licence.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open public issues for vulnerabilities.

## Testing on real hardware

The Windows agent and live AI providers are the areas with the least real-world verification. If you
can run `cyberguardian-agent doctor`, pair a device, run an audit or try an Ollama model, please
open an issue with the command, version, operating system and raw output.
