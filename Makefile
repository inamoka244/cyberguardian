# CyberGuardian developer tasks. Python tooling runs through uv; the web app through npm.
SHELL := /bin/bash
.PHONY: help install dev dev-api dev-web test test-web test-e2e lint typecheck security build-images check

help:
	@echo "install        Install Python workspace and web dependencies"
	@echo "dev            Run API (demo mode, :8787) and web (:3000) together"
	@echo "dev-api        Run the API only, with a labelled demo workspace"
	@echo "dev-web        Run the web app only (expects the API on :8787)"
	@echo "test           Run every Python test (PostgreSQL tests run when a DSN is set)"
	@echo "test-web       Run frontend unit tests"
	@echo "test-e2e       Run Playwright end-to-end tests (builds the web app first)"
	@echo "lint           ruff check + format check, mypy (strict), bandit, eslint"
	@echo "typecheck      TypeScript type check for the web app"
	@echo "security       pip-audit and npm audit"
	@echo "build-images   Build the API and web container images"
	@echo "check          lint + typecheck + test + test-web (what CI runs)"

install:
	uv sync --frozen --all-packages
	cd apps/web && npm ci

dev:
	@$(MAKE) -s dev-api & $(MAKE) -s dev-web & wait

dev-api:
	CYBERGUARDIAN_DEMO_MODE=true uv run cyberguardian-api

dev-web:
	cd apps/web && npm run dev

test:
	uv run pytest -q

test-web:
	cd apps/web && npm test

test-e2e:
	cd apps/web && npm run build && npx playwright install chromium && npm run test:e2e

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy packages apps
	uv run bandit -q -r packages apps -ll -ii
	cd apps/web && npm run lint

typecheck:
	cd apps/web && npm run typecheck

security:
	uv export --frozen --all-packages --no-dev --no-emit-project --no-emit-workspace --format requirements-txt -o /tmp/cg-requirements.txt
	uv run pip-audit -r /tmp/cg-requirements.txt --no-deps --disable-pip
	cd apps/web && npm audit --audit-level=high

build-images:
	docker build -f deploy/Dockerfile.api -t cyberguardian-api:local .
	docker build -f deploy/Dockerfile.web -t cyberguardian-web:local .

check: lint typecheck test test-web
