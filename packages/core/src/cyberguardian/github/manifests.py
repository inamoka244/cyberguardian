"""Extract exact dependency (ecosystem, name, version) tuples from lockfiles and manifests."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

PEP621_DEPS = ("dependencies", "dev-dependencies", "optional-dependencies")


@dataclass(frozen=True)
class Dependency:
    ecosystem: str  # OSV ecosystem name
    name: str
    version: str
    source: str


def _clean(version: str) -> str | None:
    version = version.strip().lstrip("=v^~ ")
    if not version or any(c in version for c in "*<>=!~ "):
        return None
    return version


def _from_requirements(text: str, source: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "file:")):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue
        pinned = None
        for spec in req.specifier:
            if spec.operator in ("==", "===") and "*" not in spec.version:
                pinned = spec.version
        if pinned:
            deps.append(Dependency("PyPI", req.name, pinned, source))
    return deps


def _toml_deps(text: str, source: str) -> list[Dependency]:
    data = tomllib.loads(text)
    deps: list[Dependency] = []
    project = data.get("project") or {}
    groups: list[Any] = [project.get(g) for g in PEP621_DEPS]
    for group in groups:
        if not group:
            continue
        for item in group if isinstance(group, list) else group.values():
            for spec in item if isinstance(item, list) else [item]:
                try:
                    req = Requirement(spec)
                except InvalidRequirement:
                    continue
                pinned = next(
                    (s.version for s in req.specifier if s.operator == "==" and "*" not in s.version),
                    None,
                )
                if pinned:
                    deps.append(Dependency("PyPI", req.name, pinned, source))
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for name, spec in (poetry.get("dependencies") or {}).items():
        if isinstance(spec, str):
            version = _clean(spec)
            if version:
                deps.append(Dependency("PyPI", name, version, source))
    return deps


def _lock_toml(text: str, source: str) -> list[Dependency]:
    data = tomllib.loads(text)
    deps = []
    for pkg in data.get("package", []):
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
            deps.append(Dependency("PyPI", pkg["name"], pkg["version"], source))
    return deps


def _from_package_lock(text: str, source: str) -> list[Dependency]:
    data = json.loads(text)
    deps = []
    for key, pkg in (data.get("packages") or {}).items():
        if not key or not isinstance(pkg, dict) or not pkg.get("version"):
            continue
        name = key.split("node_modules/", 1)[1] if "node_modules/" in key else key.rsplit("node_modules/", 1)[-1]
        if name:
            deps.append(Dependency("npm", name, pkg["version"], source))
    if not deps:
        for name, pkg in (data.get("dependencies") or {}).items():
            if isinstance(pkg, dict) and pkg.get("version"):
                deps.append(Dependency("npm", name, pkg["version"], source))
    return deps


def _from_yarn_lock(text: str, source: str) -> list[Dependency]:
    deps = []
    for m in re.finditer(r'^"?((?:@@)?[^",\s]+(?:", "[^"]+)*?)@npm:?([^\s",]+)', text, re.M):
        names = [n.strip('"') for n in re.split(r'", "', m.group(1))]
        for name in names:
            deps.append(Dependency("npm", name, m.group(2), source))
    return deps


def _from_pnpm_lock(text: str, source: str) -> list[Dependency]:
    deps = []
    for m in re.finditer(r"^  '?((?:@[^/]+/)?[^@'\s]+)@([^\s'(]+)", text, re.M):
        deps.append(Dependency("npm", m.group(1), m.group(2), source))
    return deps


def _from_gemfile_lock(text: str, source: str) -> list[Dependency]:
    deps = []
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = not in_specs
            continue
        m = re.match(r"^    ([a-zA-Z0-9_\-\.]+) \(([^)]+)\)", line)
        if in_specs and m:
            deps.append(Dependency("RubyGems", m.group(1), m.group(2), source))
    return deps


def _from_cargo_lock(text: str, source: str) -> list[Dependency]:
    deps = []
    for m in re.finditer(r'\[\[package\]\]\s*\n\s*name\s*=\s*"([^"]+)"\s*\n\s*version\s*=\s*"([^"]+)"', text):
        deps.append(Dependency("crates.io", m.group(1), m.group(2), source))
    return deps


def _from_composer_lock(text: str, source: str) -> list[Dependency]:
    data = json.loads(text)
    deps = []
    for pkg in data.get("packages", []) + data.get("packages-dev", []):
        if pkg.get("name") and pkg.get("version"):
            deps.append(Dependency("Packagist", pkg["name"], pkg["version"], source))
    return deps


def _from_go_mod(text: str, source: str) -> list[Dependency]:
    deps = []
    for m in re.finditer(r"^\s*([\w./\-]+)\s+v(\d+\.\d+\.\d+(?:-\w+)?)\s*$", text, re.M):
        deps.append(Dependency("Go", m.group(1), m.group(2), source))
    return deps


PARSERS: dict[str, Any] = {
    "requirements.txt": _from_requirements,
    "requirements-dev.txt": _from_requirements,
    "requirements/prod.txt": _from_requirements,
    "pyproject.toml": _toml_deps,
    "poetry.lock": _lock_toml,
    "uv.lock": _lock_toml,
    "Pipfile.lock": lambda text, source: [
        Dependency("PyPI", n, (v or {}).get("version", ""), "Pipfile.lock")
        for n, v in (json.loads(text) if text.strip().startswith("{") else {}).get("default", {}).items()
        if isinstance(v, dict) and v.get("version")
    ],
    "package-lock.json": _from_package_lock,
    "npm-shrinkwrap.json": _from_package_lock,
    "yarn.lock": _from_yarn_lock,
    "pnpm-lock.yaml": _from_pnpm_lock,
    "Gemfile.lock": _from_gemfile_lock,
    "Cargo.lock": _from_cargo_lock,
    "composer.lock": _from_composer_lock,
    "go.mod": _from_go_mod,
}

LOCKFILES = {
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Gemfile.lock",
    "Cargo.lock",
    "composer.lock",
    "go.sum",
}
MANIFESTS = {
    "pyproject.toml",
    "requirements.txt",
    "package.json",
    "Gemfile",
    "Cargo.toml",
    "composer.json",
    "go.mod",
    "Pipfile",
}


def extract_dependencies(files: list[tuple[str, str | None]]) -> tuple[list[Dependency], list[str]]:
    """Return (dependencies, parsed_files) for every recognised lockfile/manifest in *files*."""
    deps: list[Dependency] = []
    parsed: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for path, text in files:
        if text is None:
            continue
        parser = PARSERS.get(path) or PARSERS.get(path.rsplit("/", 1)[-1])
        if parser is None:
            continue
        try:
            found = parser(text, path)
        except Exception:  # nosec B112 - reviewed
            continue
        parsed.append(path)
        for d in found:
            if d.name and d.version and (d.ecosystem, d.name.lower(), d.version) not in seen:
                seen.add((d.ecosystem, d.name.lower(), d.version))
                deps.append(d)
    return deps, parsed


__all__ = ["LOCKFILES", "MANIFESTS", "Dependency", "extract_dependencies"]
