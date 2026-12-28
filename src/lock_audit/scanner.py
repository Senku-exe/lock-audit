"""Core scanning, typosquat detection, and lockfile diffing logic."""

from __future__ import annotations

import json
import pathlib
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any

from . import __version__

TOP_PYPI: tuple[str, ...] = (
    "requests", "numpy", "pandas", "scipy", "flask", "django", "fastapi", "uvicorn",
    "pydantic", "pytest", "setuptools", "wheel", "packaging", "cryptography", "urllib3",
    "certifi", "charset-normalizer", "idna", "click", "pyyaml", "jinja2", "sqlalchemy",
    "boto3", "botocore", "httpx", "aiohttp", "beautifulsoup4", "lxml", "pillow", "matplotlib",
    "scikit-learn", "torch", "tensorflow", "transformers", "openai", "anthropic", "typer",
    "rich", "black", "ruff", "mypy", "flake8", "psutil", "paramiko", "pyjwt", "redis",
    "celery", "gunicorn", "starlette", "tornado", "attrs", "jsonschema", "tqdm", "colorama",
)

TOP_NPM: tuple[str, ...] = (
    "react", "react-dom", "next", "typescript", "vite", "eslint", "prettier", "lodash",
    "axios", "express", "webpack", "rollup", "esbuild", "tailwindcss", "postcss", "jest",
    "vitest", "mocha", "chai", "dotenv", "chalk", "commander", "yargs", "zod", "rxjs",
    "moment", "dayjs", "uuid", "semver", "jsonwebtoken", "bcrypt", "mongoose", "prisma",
    "graphql", "socket.io", "redis", "nodemon", "ts-node", "tsx", "zustand",
)

_REQ_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(==|===|>=|<=|~=|!=|>|<)?\s*([^\s;#]+)?")
_SHA_COMMIT_RE = re.compile(r"@[0-9a-f]{40}\b")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    package: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _find_typosquat(name: str, popular: tuple[str, ...]) -> str | None:
    norm = _normalize(name)
    if len(norm) < 4:
        return None
    norm_popular = {_normalize(p): p for p in popular}
    if norm in norm_popular:
        return None
    for npop, orig in norm_popular.items():
        if abs(len(norm) - len(npop)) > 1:
            continue
        if _levenshtein(norm, npop) == 1:
            return orig
    return None


def parse_requirements(path: pathlib.Path) -> dict[str, str]:
    pkgs: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_PIN_RE.match(line)
        if m:
            name = _normalize(m.group(1))
            op = m.group(2) or ""
            ver = m.group(3) or "unpinned"
            pkgs[name] = f"{op}{ver}" if op else ver
    return pkgs


def parse_package_json(path: pathlib.Path) -> dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    pkgs: dict[str, str] = {}
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, ver in (data.get(section) or {}).items():
            pkgs[str(name)] = str(ver)
    return pkgs


def _scan_requirements(root: pathlib.Path, path: pathlib.Path, require_hashes: bool) -> list[Finding]:
    rel = path.relative_to(root).as_posix()
    findings: list[Finding] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    buf = ""
    start_line = 1
    logical: list[tuple[int, str]] = []
    for idx, raw in enumerate(lines, 1):
        stripped = raw.rstrip()
        if not buf:
            start_line = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical.append((start_line, buf.strip()))
            buf = ""
    if buf.strip():
        logical.append((start_line, buf.strip()))

    for lineno, full in logical:
        no_comment = full.split("#", 1)[0].strip()
        if not no_comment:
            continue
        if "--extra-index-url" in no_comment:
            findings.append(Finding("SUP-001", "warning", rel, lineno, "index", "Uses --extra-index-url (dependency confusion risk)"))
        if "http://" in no_comment:
            findings.append(Finding("SUP-002", "error", rel, lineno, "url", "Insecure plaintext http:// dependency or index URL"))
        if no_comment.startswith("-"):
            continue
        if no_comment.startswith(("git+", "hg+", "svn+", "bzr+")):
            if not _SHA_COMMIT_RE.search(no_comment):
                findings.append(Finding("SUP-003", "warning", rel, lineno, no_comment[:40], "VCS dependency not pinned to a 40-char commit SHA"))
            continue
        m = _REQ_PIN_RE.match(no_comment)
        if not m:
            continue
        pkg = m.group(1)
        op = m.group(2)
        if op not in {"==", "==="}:
            findings.append(Finding("SUP-004", "warning", rel, lineno, pkg, f"Dependency '{pkg}' is not strictly pinned with =="))
        if require_hashes and "--hash=sha256:" not in no_comment:
            findings.append(Finding("SUP-005", "error", rel, lineno, pkg, f"Dependency '{pkg}' missing --hash=sha256 integrity pin"))
        typo = _find_typosquat(pkg, TOP_PYPI)
        if typo:
            findings.append(Finding("SUP-006", "warning", rel, lineno, pkg, f"Potential typosquat '{pkg}' (1 edit from '{typo}')"))
    return findings


def _scan_pyproject(root: pathlib.Path, path: pathlib.Path) -> list[Finding]:
    rel = path.relative_to(root).as_posix()
    findings: list[Finding] = []
    deps: list[str] = []
    if sys.version_info >= (3, 11):
        import tomllib

        data = tomllib.loads(path.read_text(encoding="utf-8"))
        proj = data.get("project", {})
        deps = [str(d) for d in proj.get("dependencies", [])]
    for dep in deps:
        if "http://" in dep:
            findings.append(Finding("SUP-002", "error", rel, 1, dep[:40], "Insecure http:// dependency reference"))
        m = _REQ_PIN_RE.match(dep.strip())
        if m:
            pkg = m.group(1)
            typo = _find_typosquat(pkg, TOP_PYPI)
            if typo:
                findings.append(Finding("SUP-006", "warning", rel, 1, pkg, f"Potential typosquat '{pkg}' (1 edit from '{typo}')"))
    return findings


def _scan_package_json(root: pathlib.Path, path: pathlib.Path) -> list[Finding]:
    rel = path.relative_to(root).as_posix()
    findings: list[Finding] = []
    pkgs = parse_package_json(path)
    for name, ver in sorted(pkgs.items()):
        vlow = ver.strip().lower()
        if vlow in {"*", "latest", "x", ""}:
            findings.append(Finding("SUP-004", "error", rel, 1, name, f"Wildcard/unpinned npm version '{ver}' for '{name}'"))
        if vlow.startswith(("http://", "git://")):
            findings.append(Finding("SUP-002", "error", rel, 1, name, f"Insecure protocol in npm dependency '{name}': {ver}"))
        typo = _find_typosquat(name, TOP_NPM)
        if typo:
            findings.append(Finding("SUP-006", "warning", rel, 1, name, f"Potential typosquat '{name}' (1 edit from '{typo}')"))
    return findings


def scan_path(path: str | pathlib.Path, require_hashes: bool = False) -> dict[str, Any]:
    target = pathlib.Path(path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {target}")
    root = target if target.is_dir() else target.parent
    candidates = [target] if target.is_file() else sorted(
        p for p in target.rglob("*")
        if p.is_file() and not any(part in {".git", "node_modules", ".venv", "venv", "dist", "build"} for part in p.relative_to(root).parts)
    )
    findings: list[Finding] = []
    manifests: list[str] = []
    for p in candidates:
        name = p.name.lower()
        if re.match(r"^requirements.*\.txt$", name):
            manifests.append(p.relative_to(root).as_posix())
            findings.extend(_scan_requirements(root, p, require_hashes))
        elif name == "pyproject.toml":
            manifests.append(p.relative_to(root).as_posix())
            findings.extend(_scan_pyproject(root, p))
        elif name == "package.json":
            manifests.append(p.relative_to(root).as_posix())
            findings.extend(_scan_package_json(root, p))
    findings.sort(key=lambda f: (0 if f.severity == "error" else 1, f.path, f.line, f.rule_id))
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    return {
        "target": str(target),
        "manifests_scanned": manifests,
        "errors": errors,
        "warnings": warnings,
        "findings": [f.to_dict() for f in findings],
    }


def diff_manifests(old_path: str | pathlib.Path, new_path: str | pathlib.Path) -> dict[str, Any]:
    old_p, new_p = pathlib.Path(old_path), pathlib.Path(new_path)
    parser = parse_package_json if old_p.name.lower().endswith(".json") else parse_requirements
    old_pkgs = parser(old_p)
    new_pkgs = parser(new_p)
    added = {k: new_pkgs[k] for k in sorted(new_pkgs.keys() - old_pkgs.keys())}
    removed = {k: old_pkgs[k] for k in sorted(old_pkgs.keys() - new_pkgs.keys())}
    changed = {
        k: {"from": old_pkgs[k], "to": new_pkgs[k]}
        for k in sorted(old_pkgs.keys() & new_pkgs.keys())
        if old_pkgs[k] != new_pkgs[k]
    }
    return {"old": str(old_p), "new": str(new_p), "added": added, "removed": removed, "changed": changed}


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lock-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/Senku-exe/lock-audit",
                    }
                },
                "results": [
                    {
                        "ruleId": item["rule_id"],
                        "level": "error" if item["severity"] == "error" else "warning",
                        "message": {"text": item["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": item["path"]},
                                    "region": {"startLine": max(1, int(item["line"]))},
                                }
                            }
                        ],
                    }
                    for item in report["findings"]
                ],
            }
        ],
    }
