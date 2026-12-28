# lock-audit

[![CI](https://github.com/Senku-exe/lock-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Senku-exe/lock-audit/actions/workflows/ci.yml)
[![Security](https://github.com/Senku-exe/lock-audit/actions/workflows/security.yml/badge.svg)](https://github.com/Senku-exe/lock-audit/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=flat-square)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-34d399?style=flat-square)](pyproject.toml)

**Offline supply-chain and lockfile security auditor** for `requirements*.txt`, `pyproject.toml`, and `package.json`, with deterministic manifest diffing and SARIF 2.1.0 output. Zero runtime dependencies.

## Install

```bash
pip install git+https://github.com/Senku-exe/lock-audit.git
```

## Usage

```bash
lock-audit scan .
lock-audit scan . --require-hashes --strict --format sarif
lock-audit diff requirements.old.txt requirements.new.txt --format markdown
```

## Rules

| Rule | Severity | Check |
| :--- | :---: | :--- |
| `SUP-001` | warning | `--extra-index-url` dependency confusion risk |
| `SUP-002` | error | Insecure `http://` or `git://` protocol URL |
| `SUP-003` | warning | VCS dependency missing 40-char commit SHA pin |
| `SUP-004` | warning/error | Unpinned specifier or wildcard npm range |
| `SUP-005` | error | Missing `--hash=sha256:` (with `--require-hashes`) |
| `SUP-006` | warning | Levenshtein edit-distance=1 typosquat risk |

## GitHub Action

```yaml
- uses: Senku-exe/lock-audit@v0.1.0
  with:
    path: .
    format: sarif
    require-hashes: "true"
```
