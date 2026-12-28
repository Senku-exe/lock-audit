# Contributing to `lock-audit`

Offline supply-chain and lockfile security auditor for Python requirements, pyproject.toml, package.json, and lockfile diffs.

This project follows the [Senku.exe Contributing Guidelines](https://github.com/Senku-exe/.github/blob/main/CONTRIBUTING.md).

## Local Setup & Verification

```bash
git clone https://github.com/Senku-exe/lock-audit.git
cd lock-audit
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Standards

- Keep runtime dependencies at zero (`dependencies = []`).
- Preserve deterministic outputs and clear CLI exit codes.
- Add unit tests for every bug fix or feature.
- Never commit secrets, tokens, or `.env` values.
