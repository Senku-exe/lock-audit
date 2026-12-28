"""Unit tests for lock-audit."""

from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

from lock_audit.cli import main
from lock_audit.scanner import diff_manifests, scan_path, to_sarif


class TestLockAudit(unittest.TestCase):
    def test_clean_pinned_hashed_requirements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = pathlib.Path(tmp) / "requirements.txt"
            req.write_text(
                "requests==2.32.3 --hash=sha256:abcdef\n"
                "click==8.1.7 --hash=sha256:123456\n",
                encoding="utf-8",
            )
            report = scan_path(tmp, require_hashes=True)
            self.assertEqual(report["errors"], 0)
            self.assertEqual(report["warnings"], 0)

    def test_detects_typosquat_unpinned_http_and_missing_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "requirements.txt").write_text(
                "--extra-index-url http://evil.example/simple\n"
                "requets>=2.0\n"
                "git+https://github.com/org/repo.git@main\n",
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"lodsh": "*", "axios": "http://bad/a.tgz"}}),
                encoding="utf-8",
            )
            report = scan_path(root, require_hashes=True)
            rules = {f["rule_id"] for f in report["findings"]}
            self.assertIn("SUP-001", rules)
            self.assertIn("SUP-002", rules)
            self.assertIn("SUP-003", rules)
            self.assertIn("SUP-004", rules)
            self.assertIn("SUP-005", rules)
            self.assertIn("SUP-006", rules)

            sarif = to_sarif(report)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 6)

    def test_diff_manifests_and_cli_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.txt"
            new = pathlib.Path(tmp) / "new.txt"
            old.write_text("requests==2.31.0\nflask==3.0.0\n", encoding="utf-8")
            new.write_text("requests==2.32.3\nclick==8.1.7\n", encoding="utf-8")
            delta = diff_manifests(old, new)
            self.assertEqual(delta["added"], {"click": "==8.1.7"})
            self.assertEqual(delta["removed"], {"flask": "==3.0.0"})
            self.assertEqual(delta["changed"], {"requests": {"from": "==2.31.0", "to": "==2.32.3"}})

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["diff", str(old), str(new), "--format", "json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["added"]["click"], "==8.1.7")


if __name__ == "__main__":
    unittest.main()
