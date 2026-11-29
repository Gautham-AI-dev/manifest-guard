#!/usr/bin/env python3
"""Zero-dependency self-verification test suite for ManifestGuard v1.1.0."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "audit_project.py"


class TestManifestGuard(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_clean_repo_passes_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            (root / "tasks.json").write_text(
                json.dumps({"tasks": [{"id": "T1", "status": "done", "done": [{"type": "files", "paths": ["app.py"]}]}]}),
                encoding="utf-8",
            )
            res = self._run(str(root), "--json", "--strict")
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            data = json.loads(res.stdout)
            self.assertEqual(data["status"], "PASS")
            self.assertEqual(data["summary"]["ast_stubs"], 0)
            self.assertEqual(data["summary"]["manifest_drift_count"], 0)

    def test_single_dict_done_rule_supported_without_crash(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            (root / "tasks.json").write_text(
                json.dumps({"tasks": [{"id": "T1", "status": "done", "done": {"type": "files", "paths": ["app.py"]}}]}),
                encoding="utf-8",
            )
            res = self._run(str(root), "--json", "--strict")
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_detects_syntax_error_as_hard_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "broken.py").write_text("def broken(:\n    return 1\n", encoding="utf-8")
            res = self._run(str(root), "--json")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertGreaterEqual(data["summary"]["syntax_errors"], 1)

    def test_detects_ast_stubs_and_strict_mode_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "stubs.py").write_text(
                "def a():\n    pass\n\ndef b():\n    ...\n\ndef c():\n    raise NotImplementedError()\n",
                encoding="utf-8",
            )
            res = self._run(str(root), "--json", "--strict")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertEqual(data["summary"]["ast_stubs"], 3)

    def test_detects_todo_and_fixme_markers(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "wip.py").write_text("def ok():\n    # TODO: wire real logic\n    return 1\n", encoding="utf-8")
            res = self._run(str(root), "--json", "--strict")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertGreaterEqual(data["summary"]["todo_markers"], 1)

    def test_detects_manifest_drift_on_missing_claimed_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tasks.json").write_text(
                json.dumps({"tasks": [{"id": "T9", "status": "completed", "done": [{"type": "files", "paths": ["ghost.py"]}]}]}),
                encoding="utf-8",
            )
            res = self._run(str(root), "--json")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertGreaterEqual(data["summary"]["manifest_drift_count"], 1)

    def test_missing_project_dir_returns_exit_two(self):
        res = self._run("/nonexistent_manifest_guard_dir_xyz")
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
