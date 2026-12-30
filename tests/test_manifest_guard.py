#!/usr/bin/env python3
"""Zero-dependency self-verification test suite for ManifestGuard v1.2.0."""
import hashlib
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
            self.assertEqual(data["summary"]["secret_leaks"], 0)
            self.assertEqual(data["summary"]["manifest_drift_count"], 0)
            self.assertEqual(data["summary"]["checksum_mismatches"], 0)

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

    def test_detects_leaked_secret_without_echoing_value(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Assemble synthetic test tokens dynamically so static scanners never trigger on this test file
            fake_stripe = "_".join(["sk", "live", "51SyntheticTestTokenDoNotUse9921"])
            fake_aws = "".join(["AKIA", "IOSFODNN7EXAMPLE"])
            (root / ".env").write_text(
                f"STRIPE_KEY={fake_stripe}\nAWS_KEY={fake_aws}\n",
                encoding="utf-8",
            )
            res = self._run(str(root), "--json")
            self.assertEqual(res.returncode, 1)
            self.assertNotIn(fake_stripe, res.stdout)
            self.assertNotIn(fake_aws, res.stdout)
            data = json.loads(res.stdout)
            self.assertEqual(data["summary"]["secret_leaks"], 2)
            rules = {item["rule"] for item in data["findings"]["secret_leaks"]}
            self.assertEqual(rules, {"stripe_live_key", "aws_access_key_id"})

    def test_detects_private_key_block_as_hard_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem_header = "-----BEGIN RSA " + "PRIVATE KEY-----"
            (root / "leak.txt").write_text(f"{pem_header}\nMIIE...\n", encoding="utf-8")
            res = self._run(str(root), "--json")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertEqual(data["summary"]["secret_leaks"], 1)
            self.assertEqual(data["findings"]["secret_leaks"][0]["rule"], "private_key_pem")

    def test_detects_sha256sums_checksum_drift(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            payload = root / "artifact.txt"
            payload.write_bytes(b"v1-verified-bytes\n")
            good_hash = hashlib.sha256(payload.read_bytes()).hexdigest()
            (root / "SHA256SUMS").write_text(f"{good_hash}  artifact.txt\n", encoding="utf-8")
            ok_res = self._run(str(root), "--json")
            self.assertEqual(ok_res.returncode, 0, ok_res.stdout)
            # Tamper with artifact and verify drift is caught
            payload.write_bytes(b"v1-tampered-bytes\n")
            bad_res = self._run(str(root), "--json")
            self.assertEqual(bad_res.returncode, 1)
            data = json.loads(bad_res.stdout)
            self.assertEqual(data["summary"]["checksum_mismatches"], 1)
            self.assertEqual(data["findings"]["checksums"]["mismatches"][0]["reason"], "SHA256_MISMATCH")

    def test_missing_project_dir_returns_exit_two(self):
        res = self._run("/nonexistent_manifest_guard_dir_xyz")
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
