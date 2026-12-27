"""Exercise the same command that guards qualification artifacts."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "secret_leak_scan.py"
sys.path.insert(0, str(SCRIPT.parent))
import secret_leak_scan as scanner  # noqa: E402


class LeakScanTests(unittest.TestCase):
    def test_each_marker_has_a_distinct_safe_lane_label(self):
        import ql_security_lane
        expected = ("gh_token_classic", "gh_token_fine_grained", "openssh_key_header",
                    "pkcs8_key_header", "minisign_key_header", "minisign_key_prefix")
        labels = ql_security_lane.TOKEN_CLASS_LABELS
        self.assertEqual(tuple(labels.values()), expected)
        self.assertEqual(tuple(labels), scanner.FORBIDDEN_SECRET_TOKENS)
        for marker, label in scanner.TOKEN_CLASSES:
            observed = ql_security_lane.scan_text_for_secrets(marker)
            self.assertIn(label, observed)
            self.assertEqual(scanner.scan_for_secret_leaks(observed), [])

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.log = self.root / "private-file-name"
        self.log.write_bytes(b"harmless\n")

    def check(self, code, *args):
        run = subprocess.run(
            [sys.executable, "-B", SCRIPT, *args],
            timeout=15, capture_output=True, text=True, cwd=self.root,
        )
        self.assertEqual(run.returncode, code)
        self.assertEqual(run.stderr, "")
        for text in (str(self.root), self.log.name, "canary", *scanner.FORBIDDEN_SECRET_TOKENS):
            self.assertNotIn(text, run.stdout)
        body = json.loads(run.stdout)
        self.assertEqual(body["clean"], code == 0)
        return body

    def test_existing_command_forms_inspect_nested_and_hidden_files(self):
        nested = self.root / ".hidden"
        nested.mkdir()
        log = nested / "result.jsonl"
        log.write_bytes(b"clean")
        self.assertEqual(self.check(0, self.root)["filesScanned"], 2)
        self.assertEqual(self.check(0, "--path", self.log)["bytesScanned"], 9)
        self.assertEqual(self.check(0, self.log, "--path", nested)["filesScanned"], 2)
        log.write_bytes(b"\xff\x00ghp_canary")
        self.check(1, self.root)
        self.check(1, "--path", self.root)
        self.check(1, self.log, nested)
        self.check(1, "--path", self.log, "--path", nested)

    def test_existing_marker_contract_and_cross_block_detection(self):
        for token in scanner.FORBIDDEN_SECRET_TOKENS:
            with self.subTest(token_class=scanner.FORBIDDEN_SECRET_TOKENS.index(token)):
                self.assertIn(token, scanner.scan_for_secret_leaks({"event": token}))
                self.log.write_bytes(b"x" * (65536 - 2) + token.encode() + b"canary")
                self.check(1, self.log)
        self.assertEqual(scanner.scan_for_secret_leaks({"event": "clean"}), [])

    def test_absent_empty_and_invalid_scopes_do_not_report_success(self):
        empty = self.root / "empty"
        empty.mkdir()
        self.check(2)
        self.check(2, "--path")
        self.check(2, "--unknown", self.log)
        self.check(2, self.root / "absent")
        self.check(2, empty)
        self.check(2, self.log, empty)
        self.log.write_bytes(b"")
        self.check(2, self.log)

    def test_artifact_credentials_across_block_boundaries(self):
        for sample in (
            b"RTSP://viewer:" + b"x" * 220 + b"@camera",
            b"rtsps://user:" + b"canary@camera",
            b"Authorization: " + b"Bearer canary123",
            b"authorization: " + b"Basic " + b"x" * 12,
            b"Set-Cookie: " + b"session=canary123",
            b"aws_secret_access_key=" + b"x" * 16,
            b"untrusted comment: minisign " + b"encrypted secret key",
        ):
            self.log.write_bytes(b"x" * (scanner.BLOCK - len(sample) + 4) + sample)
            self.check(1, self.log)
        self.log.write_bytes(b"rtsp://camera/preview\nAuthorization: Bearer [REDACTED]")
        self.check(0, self.log)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX special files")
    def test_links_and_special_files_cannot_be_read_or_skipped(self):
        directory = self.root / "directory"
        directory.mkdir()
        (directory / "link").symlink_to(self.log)
        self.check(2, directory)
        self.check(2, directory / "link")
        alias = self.root / "redirect"
        alias.symlink_to(directory, target_is_directory=True)
        self.check(2, alias)
        (directory / "ok").write_bytes(b"clean")
        self.check(2, alias / "ok")
        fifo = self.root / "pipe"
        os.mkfifo(fifo)
        self.check(2, fifo)

    def test_budgets_and_failures_refuse_partial_coverage(self):
        with patch.object(scanner, "MAX_BYTES", 9):
            self.assertEqual(scanner.scan_paths([self.log])[0], 0)
            self.log.write_bytes(b"1234567890")
            self.assertEqual(scanner.scan_paths([self.log])[0], 2)
        with patch.object(scanner, "MAX_ENTRIES", 1):
            self.assertEqual(scanner.scan_paths([self.root])[0], 2)
        with patch.object(os, "read", side_effect=OSError("canary")):
            code, report = scanner.scan_paths([self.log])
            self.assertEqual(code, 2)
            self.assertNotIn("canary", str(report))
        with patch.object(os, "read", return_value=b""):
            self.assertEqual(scanner.scan_paths([self.log])[0], 2)

    def test_source_literals_do_not_downgrade_artifact_scans(self):
        self.log.write_text('marker = "ghp_"', encoding="utf-8")
        self.check(0, "--source", self.root)
        self.check(1, self.root)
        self.log.write_bytes(b"x" * 65534 + b"ghp_" + b"A" * 36)
        self.check(1, "--source", self.root)
        # The artifact contract scans all bytes, including interpreter caches.
        cache = self.root / "__pycache__"
        cache.mkdir()
        self.log.write_bytes(b"clean")
        (cache / "old.pyc").write_bytes(b"ghp_canary")
        self.check(1, self.root)

    def test_changed_file_is_incomplete_even_when_read_bytes_are_clean(self):
        read = os.read

        def replace_after_read(fd, count):
            data = read(fd, count)
            if data:
                replacement = self.root / "replacement"
                replacement.write_bytes(b"ghp_canary")
                replacement.replace(self.log)
            return data

        with patch.object(os, "read", side_effect=replace_after_read):
            self.assertEqual(scanner.scan_paths([self.log])[0], 2)
        self.check(1, self.log)

    def test_live_manifest_stages_check_the_run_directory(self):
        for family in ("association", "privacy"):
            with self.subTest(family=family):
                path = SCRIPT.parent / f"test_{family}_001_manifest.py"
                spec = importlib.util.spec_from_file_location(family, path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                # Exercise the real policy subprocess after preceding log writes.
                module.STAGE_PLAN = [row for row in module.STAGE_PLAN if row[2] != "cargo_test"]
                self.assertEqual(len(module.STAGE_PLAN), 1)
                run = self.root / family
                with self.assertRaisesRegex(RuntimeError, "exit=2"):
                    module.execute_live_stages(ROOT, run)
                earlier = run / "earlier.log"
                earlier.write_bytes(b"clean")
                stage, = module.execute_live_stages(ROOT, run)
                report = json.loads(Path(stage["logPath"]).read_text())
                self.assertTrue(report["clean"])
                earlier.write_bytes(b"ghp_canary")
                with self.assertRaisesRegex(RuntimeError, "exit=1") as failed:
                    module.execute_live_stages(ROOT, run)
                self.assertNotIn("canary", str(failed.exception))


if __name__ == "__main__":
    unittest.main()
