#!/usr/bin/env python3
"""Unit and regression tests for scripts/e2e/supervised_child.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SUPERVISED_CHILD = REPO_ROOT / "scripts" / "e2e" / "supervised_child.py"


class SupervisedChildTests(unittest.TestCase):
    def test_invalid_deadline_values_fail_closed(self) -> None:
        for bad in ("nan", "inf", "-inf", "-1", "bogus"):
            with self.subTest(deadline=bad):
                env = dict(os.environ, FSS_E2E_DEADLINE_S=bad)
                proc = subprocess.run(
                    [sys.executable, str(SUPERVISED_CHILD), "true"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("invalid FSS_E2E_DEADLINE_S", proc.stderr)

    def test_deadline_kill_reaps_child_without_false_orphan_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="supervised-deadline-") as td:
            env = dict(os.environ, FSS_E2E_DEADLINE_S="0.2", FSS_E2E_LOG_DIR=td)
            proc = subprocess.run(
                [sys.executable, str(SUPERVISED_CHILD), "sleep", "5"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 124, proc.stderr)
            sidecar = json.loads((Path(td) / "runner_supervision.json").read_text(encoding="utf-8"))
            self.assertTrue(sidecar["deadline_exceeded"], sidecar)
            self.assertEqual(sidecar["child_exit"], 124, sidecar)
            self.assertFalse(sidecar["group_reaped"], sidecar)
            self.assertEqual(sidecar["orphan_pids"], [], sidecar)

    def test_zero_and_empty_deadline_allow_normal_exit(self) -> None:
        for raw in ("", "0", "0.0"):
            with self.subTest(deadline=raw):
                with tempfile.TemporaryDirectory(prefix="supervised-ok-") as td:
                    env = dict(os.environ, FSS_E2E_DEADLINE_S=raw, FSS_E2E_LOG_DIR=td)
                    proc = subprocess.run(
                        [sys.executable, str(SUPERVISED_CHILD), "true"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    sidecar = json.loads((Path(td) / "runner_supervision.json").read_text(encoding="utf-8"))
                    self.assertFalse(sidecar["deadline_exceeded"], sidecar)
                    self.assertFalse(sidecar["group_reaped"], sidecar)


if __name__ == "__main__":
    unittest.main()
