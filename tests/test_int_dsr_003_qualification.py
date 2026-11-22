#!/usr/bin/env python3
"""tests/test_int_dsr_003_qualification.py — Full aggregate integration gate
qualification tests for `INT-DSR-003` (`fss-x4a.27.56.5`), verifying exact
member set `[IMP-DSR-CUSTODY-001]` at one immutable source/sibling/toolchain
fence, root-last aggregate publication, partial/stale/incompatible/cancel
fail-closed withholding, and secret-free structured receipts.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dsr_admission_gate  # noqa: E402


class TestIntDsr003Qualification(unittest.TestCase):
    def test_complete_int_dsr_003_qualification_publishes_root_last(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-int-dsr-003-qual-") as td:
            work = Path(td)
            res = dsr_admission_gate.qualify_integration_gate(
                REPO_ROOT,
                work,
                gate_id="INT-DSR-003",
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["gateId"], "INT-DSR-003")
            self.assertEqual(res["exactMemberSet"], ["IMP-DSR-CUSTODY-001"])
            self.assertEqual(res["publicationState"], "root_published_last")
            self.assertTrue(Path(res["aggregateRootPath"]).is_file())
            self.assertTrue(res["rootPublishedAfterAllMembers"])
            self.assertGreaterEqual(res["scenarioCount"], 7)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])

    def test_cancellation_or_stale_fence_withholds_aggregate_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-int-dsr-003-cancel-") as td:
            work = Path(td)
            res_cancel = dsr_admission_gate.qualify_integration_gate(
                REPO_ROOT,
                work / "cancel",
                gate_id="INT-DSR-003",
                cancel_before_root=True,
            )
            self.assertFalse(res_cancel["ok"])
            self.assertEqual(res_cancel["publicationState"], "withheld_cancelled")
            self.assertFalse((work / "cancel" / "INT_DSR_003_GATE_ROOT.json").exists())

            res_stale = dsr_admission_gate.qualify_integration_gate(
                REPO_ROOT,
                work / "stale",
                gate_id="INT-DSR-003",
                inject_stale_member_fence=True,
            )
            self.assertFalse(res_stale["ok"])
            self.assertEqual(res_stale["publicationState"], "withheld_fence_mismatch")
            self.assertFalse((work / "stale" / "INT_DSR_003_GATE_ROOT.json").exists())

    def test_cli_entrypoint_emits_valid_aggregate_qualification_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-int-dsr-003-qual-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "dsr_admission_gate.py"),
                    "qualify-int-dsr-003",
                    "--work-dir",
                    str(work),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=180,
            )
            doc = json.loads(proc.stdout)
            self.assertTrue(doc["ok"], doc)
            self.assertEqual(doc["gateId"], "INT-DSR-003")
            self.assertEqual(doc["publicationState"], "root_published_last")
            self.assertTrue(Path(doc["aggregateRootPath"]).is_file())


if __name__ == "__main__":
    unittest.main()
