#!/usr/bin/env python3
"""Unit, toolchain-pin, unstable-feature, 6-control adversarial, tamper, and expiry tests for DEP-CLASS-F0."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dep_class_f0_verifier as f0  # noqa: E402


class TestDepClassF0RustStdlib(unittest.TestCase):
    def test_live_repo_f0_pass_and_root_last_bundle_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep-class-f0-") as td:
            bdir = Path(td)
            res = f0.verify_dep_class_f0(
                REPO_ROOT,
                authority="unit-test-dep-class-f0",
                generation=1,
                expected_generation=1,
                bundle_dir=bdir,
                seed=20260831,
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["verdict"], "pass")
            self.assertGreaterEqual(res["workspaceAudit"]["membersChecked"], 22)
            self.assertEqual(res["negativeControls"]["fired"], 6)
            self.assertEqual(res["negativeControls"]["total"], 6)

            for fname in f0.BUNDLE_FILES:
                self.assertTrue((bdir / fname).is_file())

            ver = f0.verify_bundle(bdir)
            self.assertTrue(ver["ok"], ver.get("errors"))

            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            self.assertFalse(f0.verify_bundle(bdir, now_utc=future)["ok"])

            cpath = bdir / "toolchain_census.json"
            doc = json.loads(cpath.read_text(encoding="utf-8"))
            doc["observedCargo"] = "tampered"
            cpath.write_text(json.dumps(doc), encoding="utf-8")
            self.assertFalse(f0.verify_bundle(bdir)["ok"])

    def test_unauthorized_and_stale_generation_fail_closed(self) -> None:
        self.assertEqual(f0.verify_dep_class_f0(REPO_ROOT, authority="")["state"], "unauthorized")
        self.assertEqual(
            f0.verify_dep_class_f0(REPO_ROOT, authority="u", generation=1, expected_generation=2)["state"],
            "stale_generation",
        )


if __name__ == "__main__":
    unittest.main()
