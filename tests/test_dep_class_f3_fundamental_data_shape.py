#!/usr/bin/env python3
"""Unit, narrow-data-shape, durable-serde refusal, pending-decision preservation, 6-control adversarial, tamper, and expiry tests for DEP-CLASS-F3."""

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

import dep_class_f3_verifier as f3  # noqa: E402


class TestDepClassF3FundamentalDataShape(unittest.TestCase):
    def test_live_repo_f3_pass_and_root_last_bundle_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep-class-f3-") as td:
            bdir = Path(td)
            res = f3.verify_dep_class_f3(
                REPO_ROOT,
                authority="unit-test-dep-class-f3",
                generation=3,
                expected_generation=3,
                bundle_dir=bdir,
                seed=20260831,
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["verdict"], "pass")
            self.assertIn("fss-ndxis", res["fundamentalCensus"]["pendingOwnerDecisionsPreserved"])
            self.assertEqual(res["fundamentalCensus"]["forbiddenConvenienceCratesFound"], [])
            self.assertEqual(res["fundamentalCensus"]["serdeDurableDeriveHits"], [])
            self.assertEqual(res["negativeControls"]["fired"], 6)
            self.assertEqual(res["negativeControls"]["total"], 6)

            for fname in f3.BUNDLE_FILES:
                self.assertTrue((bdir / fname).is_file())

            self.assertTrue(f3.verify_bundle(bdir)["ok"])
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            self.assertFalse(f3.verify_bundle(bdir, now_utc=future)["ok"])

            cpath = bdir / "fundamental_census.json"
            doc = json.loads(cpath.read_text(encoding="utf-8"))
            doc["durableFilesScanned"] = 999
            cpath.write_text(json.dumps(doc), encoding="utf-8")
            self.assertFalse(f3.verify_bundle(bdir)["ok"])

    def test_unauthorized_and_stale_generation_fail_closed(self) -> None:
        self.assertEqual(f3.verify_dep_class_f3(REPO_ROOT, authority="")["state"], "unauthorized")
        self.assertEqual(
            f3.verify_dep_class_f3(REPO_ROOT, authority="u", generation=1, expected_generation=2)["state"],
            "stale_generation",
        )


if __name__ == "__main__":
    unittest.main()
