#!/usr/bin/env python3
"""Unit, adversarial mutable-path/patch/floating-git, tamper, expiry, and live tests for DEP-INV-006."""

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

import dep_inv_006_exact_sibling_closure_verifier as v006  # noqa: E402


class TestDepInv006ExactSiblingClosure(unittest.TestCase):
    def test_live_repo_pass_and_root_last_bundle_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep-inv-006-live-") as td:
            bdir = Path(td)
            res = v006.verify_dep_inv_006(
                REPO_ROOT,
                authority="unit-test-dep-inv-006",
                generation=6,
                expected_generation=6,
                bundle_dir=bdir,
                seed=20260831,
            )
            self.assertTrue(res["ok"], res.get("findings"))
            self.assertEqual(res["verdict"], "pass")
            self.assertEqual(res["scanSummary"]["escapingPathCount"], 0)
            self.assertEqual(res["scanSummary"]["patchEscapeCount"], 0)
            self.assertEqual(res["scanSummary"]["floatingGitCount"], 0)
            self.assertEqual(
                res["negativeControls"]["fired"], res["negativeControls"]["total"]
            )
            self.assertGreaterEqual(res["negativeControls"]["total"], 5)

            for fname in v006.BUNDLE_FILES:
                self.assertTrue((bdir / fname).is_file(), f"missing {fname}")

            ver = v006.verify_bundle(bdir)
            self.assertTrue(ver["ok"], ver.get("errors"))

            # Expiry fails closed.
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            exp = v006.verify_bundle(bdir, now_utc=future)
            self.assertFalse(exp["ok"])
            self.assertIn("bundle expired", exp["errors"])

            # Tamper fails closed.
            rpath = bdir / "report.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["generation"] = 999
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            tampered = v006.verify_bundle(bdir)
            self.assertFalse(tampered["ok"])
            self.assertTrue(any("sha256 mismatch" in e for e in tampered["errors"]))

    def test_unauthorized_and_stale_generation_fail_closed(self) -> None:
        r1 = v006.verify_dep_inv_006(REPO_ROOT, authority="", skip_live_cargo_metadata=True)
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["state"], "unauthorized")

        r2 = v006.verify_dep_inv_006(
            REPO_ROOT,
            authority="unit-test",
            generation=1,
            expected_generation=2,
            skip_live_cargo_metadata=True,
        )
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["state"], "stale_generation")

    def test_secret_redaction_strips_bearer_and_api_keys(self) -> None:
        red = v006.redact_text("Authorization: Bearer supersecrettoken12345 sk_live_abc123456")
        self.assertNotIn("supersecrettoken12345", red)
        self.assertNotIn("sk_live_abc123456", red)


if __name__ == "__main__":
    unittest.main()
