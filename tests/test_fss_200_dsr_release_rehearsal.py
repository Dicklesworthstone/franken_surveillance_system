#!/usr/bin/env python3
"""Unit, negative-evidence, tamper, and version-compatibility tests for FSS-200
(`scripts/dsr_release_rehearsal.py`, bead `fss-x4a.26.20`)."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dsr_release_rehearsal as drr  # noqa: E402


class TestFss200DsrReleaseRehearsal(unittest.TestCase):
    def test_full_rehearsal_bundle_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-fss200-") as td:
            bundle = Path(td) / "rehearsal"
            existing = os.environ.get("FSS_200_EXISTING_BUNDLE", "").strip()
            if existing and Path(existing).is_dir():
                shutil.copytree(existing, bundle)
                receipt = json.loads((bundle / "rehearsal_receipt.json").read_text(encoding="utf-8"))
            else:
                receipt = drr.run_rehearsal(
                    repo_root=REPO_ROOT,
                    bundle_dir=bundle,
                    run_id="unit-200",
                    version="0.1.0",
                )
            self.assertEqual(receipt["format"], drr.BUNDLE_FORMAT)
            self.assertEqual(receipt["version"], drr.BUNDLE_VERSION)
            self.assertEqual(receipt["status"], "rehearsal_passed_with_retained_negative_evidence")
            self.assertFalse(receipt["authoritativePublicReleaseGranted"])
            self.assertFalse(receipt["grantsEffectAuthority"])
            self.assertTrue(receipt["secretScan"]["clean"])
            self.assertEqual(receipt["positiveRehearsal"]["state"], "published_verified")
            self.assertFalse(receipt["positiveRehearsal"]["githubHostedUsed"])
            self.assertGreaterEqual(receipt["negativeEvidenceCount"], 8)

            # Standalone verify succeeds.
            ver = drr.verify_bundle(bundle)
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["state"], "verified")
            self.assertEqual(ver["bundleDigest"], receipt["bundleDigest"])

            # 14-field JSONL records check.
            required = {
                "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
                "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
                "outcome", "error_code", "detail",
            }
            lines = (bundle / "fss_200_dsr_rehearsal.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 9)
            for line in lines:
                rec = json.loads(line)
                self.assertTrue(required.issubset(rec.keys()))
                self.assertEqual(rec["bead_id"], "fss-x4a.26.20")

            # Negative fault 1: tampering negative_evidence.json fails artifact digest check!
            neg_path = bundle / "negative_evidence.json"
            orig_neg = neg_path.read_text(encoding="utf-8")
            neg_path.write_text(orig_neg + " ", encoding="utf-8")
            bad_art = drr.verify_bundle(bundle)
            self.assertFalse(bad_art["ok"])
            self.assertEqual(bad_art["state"], "artifact_digest_mismatch")
            neg_path.write_text(orig_neg, encoding="utf-8")

            # Negative fault 2: tampering receipt body fails bundle digest check!
            rec_path = bundle / "rehearsal_receipt.json"
            doc = json.loads(rec_path.read_text(encoding="utf-8"))
            doc["authoritativePublicReleaseGranted"] = True
            rec_path.write_text(json.dumps(doc), encoding="utf-8")
            bad_dig = drr.verify_bundle(bundle)
            self.assertFalse(bad_dig["ok"])
            self.assertEqual(bad_dig["state"], "bundle_digest_mismatch")

            # Negative fault 3: unknown version fails closed!
            doc["version"] = 99
            rec_path.write_text(json.dumps(doc), encoding="utf-8")
            bad_ver = drr.verify_bundle(bundle)
            self.assertFalse(bad_ver["ok"])
            self.assertEqual(bad_ver["state"], "unsupported_version")

            # Negative fault 4: authority escalation bit fails closed!
            doc["version"] = drr.BUNDLE_VERSION
            doc["grantsEffectAuthority"] = True
            rec_path.write_text(json.dumps(doc), encoding="utf-8")
            bad_auth = drr.verify_bundle(bundle)
            self.assertFalse(bad_auth["ok"])
            self.assertEqual(bad_auth["state"], "authority_violation")


if __name__ == "__main__":
    unittest.main()
