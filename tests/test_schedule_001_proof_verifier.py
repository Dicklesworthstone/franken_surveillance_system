#!/usr/bin/env python3
"""Unit and adversarial fail-closed tests for scripts/test_schedule_001_proof.py
(TEST-SCHEDULE-001 / fss-x4a.28.3 GATE-020 manifest verifier).
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PROOF_SCRIPT = REPO_ROOT / "scripts" / "test_schedule_001_proof.py"


def _load_proof_module():
    module_name = "fss_test_schedule_001_proof_script"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, PROOF_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load proof module from {PROOF_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


proof = _load_proof_module()


def _make_valid_log(path: Path, *, digest_salt: str = "v1", omit: set[str] | None = None, fail_step: str | None = None, leak_secret: bool = False) -> None:
    omit = omit or set()
    lines = []
    for idx, step in enumerate(proof.REQUIRED_CASES):
        if step in omit:
            continue
        payload = {
            "family": "TEST-SCHEDULE-001",
            "requirement_ids": ["TEST-SCHEDULE-001", "FSS-021"],
            "seed": idx + 1,
            "workers": 3,
            "fault_id": f"fault_{idx}" + (" sk-secret1234567890abcdef" if (leak_secret and idx == 0) else ""),
            "cases": 8,
            "schedule_digest": proof.sha256_bytes(f"{step}:{digest_salt}".encode("utf-8")),
            "leaked_obligations": 0,
            "invariants_clean": True,
        }
        rec = {
            "step": step,
            "verdict": "skip" if step == fail_step else "pass",
            "exit": 0,
            "duration_ms": 12,
            "expected": payload,
            "observed": payload,
        }
        lines.append(json.dumps(rec, separators=(",", ":")))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestSchedule001ProofTests(unittest.TestCase):
    def test_valid_manifest_build_verify_and_reproducible_compare(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            log1 = d / "run1.jsonl"
            log2 = d / "run2.jsonl"
            m1 = d / "manifest1.json"
            m2 = d / "manifest2.json"
            _make_valid_log(log1, digest_salt="same")
            _make_valid_log(log2, digest_salt="same")

            rc1 = proof.main(["build", "--log", str(log1), "--output", str(m1), "--repo-root", str(REPO_ROOT)])
            rc2 = proof.main(["build", "--log", str(log2), "--output", str(m2), "--repo-root", str(REPO_ROOT)])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            res = proof.verify_manifest(
                manifest_path=m1,
                repo_root=REPO_ROOT,
                log_path=log1,
                compare_manifest_path=m2,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["caseCount"], len(proof.REQUIRED_CASES))

    def test_non_reproducible_schedule_digest_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            log1 = d / "run1.jsonl"
            log2 = d / "run2.jsonl"
            m1 = d / "manifest1.json"
            m2 = d / "manifest2.json"
            _make_valid_log(log1, digest_salt="run-a")
            _make_valid_log(log2, digest_salt="run-b")

            self.assertEqual(proof.main(["build", "--log", str(log1), "--output", str(m1), "--repo-root", str(REPO_ROOT)]), 0)
            self.assertEqual(proof.main(["build", "--log", str(log2), "--output", str(m2), "--repo-root", str(REPO_ROOT)]), 0)
            res = proof.verify_manifest(manifest_path=m1, repo_root=REPO_ROOT, compare_manifest_path=m2)
            self.assertFalse(res["ok"])
            self.assertIn("ERR-PROOF-NON-REPRODUCIBLE", [f["code"] for f in res["findings"]])

    def test_tampered_manifest_digest_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            log1 = d / "run1.jsonl"
            m1 = d / "manifest1.json"
            _make_valid_log(log1)
            self.assertEqual(proof.main(["build", "--log", str(log1), "--output", str(m1), "--repo-root", str(REPO_ROOT)]), 0)

            doc = json.loads(m1.read_text(encoding="utf-8"))
            doc["totalSubcases"] += 1
            m1.write_text(json.dumps(doc), encoding="utf-8")

            res = proof.verify_manifest(manifest_path=m1, repo_root=REPO_ROOT)
            self.assertFalse(res["ok"])
            self.assertIn("ERR-PROOF-TAMPERED-DIGEST", [f["code"] for f in res["findings"]])

    def test_missing_case_partial_suite_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            log1 = d / "partial.jsonl"
            _make_valid_log(log1, omit={proof.REQUIRED_CASES[-1]})
            manifest, findings = proof.build_manifest(
                log_path=log1,
                repo_root=REPO_ROOT,
                command_line="test",
            )
            self.assertIsNone(manifest)
            self.assertIn("ERR-PROOF-MISSING-CASE", [f["code"] for f in findings])

    def test_skipped_case_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            log1 = d / "skipped.jsonl"
            _make_valid_log(log1, fail_step=proof.REQUIRED_CASES[0])
            manifest, findings = proof.build_manifest(
                log_path=log1,
                repo_root=REPO_ROOT,
                command_line="test",
            )
            self.assertIsNone(manifest)
            self.assertIn("ERR-PROOF-SKIPPED-OR-FAILED", [f["code"] for f in findings])

    def test_stale_registry_identity_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            log1 = d / "run1.jsonl"
            m1 = d / "manifest1.json"
            _make_valid_log(log1)
            self.assertEqual(proof.main(["build", "--log", str(log1), "--output", str(m1), "--repo-root", str(REPO_ROOT)]), 0)

            doc = json.loads(m1.read_text(encoding="utf-8"))
            doc["identities"]["testsRegistrySha256"] = "sha256:" + "0" * 64
            doc.pop("manifestDigest", None)
            doc["manifestDigest"] = proof.sha256_bytes(proof.canonical_json_bytes(doc))
            m1.write_text(json.dumps(doc), encoding="utf-8")

            res = proof.verify_manifest(manifest_path=m1, repo_root=REPO_ROOT)
            self.assertFalse(res["ok"])
            self.assertIn("ERR-PROOF-STALE-REGISTRY", [f["code"] for f in res["findings"]])

    def test_secret_sentinel_in_log_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            log1 = d / "leaked.jsonl"
            _make_valid_log(log1, leak_secret=True)
            manifest, findings = proof.build_manifest(
                log_path=log1,
                repo_root=REPO_ROOT,
                command_line="test",
            )
            self.assertIsNone(manifest)
            self.assertIn("ERR-PROOF-SECRET-LEAK", [f["code"] for f in findings])


if __name__ == "__main__":
    unittest.main()
