#!/usr/bin/env python3
"""Unit, adversarial-fixture, bundle-integrity, and live-repo tests for REG-DEPENDENCIES-001 (fss-x4a.30.88)."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import reg_dependencies_001_reconciliation_verifier as v  # noqa: E402


def make_synthetic_reg_repo(base: Path) -> Path:
    repo = base / "repo"
    for rel in (
        "architecture/dependencies.json",
        "registries/DEPENDENCIES.md",
        "architecture/dependency_constitution.json",
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_allowlist.toml",
        "architecture/franken_imports.json",
        "architecture/crate_topology.json",
    ):
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)
    return repo


class RegDependencies001LiveTests(unittest.TestCase):
    def test_live_repo_reconciles_all_rows_classes_invariants_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            rc1 = v.main([
                "verify",
                "--authority", "unittest-live-reg-dep-001",
                "--generation", "2",
                "--expected-generation", "2",
                "--bundle-dir", str(b1),
                "--surface", "json",
            ])
            rc2 = v.main([
                "verify",
                "--authority", "unittest-live-reg-dep-001",
                "--generation", "2",
                "--expected-generation", "2",
                "--bundle-dir", str(b2),
                "--surface", "json",
            ])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            m1 = json.loads((b1 / "manifest.json").read_text(encoding="utf-8"))
            m2 = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["manifestDigest"], m2["manifestDigest"])
            self.assertEqual(m1["verdict"], "pass")

            rep = json.loads((b1 / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["findings"], [])
            self.assertEqual(rep["coverageSummary"]["registryRowCount"], 6)
            self.assertEqual(rep["coverageSummary"]["constitutionClassCount"], 5)
            self.assertEqual(rep["coverageSummary"]["constitutionalInvariantCount"], 10)
            self.assertIn("fss-ndxis", rep["coverageSummary"]["pendingOwnerDecisionIds"])

            ok, doc = v.verify_bundle(b1)
            self.assertTrue(ok, doc)
            self.assertEqual(doc["verdict"], "pass")


class RegDependencies001AdversarialTests(unittest.TestCase):
    def _run(self, repo: Path) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            rc = v.main([
                "verify",
                "--authority", "unittest-adv",
                "--repo-root", str(repo),
                "--generation", "1",
                "--bundle-dir", str(bdir),
                "--skip-artifact-file-checks",
                "--skip-registry-checker",
                "--surface", "json",
            ])
            rep = json.loads((bdir / "report.json").read_text(encoding="utf-8"))
            return rc, rep

    def test_rejects_duplicate_and_deleted_embedded_row_and_dangling_class_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_reg_repo(Path(td))
            dp = repo / "architecture" / "dependencies.json"
            doc = json.loads(dp.read_text(encoding="utf-8"))
            # Drop DEP-LAB-001, duplicate DEP-FUND-001, point DEP-OWNED-001 at unknown class
            rows = [r for r in doc["dependencies"] if r["id"] != "DEP-LAB-001"]
            rows[0]["constitutionClass"] = "DEP-CLASS-F99"
            rows.append(dict(rows[1]))
            doc["dependencies"] = rows
            dp.write_text(json.dumps(doc, indent=2), encoding="utf-8")

            rc, rep = self._run(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-REG-DEP-001-MISSING-EMBEDDED-ROW-001", codes)
            self.assertIn("ERR-REG-DEP-001-DUPLICATE-ROW-ID-001", codes)
            self.assertIn("ERR-REG-DEP-001-DANGLING-CLASS-REF-001", codes)

    def test_rejects_constitution_mirror_drift_and_dropped_fss_ndxis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_reg_repo(Path(td))
            (repo / "docs" / "DEPENDENCY_CONSTITUTION.md").write_text("# drifted\n", encoding="utf-8")
            ap = repo / "architecture" / "dependency_allowlist.toml"
            txt = ap.read_text(encoding="utf-8")
            idx = txt.index("[pending_owner_decisions.fss-ndxis]")
            ap.write_text(txt[:idx], encoding="utf-8")

            rc, rep = self._run(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-REG-DEP-001-CONSTITUTION-MIRROR-DRIFT-001", codes)
            self.assertIn("ERR-REG-DEP-001-PENDING-DECISION-DROPPED-001", codes)

    def test_rejects_unauthorized_stale_cancel_and_bundle_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_reg_repo(Path(td))
            b1 = Path(td) / "unauth"
            self.assertEqual(v.main(["verify", "--authority", "", "--repo-root", str(repo), "--skip-artifact-file-checks", "--skip-registry-checker", "--bundle-dir", str(b1)]), 1)
            self.assertEqual(json.loads((b1 / "report.json").read_text())["terminalState"], "unauthorized")

            b2 = Path(td) / "stale"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--generation", "1", "--expected-generation", "4", "--skip-artifact-file-checks", "--skip-registry-checker", "--bundle-dir", str(b2)]), 1)
            self.assertEqual(json.loads((b2 / "report.json").read_text())["terminalState"], "stale_generation")

            b3 = Path(td) / "cancel"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--cancel-after-phase", "1", "--skip-artifact-file-checks", "--skip-registry-checker", "--bundle-dir", str(b3)]), 1)
            self.assertEqual(json.loads((b3 / "report.json").read_text())["terminalState"], "cancelled")

            b4 = Path(td) / "good"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--skip-artifact-file-checks", "--skip-registry-checker", "--bundle-dir", str(b4)]), 0)
            tampered = Path(td) / "tampered"
            shutil.copytree(b4, tampered)
            (tampered / "coverage_manifest.json").write_text('{"tampered":true}\n', encoding="utf-8")
            ok_t, doc_t = v.verify_bundle(tampered)
            self.assertFalse(ok_t)
            self.assertTrue(any("sha256" in e or "byte length" in e for e in doc_t["errors"]))


if __name__ == "__main__":
    unittest.main()
