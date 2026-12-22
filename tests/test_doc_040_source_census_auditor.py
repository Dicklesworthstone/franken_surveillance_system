#!/usr/bin/env python3
"""Unit, determinism, alias-equivalence, 4-surface projection, planted-fault, secret-redaction,
and offline-bundle tests for DOC-040 (`fss-x4a.5.40`)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import source_census_auditor as sca


def _build_fixture_repo(dst: Path) -> Path:
    needed = [
        "docs/source_census_registry.json",
        "docs/SOURCE_CENSUS.md",
        "docs/RESEARCH_LEDGER.md",
        "docs/REFERENCES.md",
        "docs/PRICING_REFERENCE_2026-08-30.md",
        "architecture/franken_imports.json",
        "architecture/dependency_allowlist.toml",
        "MODEL_REGISTRY.md",
    ]
    for rel in needed:
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, target)
    dd_dst = dst / "docs/deep-dives"
    dd_dst.mkdir(parents=True, exist_ok=True)
    for p in (ROOT / "docs/deep-dives").glob("*.md"):
        shutil.copy2(p, dd_dst / p.name)
    return dst


class TestDoc040SourceCensusAuditor(unittest.TestCase):
    def test_live_repo_passes_and_both_aliases_match_bit_for_bit(self) -> None:
        r_census = sca.audit_source_census(ROOT, invoked_alias="source-census")
        r_ledger = sca.audit_source_census(ROOT, invoked_alias="research-ledger")
        s1 = r_census["summary"]
        s2 = r_ledger["summary"]
        self.assertEqual(s1["status"], "pass", r_census["findings"])
        self.assertEqual(s1["siblingProjectCount"], 13)
        self.assertEqual(s1["adjacentCandidateCount"], 6)
        self.assertEqual(s1["referencesDocUrlCount"], 26)
        self.assertEqual(s1["importsBoundCount"], 48)
        for mechanism, source in (
            ("IMP-FTUI-COCKPIT-001", "SRC-ADJ-FRANKENTUI-001"),
            ("IMP-FSQL-AGENT-001", "SRC-SIB-FRANKENSQLITE-001"),
        ):
            self.assertIn(
                {"from": mechanism, "rel": "sourced_from", "to": source},
                r_census["provenance_graph"]["edges"],
            )
        self.assertEqual(s1["laboratoryOracleCount"], 10)
        self.assertEqual(s1["provenanceGraphDigest"], s2["provenanceGraphDigest"])
        self.assertEqual(s1["licenseInventoryDigest"], s2["licenseInventoryDigest"])
        self.assertEqual(s1["findingsDigest"], s2["findingsDigest"])
        self.assertTrue(s1["obligationCleanup"]["authoritativeInputsUnchanged"])

        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            rec1 = sca.write_proof_bundle(r_census, b1)
            rec2 = sca.write_proof_bundle(r_ledger, b2)
            self.assertEqual(rec1["bundleDigest"], rec2["bundleDigest"])
            for fn in ("provenance_graph.json", "license_inventory.json", "findings.json", "summary.json", "receipt.json"):
                self.assertEqual((b1 / fn).read_bytes(), (b2 / fn).read_bytes())
            ok, errs = sca.verify_bundle(b1)
            self.assertTrue(ok, errs)

        # Verify all 4 surface projections derive coherently from the single graph
        for surf in ("json", "cli", "mcp", "human"):
            out = sca.project_surface(r_census, surf)
            self.assertIn(s1["provenanceGraphDigest"], out)

    def test_planted_fault_matrix_all_doc040_failure_gates(self) -> None:
        # 1. Orphan external URL added to docs/REFERENCES.md
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            refs = fx / "docs/REFERENCES.md"
            refs.write_text(refs.read_text(encoding="utf-8") + "\n- Unregistered: <https://example.org/untracked-spec>\n", encoding="utf-8")
            res = sca.audit_source_census(fx)
            self.assertEqual(res["summary"]["status"], "fail")
            self.assertIn(sca.ERR_ORPHAN_REFERENCE, {f["code"] for f in res["findings"]})

        # 2. Orphan IMP-* project missing from census
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["siblingProjects"] = [s for s in doc["siblingProjects"] if s["project"] != "frankentorch"]
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            self.assertIn(sca.ERR_ORPHAN_IMPORT, {f["code"] for f in res["findings"]})

        # 3. Missing / NOASSERTION license & license drift against baseline
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["externalReferences"][0]["license"] = "NOASSERTION"
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            self.assertIn(sca.ERR_LICENSE_DRIFT, {f["code"] for f in res["findings"]})

        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            res = sca.audit_source_census(fx, baseline_licenses={"SRC-EXT-RFC7826-001": "GPL-3.0-CHANGED"})
            self.assertIn(sca.ERR_LICENSE_DRIFT, {f["code"] for f in res["findings"]})

        # 4. Mutable "latest" source pin and mutable URL
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["externalReferences"][0]["revisionPin"] = "latest"
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            self.assertIn(sca.ERR_MUTABLE_SOURCE, {f["code"] for f in res["findings"]})

        # 5. Vanished revision
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["externalReferences"][0]["linkStatus"] = "vanished"
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            self.assertIn(sca.ERR_VANISHED_REVISION, {f["code"] for f in res["findings"]})

        # 6. Undocumented research-to-contract promotion (censused sibling & external ref & lab oracle)
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            for sib in doc["siblingProjects"]:
                if sib["project"] == "frankensqlite":
                    sib["adoptionStatus"] = "production_admitted"
            doc["externalReferences"][0]["adoptionStatus"] = "production_admitted"
            doc["laboratoryOracles"][0]["adoptionStatus"] = "production_admitted"
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            promos = [f for f in res["findings"] if f["code"] == sca.ERR_UNDOCUMENTED_PROMOTION]
            self.assertGreaterEqual(len(promos), 3, promos)

        # 7. Missing non-adoption rationale
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["adjacentCandidates"][0]["whyNotAdopted"] = ""
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            self.assertIn(sca.ERR_MISSING_RATIONALE, {f["code"] for f in res["findings"]})

        # 8. Orphan laboratory oracle dropped from census
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["laboratoryOracles"] = [o for o in doc["laboratoryOracles"] if o["oracle"] != "ffmpeg"]
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            self.assertIn(sca.ERR_ORPHAN_ORACLE, {f["code"] for f in res["findings"]})

        # 9. Unknown schema version v99 & malformed JSON & duplicate ID
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["schema"] = "fss.source_census_research_ledger.v99"
            doc["adjacentCandidates"].append(dict(doc["adjacentCandidates"][0]))
            rp.write_text(json.dumps(doc), encoding="utf-8")
            res = sca.audit_source_census(fx)
            codes = {f["code"] for f in res["findings"]}
            self.assertIn(sca.ERR_UNKNOWN_VERSION, codes)
            self.assertIn(sca.ERR_DUPLICATE_ID, codes)

            rp.write_text("{BROKEN", encoding="utf-8")
            res_bad = sca.audit_source_census(fx)
            self.assertIn(sca.ERR_MALFORMED, {f["code"] for f in res_bad["findings"]})

    def test_secret_redaction_and_offline_bundle_security(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture_repo(Path(td) / "repo")
            rp = fx / "docs/source_census_registry.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            secret = "AKIAIOSFODNN7EXAMPLE"
            doc["externalReferences"][0]["revisionPin"] = f"latest_{secret}"
            rp.write_text(json.dumps(doc), encoding="utf-8")
            bundle = Path(td) / "bundle"
            res = sca.audit_source_census(fx)
            sca.write_proof_bundle(res, bundle)
            self.assertEqual(res["summary"]["status"], "fail")
            self.assertIn(sca.ERR_SECRET_LEAK, {f["code"] for f in res["findings"]})
            for fn in ("provenance_graph.json", "license_inventory.json", "findings.json", "events.jsonl", "summary.json", "receipt.json"):
                self.assertNotIn(secret, (bundle / fn).read_text(encoding="utf-8"), f"secret leaked into {fn}")
            ok, errs = sca.verify_bundle(bundle)
            self.assertTrue(ok, errs)

            # Tamper, path traversal, and symlink escape must all fail closed
            (bundle / "summary.json").write_text('{"tampered":true}\n', encoding="utf-8")
            ok_t, _ = sca.verify_bundle(bundle)
            self.assertFalse(ok_t)

            rec = json.loads((bundle / "receipt.json").read_text(encoding="utf-8"))
            rec["artifacts"]["../escape.json"] = "sha256:" + "0" * 64
            (bundle / "receipt.json").write_text(json.dumps(rec), encoding="utf-8")
            ok_p, errs_p = sca.verify_bundle(bundle)
            self.assertFalse(ok_p)
            self.assertTrue(any("unsafe or escaping" in e for e in errs_p), errs_p)

            bundle2 = Path(td) / "bundle2"
            outside = Path(td) / "outside.json"
            outside.write_text("{}\n", encoding="utf-8")
            sca.write_proof_bundle(res, bundle2)
            (bundle2 / "summary.json").unlink()
            os.symlink(outside, bundle2 / "summary.json")
            ok_s, errs_s = sca.verify_bundle(bundle2)
            self.assertFalse(ok_s)
            self.assertTrue(any("unsafe or escaping" in e for e in errs_s), errs_s)

    def test_cli_roundtrip_both_aliases_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b_census"
            b2 = Path(td) / "b_ledger"
            p1 = subprocess.run(
                [sys.executable, str(ROOT / "scripts/source_census_auditor.py"), "source-census", "--bundle-dir", str(b1), "--surface", "cli"],
                capture_output=True, text=True, check=False,
            )
            p2 = subprocess.run(
                [sys.executable, str(ROOT / "scripts/source_census_auditor.py"), "research-ledger", "--bundle-dir", str(b2), "--surface", "mcp"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
            r1 = json.loads((b1 / "receipt.json").read_text(encoding="utf-8"))
            r2 = json.loads((b2 / "receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(r1["bundleDigest"], r2["bundleDigest"])

            p_ver = subprocess.run(
                [sys.executable, str(ROOT / "scripts/source_census_auditor.py"), "verify-bundle", "--bundle-dir", str(b1)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ver.returncode, 0, p_ver.stderr + p_ver.stdout)

            p_fail = subprocess.run(
                [sys.executable, str(ROOT / "scripts/source_census_auditor.py"), "source-census", "--registry", "docs/nonexistent_census.json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_fail.returncode, 1)


if __name__ == "__main__":
    unittest.main()
