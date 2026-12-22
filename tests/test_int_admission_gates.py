"""Deterministic unit, registry-membership, drift, cancel, and partial-member tests for INT-DSR-002 & INT-EE-002."""

from __future__ import annotations

import copy
import json
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import int_gate_verifier as igv  # noqa: E402


class TestIntAdmissionGates(unittest.TestCase):
    def test_registry_membership_faults_refused(self) -> None:
        doc = json.loads((REPO_ROOT / "architecture" / "franken_imports.json").read_text(encoding="utf-8"))
        for gate_id, spec in igv.GATE_SPECS.items():
            ok, errs, rows = igv.verify_registry_membership(doc, spec)
            self.assertTrue(ok, f"{gate_id} failed live membership: {errs}")
            self.assertEqual(len(rows), len(spec.expected_member_ids))

            # Duplicate ID refused.
            dup_doc = copy.deepcopy(doc)
            dup_doc["imports"].append(rows[0])
            ok_d, errs_d, _ = igv.verify_registry_membership(dup_doc, spec)
            self.assertFalse(ok_d)
            self.assertTrue(any("ERR-DUPLICATE-IMPORT-ID" in e for e in errs_d))

            # Missing member row refused.
            miss_doc = {"imports": [r for r in doc["imports"] if r["id"] != rows[0]["id"]]}
            ok_m, errs_m, _ = igv.verify_registry_membership(miss_doc, spec)
            self.assertFalse(ok_m)
            self.assertTrue(any("ERR-MEMBERSHIP-MISMATCH" in e for e in errs_m))

            # Wrong owner / changed failure boundary / tombstoned status refused.
            bad_doc = copy.deepcopy(doc)
            for r in bad_doc["imports"]:
                if r["id"] == rows[0]["id"]:
                    r["owner"] = "wrong-owner"
                    r["failureBoundary"] = "changed boundary"
                    r["status"] = "tombstoned"
            ok_b, errs_b, _ = igv.verify_registry_membership(bad_doc, spec)
            self.assertFalse(ok_b)
            self.assertTrue(any("ERR-WRONG-OWNER" in e for e in errs_b))
            self.assertTrue(any("ERR-FAILURE-BOUNDARY-DRIFT" in e for e in errs_b))
            self.assertTrue(any("ERR-TOMBSTONED-MEMBER" in e for e in errs_b))

    def test_registry_malformed_rows_are_refused_without_a_traceback(self) -> None:
        spec = igv.GATE_SPECS["INT-AS-001"]
        for data in ([], {"imports": [None]}, {"imports": [{"id": []}]},
                     {"imports": [{"gate": spec.gate_id}]}):
            with self.subTest(data=data):
                ok, errors, _ = igv.verify_registry_membership(data, spec)
                self.assertFalse(ok)
                self.assertIn("ERR-REGISTRY-MALFORMED", errors)

    def test_closure_checks_package_names_and_refuses_malformed_inputs(self) -> None:
        spec = igv.GATE_SPECS["INT-AS-001"]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cargo = root / "Cargo.toml"
            cargo.write_text('[workspace.package]\nedition = "2024"\n', encoding="utf-8")
            lock = root / "Cargo.lock"
            lock.write_text('[[package]]\nname = "fss-core"\n', encoding="utf-8")
            toolchain = root / "rust-toolchain.toml"
            toolchain.write_bytes((REPO_ROOT / toolchain.name).read_bytes())
            ok, _, info = igv.verify_production_closure(root, spec)
            self.assertTrue(ok)
            self.assertEqual(info["cargoLockDigest"], igv.sha256_prefixed(lock.read_bytes()))
            clean = cargo.read_bytes()
            cargo.write_bytes(clean + b'[workspace.dependencies]\nalias = {package = "tokio", version = "1"}\n')
            ok, errors, _ = igv.verify_production_closure(root, spec)
            self.assertFalse(ok)
            self.assertIn("ERR-FORBIDDEN-SIBLING-CRATE-IN-CLOSURE:tokio", errors)
            cargo.write_bytes(clean)
            for path, bad in ((lock, b"[[package]"), (lock, b"package = []"),
                              (toolchain, b'[toolchain]\nchannel = "nightly-2026-13-00"')):
                with self.subTest(bad=bad):
                    original = path.read_bytes()
                    path.write_bytes(bad)
                    self.assertFalse(igv.verify_production_closure(root, spec)[0])
                    path.write_bytes(original)

    def test_real_passing_receipt_from_another_import_cannot_publish_a_gate(self) -> None:
        foreign = igv.find_latest_member_summary(REPO_ROOT, "qualification-artifacts/imp-ftorch-001")
        self.assertIsNotNone(foreign)
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "substituted"
            ok, result, records = igv.evaluate_int_gate(
                gate_id="INT-AS-001", repo_root=REPO_ROOT, out_dir=target,
                member_summary_overrides={"IMP-AS-ATP-001": foreign},
            )
            self.assertFalse(ok)
            self.assertFalse(result["passRootPublished"])
            self.assertEqual(result["memberId"], "IMP-AS-ATP-001")
            self.assertEqual(records, [])
            self.assertFalse(target.exists())

    def test_member_proof_must_match_its_producer_and_source_pin(self) -> None:
        member = "IMP-AS-ATP-001"
        spec = igv.GATE_SPECS["INT-AS-001"]
        original = igv.find_latest_member_summary(REPO_ROOT, spec.member_artifact_dirs[member])
        self.assertIsNotNone(original)
        receipt = json.loads(original.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / original.name
            def refused(raw: bytes) -> None:
                path.write_bytes(raw)
                ok, res, records = igv.evaluate_int_gate(
                    gate_id=spec.gate_id, repo_root=REPO_ROOT, out_dir=root / "out",
                    member_summary_overrides={member: path},
                )
                self.assertFalse(ok)
                self.assertFalse(res["passRootPublished"])
                self.assertEqual(res["memberId"], member)
                self.assertEqual(records, [])
                self.assertFalse((root / "out").exists())

            for key, value in (("owner", "stale"), ("siblingProject", "unrelated"),
                               ("gateId", "INT-FT-001"), ("pinnedSiblingCommit", "0" * 40),
                               ("timestampUtc", "19990101T010101Z"), ("testsPassed", True),
                               ("suitesPassed", 0), ("jsonlSha256", "unknown")):
                with self.subTest(key=key):
                    refused(igv.canonical_json_bytes({**receipt, key: value}))
            for raw in (b'{"status":"passed"}', b'[]', b'\xff', b'{',
                        b'{"status":"failed",' + igv.canonical_json_bytes(receipt)[1:]):
                with self.subTest(raw=raw[:25]):
                    refused(raw)

    def test_dsr_cannot_promote_model_only_or_unbound_evidence(self) -> None:
        member = "IMP-DSR-MATRIX-001"
        spec = igv.GATE_SPECS["INT-DSR-002"]
        original = igv.find_latest_member_summary(REPO_ROOT, spec.member_artifact_dirs[member])
        self.assertIsNotNone(original)
        receipt = json.loads(original.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / original.name
            for key in ("unbound", "unverified", "effect", "stale", "testsFailed", "testsIgnored", "exitCode"):
                proof = copy.deepcopy(receipt)
                proof.pop("proofDigest")
                if key == "effect":
                    proof["grantsEffectAuthority"] = True
                if key == "unverified":
                    proof["rustVerification"]["verified"] = False
                if key == "stale":
                    proof["registry"]["pinnedSiblingCommit"] = "0" * 40
                if key in ("testsFailed", "testsIgnored", "exitCode"):
                    proof["rustVerification"][key] = False if key == "exitCode" else 1
                digest = igv.sha256_prefixed(igv.canonical_json_bytes(proof))
                proof["proofDigest"] = "sha256:" + "0" * 64 if key == "unbound" else digest
                path.write_bytes(igv.canonical_json_bytes(proof))
                with self.subTest(fault=key):
                    ok, res, _ = igv.evaluate_int_gate(
                        gate_id=spec.gate_id, repo_root=REPO_ROOT, out_dir=root / key,
                        member_summary_overrides={member: path},
                    )
                    self.assertFalse(ok)
                    self.assertFalse(res["passRootPublished"])
                    self.assertFalse((root / key).exists())

    def test_cancellation_unavailable_sibling_and_non_pass_member_withhold_pass_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = pathlib.Path(tmp)
            # Cancellation publishes NO pass root.
            ok_c, res_c, _ = igv.evaluate_int_gate(
                gate_id="INT-DSR-002", repo_root=REPO_ROOT, out_dir=tp / "cancel", cancelled=True
            )
            self.assertFalse(ok_c)
            self.assertEqual(res_c["errorCode"], "ERR-CANCELLED-NO-PASS-ROOT-001")
            self.assertFalse(res_c["passRootPublished"])

            # Unavailable sibling repo returns typed unavailable without pass root.
            ok_u, res_u, _ = igv.evaluate_int_gate(
                gate_id="INT-EE-002",
                repo_root=REPO_ROOT,
                out_dir=tp / "unavail",
                sibling_override=tp / "nonexistent_sibling",
            )
            self.assertFalse(ok_u)
            self.assertEqual(res_u["errorCode"], "ERR-SIBLING-REPO-UNAVAILABLE-001")
            self.assertFalse(res_u["passRootPublished"])

            # Failed member receipt refuses aggregate admission.
            bad_sum = tp / "bad_summary.json"
            bad_sum.write_text(json.dumps({"status": "failed"}), encoding="utf-8")
            ok_f, res_f, _ = igv.evaluate_int_gate(
                gate_id="INT-DSR-002",
                repo_root=REPO_ROOT,
                out_dir=tp / "bad_member",
                member_summary_overrides={"IMP-DSR-MATRIX-001": bad_sum},
            )
            self.assertFalse(ok_f)
            self.assertEqual(res_f["errorCode"], "ERR-MEMBER-PROOF-NON-PASS-001")
            self.assertFalse(res_f["passRootPublished"])

    def test_live_int_dsr_002_and_int_ee_002_gates_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = pathlib.Path(tmp)
            for gid, expected_recs in (
                ("INT-AS-001", 8),
                ("INT-DSR-002", 4),
                ("INT-EE-002", 4),
                ("INT-FMCP-001", 5),
                ("INT-FMCP-002", 4),
                ("INT-FNX-001", 6),
                ("INT-FT-001", 4),
                ("INT-FT-002", 4),
                ("INT-FT-003", 4),
                ("INT-FT-004", 4),
                ("INT-FFS-001", 6),
                ("INT-FSQL-001", 6),
                ("INT-FSEARCH-001", 6),
            ):
                ok, receipt, records = igv.evaluate_int_gate(
                    gate_id=gid, repo_root=REPO_ROOT, out_dir=tp / gid
                )
                self.assertTrue(ok, f"{gid} failed: {receipt}")
                self.assertTrue(receipt["passRootPublished"])
                self.assertEqual(len(records), expected_recs)


if __name__ == "__main__":
    unittest.main()
