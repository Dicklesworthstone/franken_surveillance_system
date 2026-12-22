"""Unit and live-mitigation verification tests for RISK-027, RISK-022, RISK-005, and RISK-010."""

from __future__ import annotations

import json
import pathlib
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import risk_controls_verifier as rcv  # noqa: E402


class TestRiskControlsVerifier(unittest.TestCase):
    def test_cancellation_withholds_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok, res, recs = rcv.evaluate_risk_controls(REPO_ROOT, pathlib.Path(td), cancelled=True)
            self.assertFalse(ok)
            self.assertEqual(res["errorCode"], "ERR-CANCELLED-DRAINED-001")
            self.assertEqual(recs, [])

    def test_all_four_risk_controls_pass_against_live_registries_and_mitigation_proofs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok, report, recs = rcv.evaluate_risk_controls(REPO_ROOT, pathlib.Path(td), verify_rust=False)
            self.assertTrue(ok, f"risk verification failed: {report}")
            self.assertEqual(report["status"], "model_only")
            self.assertEqual(len(recs), 4)
            self.assertEqual(set(report["risksVerified"]), {"RISK-027", "RISK-022", "RISK-005", "RISK-010"})
            for a in report["assessments"]:
                self.assertTrue(a["residualClassification"]["explicitExclusions"])
                self.assertTrue(a["mitigationProofDigests"])
            self.assertEqual(
                len({a["mitigationProofDigests"]["qualification-artifacts/doc-031"]
                     for a in report["assessments"] if a["riskId"] != "RISK-010"}),
                1,
            )

    def test_wrong_live_denial_cannot_pass_even_under_optimized_python(self) -> None:
        original = rcv.ptm.POLICY_SCHEMA_VERSION
        try:
            rcv.ptm.POLICY_SCHEMA_VERSION = original + 1
            with self.assertRaises(ValueError):
                rcv._exercise_live_risk_control("RISK-027")
        finally:
            rcv.ptm.POLICY_SCHEMA_VERSION = original

    def test_every_compiled_target_must_have_a_complete_passing_result(self) -> None:
        passed = "test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        headers = "".join(f"     Running tests/{name}.rs (target/{name})\n" for name in rcv.RUST_TARGETS)
        self.assertEqual(rcv._rust_test_count(headers + passed * 3), 12)
        self.assertEqual(rcv._rust_test_count(passed * 3 + headers), 12)
        duplicate = headers.replace(rcv.RUST_TARGETS[0], rcv.RUST_TARGETS[1])
        self.assertIsNone(rcv._rust_test_count(duplicate + passed * 3))
        self.assertIsNone(rcv._rust_test_count(passed * 3))
        for output in (
            passed, passed * 4, passed * 2 + passed.replace("4 passed", "0 passed"),
            passed * 2 + passed.replace("0 filtered", "1 filtered"),
            passed * 2 + passed.replace("0 ignored", "1 ignored"),
            passed * 2 + "diagnostic: " + passed,
        ):
            with self.subTest(output=output):
                self.assertIsNone(rcv._rust_test_count(headers + output))


class TestRetainedMitigations(unittest.TestCase):
    """Use the actual DOC-030 publisher and its retained output in an isolated tree."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        for rel in ("architecture/risk_crosswalk.json", "registries/RISKS.md"):
            (self.root / rel).parent.mkdir()
            shutil.copyfile(REPO_ROOT / rel, self.root / rel)
        campaign = self.root / "qualification-artifacts/doc-030"
        stamp = "20261216T010203Z"
        run = campaign / f"run_{stamp}"
        run.mkdir(parents=True)
        report, events = rcv.adr.run_doc_030_rehearsal(self.root, run)
        self.events = run / "doc_030_events.jsonl"
        self.report = run / "archive_dr_report.json"
        self.summary = campaign / f"summary_{stamp}.json"
        self.receipt = {
            "requirementId": "DOC-030", "beadId": "fss-x4a.5.30",
            "status": "passed", "timestampUtc": stamp, "mode": "working-tree",
            "reportDigest": report["reportDigest"], "reportPath": str(self.report),
            "jsonlPath": str(self.events), "jsonlRecordCount": len(events),
            "jsonlSha256": rcv.sha256_prefixed(self.events.read_bytes()),
            "expectedStateRoot": report["expectedStateRoot"],
            "coldRestoreMetrics": report["coldRestoreMetrics"],
            "residualLossProof": report["residualLossProof"],
        }
        self.summary.write_bytes(rcv.canonical_json_bytes(self.receipt))
        self.out = self.root / "out"

    def evaluate(self, risks=None):
        return rcv.evaluate_risk_controls(
            self.root, self.out, ["RISK-010"] if risks is None else risks, verify_rust=False,
        )

    def refused(self, risks=None):
        ok, report, records = self.evaluate(risks)
        self.assertFalse(ok)
        self.assertEqual(report["status"], "refused")
        self.assertIn("errorCode", report)
        self.assertEqual(records, [])
        self.assertFalse((self.out / "risk_controls_report.json").exists())
        self.assertFalse((self.out / "risk_controls_events.jsonl").exists())

    def test_retained_rehearsal_binds_the_exact_summary_bytes(self) -> None:
        ok, report, events = self.evaluate()
        self.assertTrue(ok, report)
        self.assertEqual(report["status"], "model_only")
        self.assertEqual(len(events), 1)
        self.assertEqual(report["assessments"][0]["mitigationProofDigests"],
                         {"qualification-artifacts/doc-030": rcv.sha256_prefixed(self.summary.read_bytes())})
        self.assertEqual(report["jsonlSha256"],
                         rcv.sha256_prefixed((self.out / "risk_controls_events.jsonl").read_bytes()))

    def test_model_only_report_cannot_publish_a_pass_summary(self) -> None:
        self.out = self.root / "run_20261217T000000Z"
        ok, report, events = self.evaluate()
        self.assertTrue(ok)
        with self.assertRaises(ValueError):
            rcv.publish_summary(self.out, report, events)
        self.assertFalse((self.root / "summary_20261217T000000Z.json").exists())

    def test_report_mutation_cannot_reuse_the_original_digest(self) -> None:
        data = json.loads(self.report.read_bytes())
        data["expectedStateRoot"] = rcv.sha256_prefixed(b"unrelated")
        self.report.write_bytes(rcv.canonical_json_bytes(data))
        self.receipt["expectedStateRoot"] = data["expectedStateRoot"]
        self.summary.write_bytes(rcv.canonical_json_bytes(self.receipt))
        self.refused()

    def test_newer_unusable_summary_cannot_fall_back_to_prior_success(self) -> None:
        newer = self.summary.with_name("summary_20261217T010203Z.json")
        for data in (b'{"status":"passed"}', b'{"status":"failed","status":"passed"}',
                     b'[]', b'{"status":', b'\xff', self.summary.read_bytes()):
            with self.subTest(data=data[:28]):
                newer.write_bytes(data)
                self.refused()

    def test_receipt_identity_count_and_path_must_match(self) -> None:
        for key, value in (("requirementId", "DOC-031"), ("beadId", "fss-x4a.5.8"),
                           ("jsonlRecordCount", True), ("jsonlRecordCount", 0),
                           ("reportPath", str(self.summary)), ("jsonlPath", str(self.report))):
            with self.subTest(key=key):
                self.summary.write_bytes(rcv.canonical_json_bytes({**self.receipt, key: value}))
                self.refused()

    def test_report_body_and_digest_are_both_checked(self) -> None:
        data = json.loads(self.report.read_bytes())
        data["allPassed"] = False
        self.report.write_bytes(rcv.canonical_json_bytes(data))
        self.refused()
        data.pop("reportDigest")
        data["reportDigest"] = rcv.sha256_prefixed(rcv.canonical_json_bytes(data))
        self.report.write_bytes(rcv.canonical_json_bytes(data))
        self.receipt["reportDigest"] = data["reportDigest"]
        self.summary.write_bytes(rcv.canonical_json_bytes(self.receipt))
        self.refused()

    def test_missing_or_linked_artifacts_are_not_evidence(self) -> None:
        moved = self.root / "moved"
        self.events.rename(moved)
        self.refused()
        self.events.symlink_to(moved)
        self.refused()

    def test_reader_accepts_exact_limit_and_rejects_empty_oversize_or_escaped_files(self) -> None:
        child = self.root / "input"
        child.mkdir()
        path = child / "proof"
        relative = pathlib.Path("input/proof")
        path.write_bytes(b"pass")
        self.assertEqual(rcv.read_bundle_bytes(self.root, relative, limit=4), b"pass")
        with self.assertRaises(ValueError):
            rcv.read_bundle_bytes(self.root, relative, limit=3)
        with self.assertRaises(ValueError):
            rcv.read_bundle_bytes(child, pathlib.Path("../input/proof"))
        (self.root / "alias").symlink_to(child, target_is_directory=True)
        with self.assertRaises(ValueError):
            rcv.read_bundle_bytes(self.root, pathlib.Path("alias/proof"))
        path.write_bytes(b"")
        with self.assertRaises(ValueError):
            rcv.read_bundle_bytes(self.root, relative)

    def test_matching_hashes_cannot_replace_the_required_backlog_denial(self) -> None:
        data = json.loads(self.report.read_bytes())
        data.pop("reportDigest")
        key = "BACKLOG-SATURATION-PRESSURE"
        data["scenarios"][key] = "accepted"
        records = [json.loads(line) for line in self.events.read_bytes().splitlines()]
        event = next(r for r in records if r["test_id"] == f"DOC-030::{key}")
        event.update(expected_outcome="accepted", actual_outcome="accepted")
        self.events.write_bytes(b"".join(rcv.canonical_json_bytes(r) + b"\n" for r in records))
        data["reportDigest"] = rcv.sha256_prefixed(rcv.canonical_json_bytes(data))
        self.report.write_bytes(rcv.canonical_json_bytes(data))
        self.receipt["reportDigest"] = data["reportDigest"]
        self.receipt["jsonlSha256"] = rcv.sha256_prefixed(self.events.read_bytes())
        self.summary.write_bytes(rcv.canonical_json_bytes(self.receipt))
        self.refused()

    def test_even_rehashed_events_must_match_the_report(self) -> None:
        records = [json.loads(line) for line in self.events.read_bytes().splitlines()]
        self.events.write_bytes(self.events.read_bytes() + b" ")
        self.refused()
        for change in ({"actual_outcome": "other"}, {"failure_identity": "failed"},
                       {"actual_outcome": "other", "expected_outcome": "other"},
                       {"test_id": records[1]["test_id"]}, {"test_id": "DOC-011::foreign"}):
            with self.subTest(change=change):
                altered = [{**records[0], **change}, *records[1:]]
                self.events.write_bytes(b"".join(rcv.canonical_json_bytes(r) + b"\n" for r in altered))
                self.receipt["jsonlSha256"] = rcv.sha256_prefixed(self.events.read_bytes())
                self.summary.write_bytes(rcv.canonical_json_bytes(self.receipt))
                self.refused()

    def test_registry_must_contain_an_unambiguous_risk(self) -> None:
        for targets in ([], ["RISK-010", "RISK-010"], ["RISK-999"]):
            with self.subTest(targets=targets):
                self.refused(targets)
        path = self.root / "architecture/risk_crosswalk.json"
        data = json.loads(path.read_bytes())
        original = path.read_bytes()
        data["crosswalk"].append(next(r for r in data["crosswalk"] if r["prose_id"] == "RISK-010"))
        path.write_bytes(rcv.canonical_json_bytes(data))
        self.refused()
        path.write_bytes(original)
        (self.root / "registries/RISKS.md").write_text("No registered risks", encoding="utf-8")
        self.refused()


if __name__ == "__main__":
    unittest.main()
