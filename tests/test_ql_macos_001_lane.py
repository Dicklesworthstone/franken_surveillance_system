#!/usr/bin/env python3
"""tests/test_ql_macos_001_lane.py — Reusable `QL-MACOS-001` (darwin-arm64)
native_release lane unit, honest non-macOS host refusal, harness self-test,
fault-matrix, expiry, tamper, and standalone verification tests (`fss-x4a.29.13`).
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ql_native_lane  # noqa: E402


class TestQlMacos001Lane(unittest.TestCase):
    def test_native_build_proof_requires_matching_binary_and_smoke(self) -> None:
        target = "aarch64-apple-darwin"
        pin = "nightly-2026-12-07"
        digest = "sha256:" + "a" * 64
        identity = dict(target=target, sourceCommit="1" * 40, sourceTree="2" * 40)
        proof = {
            "command": ["rustup", "run", pin, "cargo", "build", "--locked", "--offline", "--release",
                        "--target", target, "-p", "fss-cli", "--bin", "fss", "--message-format=json-render-diagnostics"],
            "binarySha256": digest,
            "buildProvenance": dict(schema="fss.build_provenance.v1", package_version="0.0.1",
                                    source_mode="git_checkout",
                                    binding_status="clean_git", clean_tree=True, git_commit_sha="1" * 40,
                                    git_tree_sha256="2" * 40, toolchain_channel=pin,
                                    manifest_root_sha256=digest, admission_receipt_sha256=digest),
        }
        common = dict(version="0.0.1", buildProvenance=proof["buildProvenance"])
        responses = {
            "version": (["--version"], "fss 0.0.1\n"),
            "capabilities": (["capabilities", "--json"], json.dumps(dict(
                common, schema="fss.capabilities.v1", status="reference_implementation_unqualified",
                qualified=[], implemented=["example"], partial=[], not_implemented=[]))),
            "doctor": (["doctor", "--json"], json.dumps(dict(
                common, schema="fss.doctor.v1", verdict="no_deployment_root",
                checks=[dict(id="core.contracts", status="present"),
                        dict(id="runtime.acquisition", status="implemented_unqualified"),
                        dict(id="release.qualification", status="not_qualified")]))),
        }
        proof["smoke"] = {
            label: dict(returncode=0, args=args, binarySha256=digest, stdout=body, stdoutBytes=len(body.encode()),
                        stdoutSha256=ql_native_lane.sha256_bytes(body.encode()))
            for label, (args, body) in responses.items()
        }
        ql_native_lane._verify_native_build(proof, identity, pin)
        for key, new in (("git_commit_sha", "c" * 40), ("git_tree_sha256", "d" * 40),
                         ("clean_tree", False), ("toolchain_channel", "nightly"),
                         ("manifest_root_sha256", None), ("admission_receipt_sha256", "bad")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                altered = {**proof, "buildProvenance": {**proof["buildProvenance"], key: new}}
                ql_native_lane._verify_native_build(altered, identity, pin)
        for key, new in (("command", proof["command"][:-1]), ("binarySha256", "missing"),
                         ("smoke", {}), ("smoke", {**proof["smoke"], "doctor": {"returncode": 1}})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                ql_native_lane._verify_native_build({**proof, key: new}, identity, pin)

    def test_resealed_bundle_must_match_the_executed_lane(self) -> None:
        lane, target = "QL-MACOS-001", "aarch64-apple-darwin"
        now = dt.datetime(2026, 12, 20, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            run = ql_native_lane.run_native_lane(
                REPO_ROOT, bundle, lane_id=lane, execution_mode="harness_self_test",
                simulated_host_triple=target, expiry_hours=1, now_utc=now,
            )
            self.assertTrue(run["ok"], run["findings"])
            root = Path(run["receiptPath"])
            original = json.loads(root.read_bytes())

            def verify(*, live=False, when=now):
                return ql_native_lane.verify_bundle(
                    bundle, lane_id=lane, require_live_native_host=live, now_utc=when,
                )["ok"]

            def seal(doc):
                doc.pop("bundleDigest", None)
                doc["bundleDigest"] = ql_native_lane.sha256_bytes(ql_native_lane.canonical_json_bytes(doc))
                root.write_bytes(ql_native_lane.canonical_json_bytes(doc))

            self.assertTrue(verify())
            direct = bundle / "artifacts/native_equivalence/direct/offline_release_rehearsal_receipt.json"
            dsr = bundle / "artifacts/native_equivalence/dsr/offline_release_rehearsal_receipt.json"
            self.assertFalse(list(bundle.rglob("signer.key")))
            original_dsr = dsr.read_bytes()
            dsr.write_bytes(direct.read_bytes())
            self.assertFalse(verify())
            dsr.write_bytes(original_dsr)
            if json.loads(original_dsr)["details"]["signingAuthority"]["minisignAvailable"]:
                signature = dsr.parent / "release-build-manifest.json.minisig"
                before = signature.read_bytes()
                signature.write_bytes(before[:-1])
                self.assertFalse(verify())
                signature.write_bytes(before)
            self.assertTrue(verify())
            for delta in (-1, 3600):
                with self.subTest(delta=delta):
                    self.assertFalse(verify(when=now + dt.timedelta(seconds=delta)))
            for key, value in (
                ("scope", "linux-x86_64"), ("dsrCommand", "dsr build --target linux/amd64"),
                ("contractBasisDigest", "sha256:" + "0" * 64), ("seed", True),
                ("cleanupState", "cancelled"), ("faultMode", "cancel"),
                ("findings", ["failed"]), ("identity", []), ("childArtifacts", ["missing"]),
                ("excludedDimensions", []),
                ("issuedAtUtc", "missing"), ("expiresAtUtc", "2027-01-01"),
            ):
                with self.subTest(key=key):
                    seal({**original, key: value})
                    self.assertFalse(verify())

            for mode in ("harness_self_test", "live_native"):
                with self.subTest(mode=mode):
                    doc = copy.deepcopy(original)
                    doc["identity"].update(liveNativeHostProven=True, executionMode=mode, observedHostTriple=target)
                    doc["contractBasisDigest"] = ql_native_lane.sha256_bytes(ql_native_lane.canonical_json_bytes(
                        {"lane": lane, "identity": doc["identity"], "seed": doc["seed"]}))
                    doc["excludedDimensions"] = []
                    seal(doc)
                    self.assertFalse(verify(live=True))

            with self.subTest(case="mismatched prerequisite"):
                doc = copy.deepcopy(original)
                doc["childArtifacts"]["rel_inv_003"] = doc["childArtifacts"]["rel_inv_002"]
                seal(doc)
                self.assertFalse(verify())

            events = bundle / original["eventsLog"]["relativePath"]
            rows = [json.loads(row) for row in events.read_bytes().splitlines()]
            for field, value in (("status", "failed"), ("seed", 123), ("target", "other"),
                                 ("phase", "skipped"), ("proofDigest", "wrong")):
                with self.subTest(field=field):
                    doc = copy.deepcopy(original)
                    changed = [*rows[:-1], {**rows[-1], field: value}]
                    data = b"".join(map(ql_native_lane.canonical_json_bytes, changed))
                    events.write_bytes(data)
                    doc["eventsLog"]["sha256"] = ql_native_lane.sha256_bytes(data)
                    seal(doc)
                    self.assertFalse(verify())
            events.write_bytes(b"".join(map(ql_native_lane.canonical_json_bytes, rows)))
            seal(copy.deepcopy(original))
            self.assertTrue(verify())
            doc = copy.deepcopy(original)
            meta = doc["childArtifacts"]["rel_inv_002"]
            child = bundle / meta["relativePath"]
            proof = json.loads(child.read_bytes())
            proof["scenariosPassed"] -= 1
            child.write_bytes(ql_native_lane.canonical_json_bytes(proof))
            meta["sha256"] = ql_native_lane.sha256_bytes(child.read_bytes())
            seal(doc)
            self.assertFalse(verify())
            for raw in (b"[]", b"null", b"\xff", b'{"schema":1,"schema":2}'):
                with self.subTest(raw=raw):
                    root.write_bytes(raw)
                    self.assertFalse(verify())

    def test_live_mode_fails_closed_on_non_darwin_arm64_host(self) -> None:
        if ql_native_lane.detect_host_triple() == "aarch64-apple-darwin":
            return
        with tempfile.TemporaryDirectory(prefix="test-ql-macos-live-refuse-") as td:
            bdir = Path(td) / "live-on-non-macos"
            res = ql_native_lane.run_native_lane(
                REPO_ROOT,
                bdir,
                lane_id="QL-MACOS-001",
                target="aarch64-apple-darwin",
                execution_mode="live_native",
            )
            self.assertFalse(res["ok"], "live darwin-arm64 lane must fail closed on non-darwin host")
            self.assertEqual(res["state"], "unavailable_native_host")
            self.assertFalse(res["identity"]["liveNativeHostProven"])
            self.assertFalse(ql_native_lane.verify_bundle(bdir, lane_id="QL-MACOS-001")["ok"])

    def test_reusable_harness_self_test_and_live_gate_separation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-ql-macos-self-") as td:
            bdir = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = ql_native_lane.run_native_lane(
                REPO_ROOT,
                bdir,
                lane_id="QL-MACOS-001",
                host_id="macos-arm64-harness-sim",
                target="aarch64-apple-darwin",
                execution_mode="harness_self_test",
                simulated_host_triple="aarch64-apple-darwin",
                seed=20260831,
                expiry_hours=24,
                now_utc=fixed_now,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["laneId"], "QL-MACOS-001")
            self.assertEqual(res["scope"], "darwin-arm64")
            self.assertEqual(res["dsrCommand"], "dsr build --target darwin/arm64")
            self.assertEqual(
                res["requiredEvidence"],
                "Clean snapshot native build, tests, package, SBOM, signatures, smoke, and receipt",
            )
            # Harness self-test NEVER claims liveNativeHostProven=True!
            self.assertFalse(res["identity"]["liveNativeHostProven"])

            # Standalone harness verification passes, while release-gate require_live_native_host=True MUST refuse it!
            self.assertTrue(
                ql_native_lane.verify_bundle(bdir, lane_id="QL-MACOS-001", require_live_native_host=False, now_utc=fixed_now + dt.timedelta(hours=1))["ok"]
            )
            strict_ver = ql_native_lane.verify_bundle(
                bdir, lane_id="QL-MACOS-001", require_live_native_host=True, now_utc=fixed_now + dt.timedelta(hours=1)
            )
            self.assertFalse(strict_ver["ok"])
            self.assertTrue(any("liveNativeHostProven" in f for f in strict_ver["findings"]))

            # Expiry & tamper fail closed.
            self.assertFalse(
                ql_native_lane.verify_bundle(bdir, lane_id="QL-MACOS-001", now_utc=fixed_now + dt.timedelta(hours=25))["ok"]
            )
            eq_rel = res["childArtifacts"]["direct_vs_dsr_native_equivalence"]["relativePath"]
            (bdir / eq_rel).write_text('{"tampered":true}\n', encoding="utf-8")
            self.assertFalse(
                ql_native_lane.verify_bundle(bdir, lane_id="QL-MACOS-001", now_utc=fixed_now + dt.timedelta(hours=1))["ok"]
            )

    def test_fault_matrix_and_shell_entrypoint(self) -> None:
        expected_states = {
            "dirty_closure": "failed_dirty_closure",
            "toolchain_drift": "failed_toolchain_drift",
            "expired_prerequisite": "failed_expired_prerequisite",
            "partial_matrix": "failed_partial_matrix",
            "cross_compile_attempt": "failed_cross_compile_refused",
            "unavailable_native_host": "unavailable_native_host",
            "capacity_pressure": "quarantined_out_of_space",
            "cancel": "cancelled",
            "corrupt_receipt": "failed_corrupt_receipt",
        }
        with tempfile.TemporaryDirectory(prefix="test-ql-macos-faults-") as td:
            base = Path(td)
            wrong = ql_native_lane.run_native_lane(
                REPO_ROOT, base / "wrong-target", lane_id="QL-MACOS-001", target="x86_64-unknown-linux-gnu"
            )
            self.assertFalse(wrong["ok"])
            self.assertEqual(wrong["state"], "unsupported_tuple")

            for mode, want_state in expected_states.items():
                bdir = base / f"fault-{mode}"
                res = ql_native_lane.run_native_lane(
                    REPO_ROOT,
                    bdir,
                    lane_id="QL-MACOS-001",
                    execution_mode="harness_self_test",
                    simulated_host_triple="aarch64-apple-darwin",
                    fault_mode=mode,
                )
                self.assertFalse(res["ok"])
                self.assertEqual(res["state"], want_state)
                self.assertFalse(ql_native_lane.verify_bundle(bdir, lane_id="QL-MACOS-001")["ok"])

        env = dict(os.environ)
        env["FSS_NATIVE_EXECUTION_MODE"] = "harness_self_test"
        proc = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "lanes" / "macos_native.sh")],
            capture_output=True,
            text=True,
            check=True,
            env=env,
            timeout=120,
        )
        self.assertIn("QL-MACOS-001 verified", proc.stdout)


if __name__ == "__main__":
    unittest.main()
