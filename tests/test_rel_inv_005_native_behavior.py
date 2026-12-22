#!/usr/bin/env python3
"""REL-INV-005 conformance, target drift and native admission failures."""
from __future__ import annotations

import copy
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

import ql_native_lane as native
import rel_inv_checker as checker


class NativeBehaviorTests(unittest.TestCase):
    def test_proof_binds_the_registered_matrix_and_never_certifies_hardware(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            result = checker.check_rel_inv_005(ROOT, Path(td))
            self.assertTrue(result["ok"], result["findings"])
            proof = json.loads(Path(result["receiptPath"]).read_bytes())
            digest = proof.pop("proofDigest")
            self.assertEqual(digest, checker.sha256_bytes(checker.canonical_json_bytes(proof)))
            self.assertEqual(proof["invariantId"], "REL-INV-005")
            self.assertIn("physical_hardware", proof["excludedDimensions"])
            self.assertEqual(proof["scenarioCount"], 12)
            self.assertEqual(sum(s["stageVerified"] for s in proof["scenarios"]), 3)
            self.assertEqual(checker.check_rel_inv_005(ROOT, Path(td))["proofDigest"], digest)

    def test_drift_is_a_nonpass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "architecture").mkdir()
            doc = root / "LOCAL_QUALIFICATION_AND_RELEASE.md"
            cfg = root / "architecture/local_qualification.toml"
            registry = root / "architecture/release_qualification.json"
            for path in (doc, cfg, registry):
                shutil.copyfile(ROOT / path.relative_to(root), path)
            for path, before, after in (
                (doc, "native behavior is tested natively", "native behavior is inferred"),
                (cfg, "aarch64-apple-darwin", "x86_64-apple-darwin"),
                (registry, "dsr build --target windows/amd64", "dsr build --target linux/amd64"),
                (registry, '"lanes":', '"lanes": [], "lanes":'),
            ):
                original = path.read_text(encoding="utf-8")
                self.assertIn(before, original)
                path.write_text(original.replace(before, after), encoding="utf-8")
                result = checker.check_rel_inv_005(root, root / "proof")
                self.assertFalse(result["ok"], path)
                self.assertTrue(result["findings"])
                path.write_text(original, encoding="utf-8")

    def test_live_cli_requires_build_and_refuses_a_simulated_host(self) -> None:
        host = native.detect_host_triple()
        for extra in ([], ["--execute-cargo", "--simulated-host-triple", host]):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as td:
                proc = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "scripts/ql_native_lane.py"), "run",
                     "--target", host, "--bundle-dir", td, "--execution-mode", "live_native", *extra],
                    env={**os.environ, "FSS_NATIVE_EXECUTE_CARGO": "0"},
                    capture_output=True, check=False, timeout=60,
                )
                self.assertEqual(proc.returncode, 1)
                doc = json.loads(proc.stdout)
                self.assertEqual(doc["state"], "failed_native_preflight")
                self.assertFalse(doc["identity"]["liveNativeHostProven"])
                self.assertFalse(doc["childArtifacts"])
                self.assertFalse(native.verify_bundle(Path(td), require_live_native_host=True)["ok"])

    def test_all_native_proofs_require_the_matching_release_binary(self) -> None:
        digest = "sha256:" + "a" * 64
        pin = "nightly-2026-12-07"
        for spec in native.NATIVE_LANE_SPECS.values():
            target = spec["defaultTarget"]
            identity = dict(target=target, sourceCommit="1" * 40, sourceTree="2" * 40)
            proof = {
                "command": ["rustup", "run", pin, "cargo", "build", "--locked", "--offline", "--release",
                            "--target", target, "-p", "fss-cli", "--bin", "fss",
                            "--message-format=json-render-diagnostics"],
                "binarySha256": digest,
                "smoke": {k: dict(returncode=0, stdoutBytes=1, stdoutSha256=digest)
                          for k in ("version", "capabilities", "doctor")},
                "buildProvenance": dict(schema="fss.build_provenance.v1", source_mode="git_checkout",
                                        binding_status="clean_git", clean_tree=True, git_commit_sha="1" * 40,
                                        git_tree_sha256="2" * 40, toolchain_channel=pin,
                                        manifest_root_sha256=digest, admission_receipt_sha256=digest),
            }
            native._verify_native_build(proof, identity, pin)
            for path, value in (
                (("command", 9), "foreign-target"),
                (("smoke", "doctor", "returncode"), False),
                (("smoke", "version", "stdoutBytes"), 0),
                (("buildProvenance", "git_tree_sha256"), "0" * 40),
            ):
                changed = copy.deepcopy(proof)
                section = changed
                for key in path[:-1]:
                    section = section[key]
                section[path[-1]] = value
                with self.subTest(target=target, path=path), self.assertRaises(ValueError):
                    native._verify_native_build(changed, identity, pin)


if __name__ == "__main__":
    unittest.main()
