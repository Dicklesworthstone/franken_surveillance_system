#!/usr/bin/env python3
"""Unit and adversarial fixture closure tests for DEP-CLASS-F4 (fss-x4a.30.88.20)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "dep_class_f4_verifier.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dep_class_f4_verifier as mod  # noqa: E402


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def build_minimal_clean_repo(dst: Path) -> None:
    """Create a minimal faithful snapshot of the authority & crate files for adversarial testing."""
    for rel in (
        "Cargo.toml",
        "Cargo.lock",
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_constitution.json",
        "architecture/dependencies.json",
        "architecture/dependency_allowlist.toml",
        "registries/DEPENDENCIES.md",
        "docs/source_census_registry.json",
        "scripts/lab_media_differential_runner.py",
        "scripts/model_differential_oracle.py",
        "crates/fss-runtime/Cargo.toml",
        "crates/fss-runtime/src/lib.rs",
        "crates/fss-runtime/src/lab.rs",
        "crates/fss-core/Cargo.toml",
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    (dst / "crates" / "fss-core" / "src").mkdir(parents=True, exist_ok=True)
    (dst / "crates" / "fss-core" / "src" / "lib.rs").write_text("#![forbid(unsafe_code)]\npub fn ok() -> u8 { 1 }\n", encoding="utf-8")


class TestDepClassF4LaboratoryOracle(unittest.TestCase):
    def test_01_live_repo_passes_with_real_cargo_metadata_and_bundle_verified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f4_live_") as tmp:
            bdir = Path(tmp) / "bundle"
            r1 = run_cli(
                "verify",
                "--authority", "qual-dep-class-f4-live",
                "--generation", "4",
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc1 = json.loads(r1.stdout)
            self.assertEqual(doc1["verdict"], "pass")
            self.assertEqual(doc1["terminalState"], "completed")
            self.assertEqual(doc1["findings"], [])
            self.assertTrue(doc1["closureScan"]["metadataExecuted"])
            self.assertGreater(doc1["closureScan"]["metadataPackages"], 10)
            self.assertEqual(len(doc1["catalog"]["excludedOracles"]), 10)
            self.assertEqual(
                set(doc1["catalog"]["rowPartition"].keys()),
                {"DEP-LAB-001", "DEP-ORACLE-001"},
            )

            # Offline bundle verification passes.
            vb = run_cli("verify-bundle", str(bdir))
            self.assertEqual(vb.returncode, 0, msg=vb.stdout + vb.stderr)
            self.assertEqual(json.loads(vb.stdout)["verifiedFiles"], 5)

            # 4-surface projection parity (json, cli, mcp, human).
            for surf in ("json", "cli", "mcp", "human"):
                rendered = mod.format_surface(doc1, surf)
                if surf == "mcp":
                    self.assertEqual(json.loads(rendered)["verdict"], "pass")
                elif surf == "cli":
                    self.assertIn("verdict=pass", rendered)
                    self.assertIn("oracles=10", rendered)
                elif surf == "human":
                    self.assertIn("[PASS]", rendered)

    def test_02_adversarial_cargo_lock_metadata_feature_and_policy_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f4_cargo_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # Baseline clean snapshot passes.
            rc0 = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--skip-cargo-metadata")
            self.assertEqual(rc0.returncode, 0, msg=rc0.stdout)

            # 1. Inject forbidden F4 crate (`ffmpeg-next`) into Cargo.lock.
            r1 = Path(tmp) / "repo_lock"
            shutil.copytree(base, r1)
            with (r1 / "Cargo.lock").open("a", encoding="utf-8") as fh:
                fh.write('\n[[package]]\nname = "ffmpeg-next"\nversion = "7.0.0"\n')
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-F4-LOCK-LEAK-001")

            # 2. Inject forbidden F4 crate (`ort`) into cargo metadata closure JSON.
            meta_bad = Path(tmp) / "bad_meta.json"
            meta_bad.write_text(json.dumps({"packages": [{"name": "ort", "links": "onnxruntime"}]}), encoding="utf-8")
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--metadata-json", str(meta_bad))
            self.assertEqual(res2.returncode, 1)
            codes2 = {f["code"] for f in json.loads(res2.stdout)["findings"]}
            self.assertIn("ERR-DEP-F4-LOCK-LEAK-001", codes2)
            self.assertIn("ERR-DEP-F4-BUILD-LEAK-001", codes2)

            # 3. Enable `lab-oracle` in default features of fss-runtime AND via another crate's dependencies.
            r3 = Path(tmp) / "repo_feat"
            shutil.copytree(base, r3)
            rt_toml = r3 / "crates" / "fss-runtime" / "Cargo.toml"
            orig_rt = rt_toml.read_text(encoding="utf-8")
            self.assertIn("lab-oracle = []", orig_rt)
            rt_toml.write_text(orig_rt.replace("lab-oracle = []", 'default = ["lab-oracle"]\nlab-oracle = []', 1), encoding="utf-8")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-F4-FEATURE-LEAK-001")

            r3b = Path(tmp) / "repo_feat_dep"
            shutil.copytree(base, r3b)
            core_toml = r3b / "crates" / "fss-core" / "Cargo.toml"
            with core_toml.open("a", encoding="utf-8") as fh:
                fh.write('\n[dependencies]\nfss-runtime = { path = "../fss-runtime", features = ["lab-oracle"] }\n')
            res3b = run_cli("verify", "--authority", "test", "--repo-root", str(r3b), "--skip-cargo-metadata")
            self.assertEqual(res3b.returncode, 1)
            self.assertEqual(json.loads(res3b.stdout)["errorCode"], "ERR-DEP-F4-FEATURE-LEAK-001")

            # 4. Weaken workspace foreign_runtime_role policy (IPC relabeling attempt).
            r4 = Path(tmp) / "repo_policy"
            shutil.copytree(base, r4)
            ct = r4 / "Cargo.toml"
            ct.write_text(ct.read_text(encoding="utf-8").replace("sealed_laboratory_oracle_only", "production_ipc_fallback"), encoding="utf-8")
            res4 = run_cli("verify", "--authority", "test", "--repo-root", str(r4), "--skip-cargo-metadata")
            self.assertEqual(res4.returncode, 1)
            self.assertEqual(json.loads(res4.stdout)["errorCode"], "ERR-DEP-F4-POLICY-WEAKENED-001")

    def test_03_adversarial_source_and_build_script_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f4_src_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Production source invokes Command::new("ffmpeg").
            r1 = Path(tmp) / "r_proc"
            shutil.copytree(base, r1)
            (r1 / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                'use std::process::Command;\npub fn sneak() { let _ = Command::new("ffmpeg"); }\n',
                encoding="utf-8",
            )
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-F4-SOURCE-LEAK-001")

            # 2. Production source references quarantined LabOracleExecutor.
            r2 = Path(tmp) / "r_sym"
            shutil.copytree(base, r2)
            (r2 / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                "pub fn sneak(_x: LabOracleExecutor) {}\n",
                encoding="utf-8",
            )
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-F4-SOURCE-LEAK-001")

            # 3. Build script links onnxruntime native library.
            r3 = Path(tmp) / "r_build"
            shutil.copytree(base, r3)
            (r3 / "crates" / "fss-core" / "build.rs").write_text(
                'fn main() { println!("cargo:rustc-link-lib=onnxruntime"); }\n',
                encoding="utf-8",
            )
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-F4-BUILD-LEAK-001")

    def test_04_adversarial_classification_partition_mirror_and_census_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f4_drift_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Multiply-classify DEP-LAB-001 into F4 + F2.
            r1 = Path(tmp) / "r_multi"
            shutil.copytree(base, r1)
            dp = r1 / "architecture" / "dependencies.json"
            doc = json.loads(dp.read_text(encoding="utf-8"))
            for row in doc["dependencies"]:
                if row["id"] == "DEP-LAB-001":
                    row["constitutionClasses"] = ["DEP-CLASS-F4", "DEP-CLASS-F2"]
            dp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-F4-MULTI-CLASSIFIED-001")

            # 2. Place F4 oracle inside production [fundamental], [in_house], and [asupersync_closure] buckets.
            r2 = Path(tmp) / "r_bucket"
            shutil.copytree(base, r2)
            ap = r2 / "architecture" / "dependency_allowlist.toml"
            ap.write_text(ap.read_text(encoding="utf-8").replace('"zmij"]', '"zmij", "ffmpeg"]'), encoding="utf-8")
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-F4-MULTI-CLASSIFIED-001")

            r2b = Path(tmp) / "r_bucket_in_house"
            shutil.copytree(base, r2b)
            ap2b = r2b / "architecture" / "dependency_allowlist.toml"
            ap2b.write_text(ap2b.read_text(encoding="utf-8").replace('"asupersync",\n', '"asupersync", "ffmpeg",\n', 1), encoding="utf-8")
            res2b = run_cli("verify", "--authority", "test", "--repo-root", str(r2b), "--skip-cargo-metadata")
            self.assertEqual(res2b.returncode, 1)
            self.assertEqual(json.loads(res2b.stdout)["errorCode"], "ERR-DEP-F4-MULTI-CLASSIFIED-001")

            r2c = Path(tmp) / "r_bucket_closure"
            shutil.copytree(base, r2c)
            ap2c = r2c / "architecture" / "dependency_allowlist.toml"
            ap2c.write_text(ap2c.read_text(encoding="utf-8").replace('  "aead",\n', '  "aead",\n  "pytorch",\n', 1), encoding="utf-8")
            res2c = run_cli("verify", "--authority", "test", "--repo-root", str(r2c), "--skip-cargo-metadata")
            self.assertEqual(res2c.returncode, 1)
            self.assertEqual(json.loads(res2c.stdout)["errorCode"], "ERR-DEP-F4-MULTI-CLASSIFIED-001")

            # 3. Root/docs DEPENDENCY_CONSTITUTION.md mirror drift.
            r3 = Path(tmp) / "r_mirror"
            shutil.copytree(base, r3)
            with (r3 / "DEPENDENCY_CONSTITUTION.md").open("a", encoding="utf-8") as fh:
                fh.write("\n<!-- drifted -->\n")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-F4-CONSTITUTION-DRIFT-001")

            # 4. Missing census record for an F4 oracle.
            r4 = Path(tmp) / "r_census"
            shutil.copytree(base, r4)
            cp = r4 / "docs" / "source_census_registry.json"
            cdoc = json.loads(cp.read_text(encoding="utf-8"))
            cdoc["laboratoryOracles"] = [x for x in cdoc["laboratoryOracles"] if x.get("oracle") != "ffmpeg"]
            cp.write_text(json.dumps(cdoc, indent=2), encoding="utf-8")
            res4 = run_cli("verify", "--authority", "test", "--repo-root", str(r4), "--skip-cargo-metadata")
            self.assertEqual(res4.returncode, 1)
            self.assertEqual(json.loads(res4.stdout)["errorCode"], "ERR-DEP-F4-CENSUS-GAP-001")

            # 5. Misaligned registryRow between census and dependency_allowlist.toml.
            r5 = Path(tmp) / "r_census_row"
            shutil.copytree(base, r5)
            cp5 = r5 / "docs" / "source_census_registry.json"
            cdoc5 = json.loads(cp5.read_text(encoding="utf-8"))
            for x in cdoc5["laboratoryOracles"]:
                if x.get("oracle") == "ffmpeg":
                    x["registryRow"] = "DEP-ORACLE-001"
            cp5.write_text(json.dumps(cdoc5, indent=2), encoding="utf-8")
            res5 = run_cli("verify", "--authority", "test", "--repo-root", str(r5), "--skip-cargo-metadata")
            self.assertEqual(res5.returncode, 1)
            self.assertEqual(json.loads(res5.stdout)["errorCode"], "ERR-DEP-F4-MISCLASSIFIED-001")

    def test_05_authority_stale_cancel_secret_redaction_and_bundle_tamper(self) -> None:
        # 1. Blank authority refused fail-closed.
        ru = run_cli("verify", "--authority", "   ")
        self.assertEqual(ru.returncode, 1)
        self.assertEqual(json.loads(ru.stdout)["errorCode"], "ERR-DEP-F4-UNAUTHORIZED-001")

        # 2. Stale generation lease refused fail-closed.
        rs = run_cli("verify", "--authority", "auth", "--generation", "2", "--expected-generation", "3")
        self.assertEqual(rs.returncode, 1)
        self.assertEqual(json.loads(rs.stdout)["errorCode"], "ERR-DEP-F4-STALE-GENERATION-001")

        # 3. Cooperative cancellation stops cleanly without claiming pass.
        rc = run_cli("verify", "--authority", "auth", "--cancel-after-phase", "2", "--skip-cargo-metadata")
        self.assertEqual(rc.returncode, 1)
        self.assertEqual(json.loads(rc.stdout)["verdict"], "cancelled")

        with tempfile.TemporaryDirectory(prefix="dep_f4_sec_") as tmp:
            # 4. Secret redaction across all 6 bundle files & tamper/traversal/symlink refusal.
            bdir = Path(tmp) / "bundle"
            tok = "sk_live_DEPF4SECRET11223344"
            res = run_cli("verify", "--authority", f"Bearer {tok}", "--skip-cargo-metadata", "--bundle-dir", str(bdir))
            self.assertEqual(res.returncode, 0, msg=res.stdout)
            for fname in ("report.json", "summary.md", "events.jsonl", "oracle_catalog.json", "closure_scan.json", "manifest.json"):
                self.assertNotIn(tok, (bdir / fname).read_text(encoding="utf-8"), fname)
            self.assertEqual(run_cli("verify-bundle", str(bdir)).returncode, 0)

            # Tamper summary.md -> verify-bundle fails.
            (bdir / "summary.md").write_text("# tampered\n", encoding="utf-8")
            self.assertEqual(run_cli("verify-bundle", str(bdir)).returncode, 1)

            # Path traversal in manifest -> verify-bundle fails.
            mpath = bdir / "manifest.json"
            mdoc = json.loads(mpath.read_text(encoding="utf-8"))
            mdoc["files"][0]["path"] = "../escape.json"
            mpath.write_text(json.dumps(mdoc, indent=2), encoding="utf-8")
            vt = run_cli("verify-bundle", str(bdir))
            self.assertEqual(vt.returncode, 1)
            self.assertIn("unsafe or escaping bundle path", vt.stdout)


if __name__ == "__main__":
    unittest.main()
