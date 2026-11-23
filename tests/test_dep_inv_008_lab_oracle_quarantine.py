#!/usr/bin/env python3
"""Unit and adversarial fixture closure tests for DEP-INV-008 (fss-x4a.30.88.13)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "dep_inv_008_lab_oracle_quarantine_verifier.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dep_inv_008_lab_oracle_quarantine_verifier as mod  # noqa: E402


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def build_minimal_clean_repo(dst: Path) -> None:
    for rel in (
        "Cargo.toml",
        "Cargo.lock",
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_constitution.json",
        "architecture/dependency_allowlist.toml",
        "crates/fss-runtime/Cargo.toml",
        "crates/fss-runtime/src/lib.rs",
        "crates/fss-runtime/src/lab.rs",
        "crates/fss-core/Cargo.toml",
        "scripts/lab_media_differential_runner.py",
        "scripts/model_differential_oracle.py",
        "scripts/lab_oracle_absence.py",
        "scripts/foreign_model_runtime_absence.py",
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    (dst / "crates" / "fss-core" / "src").mkdir(parents=True, exist_ok=True)
    (dst / "crates" / "fss-core" / "src" / "lib.rs").write_text(
        '#![forbid(unsafe_code)]\npub const MODEL_LABEL: &str = "opencv-lab-reference";\npub fn ok() -> u8 { 1 }\n',
        encoding="utf-8",
    )


class TestDepInv008LabOracleQuarantine(unittest.TestCase):
    def test_01_live_repo_passes_with_real_cargo_metadata_and_bundle_verified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv008_live_") as tmp:
            bdir = Path(tmp) / "bundle"
            r1 = run_cli(
                "verify",
                "--authority", "qual-dep-inv-008-live",
                "--generation", "8",
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["verdict"], "pass")
            self.assertEqual(doc["terminalState"], "completed")
            self.assertEqual(doc["findings"], [])
            self.assertTrue(doc["quarantineAudit"]["labOracleFeatureDefaultOff"])
            self.assertTrue(doc["quarantineAudit"]["labModuleTaintSymbolsPresent"])
            self.assertTrue(doc["quarantineAudit"]["labModuleZeroEffectAuthority"])
            self.assertTrue(doc["closureScan"]["metadataExecuted"])
            self.assertGreater(doc["closureScan"]["metadataPackageCount"], 10)
            self.assertEqual(len(doc["shippedHarnesses"]["harnesses"]), 4)

            vb = run_cli("verify-bundle", str(bdir))
            self.assertEqual(vb.returncode, 0, msg=vb.stdout + vb.stderr)
            vb_doc = json.loads(vb.stdout)
            self.assertEqual(vb_doc["verdict"], "pass")
            self.assertEqual(vb_doc["bundleVerdict"], "pass")
            self.assertEqual(vb_doc["verifiedFiles"], 5)

            for surf in ("json", "cli", "mcp", "human"):
                rendered = mod.format_surface(doc, surf)
                if surf == "mcp":
                    self.assertEqual(json.loads(rendered)["verdict"], "pass")
                elif surf == "cli":
                    self.assertIn("verdict=pass", rendered)
                elif surf == "human":
                    self.assertIn("[PASS]", rendered)

    def test_02_adversarial_hidden_fallback_processes_ffi_and_effect_authority(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv008_fb_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            self.assertEqual(run_cli("verify", "--authority", "test", "--repo-root", str(base), "--skip-cargo-metadata").returncode, 0)

            # 1. Hidden Python model server / FFmpeg / browser-capture fallback in production Rust.
            for label, cmd_str in (
                ("triton", 'Command::new("tritonserver")'),
                ("ffmpeg", 'Command::new("ffmpeg")'),
                ("python3", 'Command::new("python3")'),
                ("playwright", 'Command::new("playwright")'),
            ):
                rd = Path(tmp) / f"fb_{label}"
                shutil.copytree(base, rd)
                (rd / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                    f"use std::process::Command;\npub fn fallback() {{ let _ = {cmd_str}; }}\n",
                    encoding="utf-8",
                )
                res = run_cli("verify", "--authority", "test", "--repo-root", str(rd), "--skip-cargo-metadata")
                self.assertEqual(res.returncode, 1, msg=label)
                self.assertEqual(json.loads(res.stdout)["errorCode"], "ERR-DEP-INV-008-HIDDEN-FALLBACK-001")

            # 2. Native FFI extern "C" block & dynamic loading in production Rust.
            r_ffi = Path(tmp) / "r_ffi"
            shutil.copytree(base, r_ffi)
            (r_ffi / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                'extern "C" { fn vendor_sdk_init(); }\n',
                encoding="utf-8",
            )
            res_ffi = run_cli("verify", "--authority", "test", "--repo-root", str(r_ffi), "--skip-cargo-metadata")
            self.assertEqual(res_ffi.returncode, 1)
            self.assertEqual(json.loads(res_ffi.stdout)["errorCode"], "ERR-DEP-INV-008-NATIVE-FFI-001")

            # 3. Granting effect authority inside crates/fss-runtime/src/lab.rs -> refused!
            r_eff = Path(tmp) / "r_eff"
            shutil.copytree(base, r_eff)
            with (r_eff / "crates" / "fss-runtime" / "src" / "lab.rs").open("a", encoding="utf-8") as fh:
                fh.write("\nfn sneaky(_c: TwoPhaseEffectCoordinator) {}\n")
            res_eff = run_cli("verify", "--authority", "test", "--repo-root", str(r_eff), "--skip-cargo-metadata")
            self.assertEqual(res_eff.returncode, 1)
            self.assertEqual(json.loads(res_eff.stdout)["errorCode"], "ERR-DEP-INV-008-EFFECT-AUTHORITY-001")

    def test_03_adversarial_default_release_and_feature_escalations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv008_rel_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Hidden feature fallback activating onnxruntime in fss-core Cargo.toml.
            r1 = Path(tmp) / "r_feat"
            shutil.copytree(base, r1)
            with (r1 / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\nfallback-ort = ["dep:onnxruntime"]\n')
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-INV-008-HIDDEN-FALLBACK-001")

            # 2. Enabling lab-oracle via feature escalation in another crate.
            r2 = Path(tmp) / "r_lab_feat"
            shutil.copytree(base, r2)
            with (r2 / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\nprod-lab = ["fss-runtime/lab-oracle"]\n')
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-INV-008-FEATURE-ESCALATION-001")

            # 3. Resolved cargo metadata containing cudarc / ort.
            meta_bad = Path(tmp) / "meta_bad.json"
            meta_bad.write_text(
                json.dumps({"packages": [{"name": "cudarc", "version": "0.12.0", "dependencies": []}]}),
                encoding="utf-8",
            )
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--metadata-json", str(meta_bad))
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-INV-008-RELEASE-LEAK-001")

            # 4. Build script linking native CUDA / OpenCV library.
            r4 = Path(tmp) / "r_build"
            shutil.copytree(base, r4)
            (r4 / "crates" / "fss-core" / "build.rs").write_text(
                'fn main() { println!("cargo:rustc-link-lib=opencv_core"); }\n',
                encoding="utf-8",
            )
            res4 = run_cli("verify", "--authority", "test", "--repo-root", str(r4), "--skip-cargo-metadata")
            self.assertEqual(res4.returncode, 1)
            self.assertEqual(json.loads(res4.stdout)["errorCode"], "ERR-DEP-INV-008-NATIVE-FFI-001")

    def test_04_adversarial_constitution_policy_mirror_and_harness_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv008_drift_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Weaken foreign_runtime_production_boundary_allowed = true.
            r1 = Path(tmp) / "r_pol"
            shutil.copytree(base, r1)
            ap = r1 / "architecture" / "dependency_allowlist.toml"
            ap.write_text(ap.read_text(encoding="utf-8").replace("foreign_runtime_production_boundary_allowed = false", "foreign_runtime_production_boundary_allowed = true"), encoding="utf-8")
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-INV-008-POLICY-DRIFT-001")

            # 2. Root vs docs DEPENDENCY_CONSTITUTION.md drift.
            r2 = Path(tmp) / "r_mirror"
            shutil.copytree(base, r2)
            with (r2 / "DEPENDENCY_CONSTITUTION.md").open("a", encoding="utf-8") as fh:
                fh.write("\n<!-- drifted -->\n")
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-INV-008-MIRROR-DRIFT-001")

            # 3. Strip taint marker from shipped lab_media_differential_runner.py.
            r3 = Path(tmp) / "r_harness"
            shutil.copytree(base, r3)
            hp = r3 / "scripts" / "lab_media_differential_runner.py"
            hp.write_text(hp.read_text(encoding="utf-8").replace("lab:tainted:untrusted_comparator", "trusted_production"), encoding="utf-8")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-INV-008-HARNESS-DRIFT-001")

    def test_05_authority_stale_cancel_redaction_and_bundle_tamper(self) -> None:
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "   ").stdout)["errorCode"],
            "ERR-DEP-INV-008-UNAUTHORIZED-001",
        )
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "a", "--generation", "1", "--expected-generation", "2").stdout)["errorCode"],
            "ERR-DEP-INV-008-STALE-GENERATION-001",
        )
        rc = run_cli("verify", "--authority", "a", "--cancel-after-phase", "2", "--skip-cargo-metadata")
        self.assertEqual(rc.returncode, 1)
        self.assertEqual(json.loads(rc.stdout)["verdict"], "cancelled")

        with tempfile.TemporaryDirectory(prefix="dep_inv008_sec_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            bdir = Path(tmp) / "bundle"
            tok = "sk_live_DEPINV008SECRET7766"
            res = run_cli("verify", "--authority", f"Bearer {tok}", "--repo-root", str(base), "--skip-cargo-metadata", "--bundle-dir", str(bdir))
            self.assertEqual(res.returncode, 0, msg=res.stdout)
            for fname in ("report.json", "summary.md", "events.jsonl", "quarantine_audit.json", "closure_scan.json", "manifest.json"):
                self.assertNotIn(tok, (bdir / fname).read_text(encoding="utf-8"), fname)
            self.assertEqual(run_cli("verify-bundle", str(bdir)).returncode, 0)

            (bdir / "summary.md").write_text("# tampered\n", encoding="utf-8")
            self.assertEqual(run_cli("verify-bundle", str(bdir)).returncode, 1)

            mpath = bdir / "manifest.json"
            mdoc = json.loads(mpath.read_text(encoding="utf-8"))
            mdoc["files"][0]["path"] = "../escape.json"
            mpath.write_text(json.dumps(mdoc, indent=2), encoding="utf-8")
            vt = run_cli("verify-bundle", str(bdir))
            self.assertEqual(vt.returncode, 1)
            self.assertIn("unsafe or escaping bundle path", vt.stdout)


if __name__ == "__main__":
    unittest.main()
