#!/usr/bin/env python3
"""Unit, adversarial trigger/fallback/overclaim/recovery, bundle, and live-repo tests for RISK-009 (fss-x4a.3.9)."""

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

import risk_009_pure_rust_scope_verifier as v  # noqa: E402


def make_synthetic_risk009_repo(base: Path) -> Path:
    repo = base / "repo"
    for rel in (
        "architecture/risk_crosswalk.json",
        "registries/RISKS.md",
        "architecture/claims.json",
        "architecture/model_runtime_registry.json",
        "registries/MODELS.md",
        "MODEL_REGISTRY.md",
        "architecture/dependency_allowlist.toml",
        "rust-toolchain.toml",
    ):
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)

    (repo / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "fss-codec-mjpeg"\nversion = "0.0.1"\n',
        encoding="utf-8",
    )
    for entry in v.PURE_RUST_MEDIA_MODEL_CRATES:
        src = repo / "crates" / entry["crate"] / "src"
        src.mkdir(parents=True, exist_ok=True)
        (src / "lib.rs").write_text("#![forbid(unsafe_code)]\npub fn reference_kernel() {}\n", encoding="utf-8")
    return repo


class Risk009LiveRepositoryTests(unittest.TestCase):
    def test_live_repo_passes_narrow_gate_120_posture_with_deterministic_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            rc1 = v.main([
                "verify",
                "--authority", "unittest-live-risk-009",
                "--generation", "9",
                "--expected-generation", "9",
                "--bundle-dir", str(b1),
                "--surface", "json",
            ])
            rc2 = v.main([
                "verify",
                "--authority", "unittest-live-risk-009",
                "--generation", "9",
                "--expected-generation", "9",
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
            self.assertEqual(rep["gate120Posture"], "narrow_pass_with_explicit_exclusions")
            self.assertEqual(rep["resourceCosts"]["cratesAudited"], 7)
            self.assertEqual(rep["scopeMatrixSummary"]["operatorIrVersionCount"], 2)
            self.assertEqual(rep["scopeMatrixSummary"]["candidateModelCount"], 12)
            self.assertEqual(rep["scopeMatrixSummary"]["productionAdmittedModelCount"], 0)
            self.assertEqual(rep["scopeMatrixSummary"]["releaseExclusionCount"], 2)
            self.assertEqual(rep["resourceCosts"]["protectedMediaLogged"], 0)

            ok, doc = v.verify_bundle(b1)
            self.assertTrue(ok, doc)
            self.assertEqual(doc["verdict"], "pass")


class Risk009AdversarialTriggerAndRecoveryTests(unittest.TestCase):
    def _run(self, repo: Path, extra_args: list[str] | None = None) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            argv = [
                "verify",
                "--authority", "unittest-adv",
                "--repo-root", str(repo),
                "--generation", "1",
                "--bundle-dir", str(bdir),
                "--surface", "json",
            ]
            if extra_args:
                argv.extend(extra_args)
            rc = v.main(argv)
            rep = json.loads((bdir / "report.json").read_text(encoding="utf-8"))
            return rc, rep

    def test_detects_foreign_fallback_unsafe_island_overclaim_and_recovers_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_risk009_repo(Path(td))
            # Nominal synthetic passes
            rc_clean, rep_clean = self._run(repo)
            self.assertEqual(rc_clean, 0, rep_clean["findings"])

            # Fault 1: inject ffmpeg fallback + libloading + remove forbid(unsafe_code) + Cargo.lock ort
            (repo / "crates" / "fss-codec-h264" / "src" / "lib.rs").write_text(
                'pub fn fallback() { let _ = std::process::Command::new("ffmpeg"); let _ = libloading::Library::new("x"); }\n',
                encoding="utf-8",
            )
            with (repo / "Cargo.lock").open("a", encoding="utf-8") as fh:
                fh.write('\n[[package]]\nname = "ort"\nversion = "2.0.0"\n')

            rc_bad, rep_bad = self._run(repo, extra_args=["--claim", "production_threat_detection_yolox_nano"])
            self.assertNotEqual(rc_bad, 0)
            self.assertEqual(rep_bad["gate120Posture"], "blocked_by_risk_009_trigger")
            codes = {f["code"] for f in rep_bad["findings"]}
            self.assertIn("ERR-RISK-009-FOREIGN-CRATE-IN-LOCK-001", codes)
            self.assertIn("ERR-RISK-009-CRATE-MISSING-FORBID-UNSAFE-001", codes)
            self.assertIn("ERR-RISK-009-FOREIGN-SUBPROCESS-FALLBACK-001", codes)
            self.assertIn("ERR-RISK-009-DYNAMIC-LOAD-FALLBACK-001", codes)
            self.assertIn("ERR-RISK-009-CLAIM-OVERREACH-REFUSED-001", codes)

            # Recovery: quarantine/remove foreign fallback, restore forbid(unsafe_code), drop excluded claim -> pass!
            (repo / "crates" / "fss-codec-h264" / "src" / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\npub fn reference_kernel() {}\n",
                encoding="utf-8",
            )
            (repo / "Cargo.lock").write_text(
                'version = 4\n\n[[package]]\nname = "fss-codec-mjpeg"\nversion = "0.0.1"\n',
                encoding="utf-8",
            )
            rc_rec, rep_rec = self._run(repo)
            self.assertEqual(rc_rec, 0, rep_rec["findings"])
            self.assertEqual(rep_rec["gate120Posture"], "narrow_pass_with_explicit_exclusions")

    def test_unauthorized_stale_cancel_and_bundle_tamper_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_risk009_repo(Path(td))
            b1 = Path(td) / "unauth"
            self.assertEqual(v.main(["verify", "--authority", "", "--repo-root", str(repo), "--bundle-dir", str(b1)]), 1)
            self.assertEqual(json.loads((b1 / "report.json").read_text())["terminalState"], "unauthorized")

            b2 = Path(td) / "stale"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--generation", "1", "--expected-generation", "9", "--bundle-dir", str(b2)]), 1)
            self.assertEqual(json.loads((b2 / "report.json").read_text())["terminalState"], "stale_generation")

            b3 = Path(td) / "cancel"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--cancel-after-phase", "1", "--bundle-dir", str(b3)]), 1)
            self.assertEqual(json.loads((b3 / "report.json").read_text())["terminalState"], "cancelled")

            b4 = Path(td) / "good"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--bundle-dir", str(b4)]), 0)
            tampered = Path(td) / "tampered"
            shutil.copytree(b4, tampered)
            (tampered / "residual_exposure.json").write_text('{"tampered":true}\n', encoding="utf-8")
            ok_t, doc_t = v.verify_bundle(tampered)
            self.assertFalse(ok_t)
            self.assertTrue(any("sha256" in e or "byte length" in e for e in doc_t["errors"]))


if __name__ == "__main__":
    unittest.main()
