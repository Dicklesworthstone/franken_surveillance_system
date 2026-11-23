#!/usr/bin/env python3
"""Unit and adversarial fixture closure tests for DEP-CLASS-F3 (fss-x4a.30.88.19)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "dep_class_f3_verifier.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dep_class_f3_verifier as mod  # noqa: E402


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
        "architecture/dependencies.json",
        "architecture/dependency_allowlist.toml",
        "registries/DEPENDENCIES.md",
        "crates/fss-core/Cargo.toml",
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    (dst / "crates" / "fss-core" / "src").mkdir(parents=True, exist_ok=True)
    (dst / "crates" / "fss-core" / "src" / "lib.rs").write_text(
        '#![forbid(unsafe_code)]\n// serde must not define durable bytes\npub fn ok() -> u8 { 1 }\n',
        encoding="utf-8",
    )


class TestDepClassF3Fundamental(unittest.TestCase):
    def test_01_live_repo_passes_with_real_cargo_metadata_and_bundle_verified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_live_") as tmp:
            bdir = Path(tmp) / "bundle"
            r1 = run_cli(
                "verify",
                "--authority", "qual-dep-class-f3-live",
                "--generation", "3",
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["verdict"], "pass")
            self.assertEqual(doc["terminalState"], "completed")
            self.assertEqual(doc["findings"], [])
            self.assertEqual(len(doc["catalog"]["f3RegistryRows"]), 3)
            self.assertIn("fss-ndxis", doc["catalog"]["pendingOwnerDecisions"])
            self.assertIn("thiserror", doc["catalog"]["resolvedDrifts"])
            self.assertTrue(doc["closureScan"]["metadataExecuted"])
            self.assertGreater(doc["closureScan"]["metadataPackageCount"], 10)
            self.assertEqual(doc["closureScan"]["unclassifiedPackages"], [])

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
                    self.assertIn("pending=fss-ndxis", rendered)
                elif surf == "human":
                    self.assertIn("[PASS]", rendered)

    def test_02_adversarial_unclassified_and_forbidden_crates_in_lock_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_lock_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            self.assertEqual(run_cli("verify", "--authority", "test", "--repo-root", str(base), "--skip-cargo-metadata").returncode, 0)

            # 1. Inject unclassified convenience crate (`clap`) into Cargo.lock.
            r1 = Path(tmp) / "r_unclass"
            shutil.copytree(base, r1)
            with (r1 / "Cargo.lock").open("a", encoding="utf-8") as fh:
                fh.write('\n[[package]]\nname = "clap"\nversion = "4.5.0"\n')
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-F3-UNCLASSIFIED-CRATE-001")

            # 2. Inject forbidden crate (`reqwest`) into resolved cargo metadata.
            meta_bad = Path(tmp) / "meta_bad.json"
            meta_bad.write_text(json.dumps({"packages": [{"name": "reqwest", "version": "0.12.0"}]}), encoding="utf-8")
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--metadata-json", str(meta_bad))
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-F3-FORBIDDEN-CRATE-001")

    def test_03_adversarial_serde_durable_bytes_default_features_and_drift008(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_serde_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Derive Serialize inside durable-format crate fss-core -> refused!
            r1 = Path(tmp) / "r_serde_durable"
            shutil.copytree(base, r1)
            (r1 / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                "#[derive(serde::Serialize, serde::Deserialize)]\npub struct BadLedgerRow(u64);\n",
                encoding="utf-8",
            )
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-F3-SERDE-DURABLE-001")

            # 2. Direct thiserror dependency in fss-core Cargo.toml (DRIFT-008 violation).
            r2 = Path(tmp) / "r_thiserror"
            shutil.copytree(base, r2)
            with (r2 / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[dependencies]\nthiserror = "2.0"\n')
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-F3-UNADMITTED-EXCEPTION-001")

            # 3. Direct serde without default-features = false.
            r3 = Path(tmp) / "r_serde_def"
            shutil.copytree(base, r3)
            with (r3 / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[dependencies]\nserde = "1.0"\n')
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-F3-DEFAULT-FEATURES-001")

    def test_04_adversarial_multi_class_exception_promotion_and_pending_erasure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_drift_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Multiply-classify DEP-FUND-001 into F3 + F4.
            r1 = Path(tmp) / "r_multi"
            shutil.copytree(base, r1)
            dp = r1 / "architecture" / "dependencies.json"
            doc = json.loads(dp.read_text(encoding="utf-8"))
            for row in doc["dependencies"]:
                if row["id"] == "DEP-FUND-001":
                    row["constitutionClasses"] = ["DEP-CLASS-F3", "DEP-CLASS-F4"]
            dp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-F3-MULTI-CLASSIFIED-001")

            # 2. Silently promote unadmitted exception candidate (`blake3`) into [fundamental].
            r2 = Path(tmp) / "r_promo"
            shutil.copytree(base, r2)
            ap = r2 / "architecture" / "dependency_allowlist.toml"
            ap.write_text(ap.read_text(encoding="utf-8").replace('"zmij"]', '"zmij", "blake3"]'), encoding="utf-8")
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-F3-UNADMITTED-EXCEPTION-001")

            # 3. Erase pending owner decision fss-ndxis.
            r3 = Path(tmp) / "r_pend"
            shutil.copytree(base, r3)
            ap3 = r3 / "architecture" / "dependency_allowlist.toml"
            txt3 = ap3.read_text(encoding="utf-8")
            ap3.write_text(txt3.split("[pending_owner_decisions.fss-ndxis]")[0], encoding="utf-8")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-F3-PENDING-DECISION-ERASED-001")

            # 4. Root vs docs DEPENDENCY_CONSTITUTION.md drift.
            r4 = Path(tmp) / "r_mir"
            shutil.copytree(base, r4)
            with (r4 / "DEPENDENCY_CONSTITUTION.md").open("a", encoding="utf-8") as fh:
                fh.write("\n<!-- drifted -->\n")
            res4 = run_cli("verify", "--authority", "test", "--repo-root", str(r4), "--skip-cargo-metadata")
            self.assertEqual(res4.returncode, 1)
            self.assertEqual(json.loads(res4.stdout)["errorCode"], "ERR-DEP-F3-MIRROR-DRIFT-001")

    def test_05_authority_stale_cancel_redaction_and_bundle_tamper(self) -> None:
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "   ").stdout)["errorCode"],
            "ERR-DEP-F3-UNAUTHORIZED-001",
        )
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "a", "--generation", "1", "--expected-generation", "2").stdout)["errorCode"],
            "ERR-DEP-F3-STALE-GENERATION-001",
        )
        rc = run_cli("verify", "--authority", "a", "--cancel-after-phase", "1", "--skip-cargo-metadata")
        self.assertEqual(rc.returncode, 1)
        self.assertEqual(json.loads(rc.stdout)["verdict"], "cancelled")

        with tempfile.TemporaryDirectory(prefix="dep_f3_sec_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            bdir = Path(tmp) / "bundle"
            tok = "sk_live_DEPF3SECRET4411"
            res = run_cli("verify", "--authority", f"Bearer {tok}", "--repo-root", str(base), "--skip-cargo-metadata", "--bundle-dir", str(bdir))
            self.assertEqual(res.returncode, 0, msg=res.stdout)
            for fname in ("report.json", "summary.md", "events.jsonl", "f3_catalog.json", "closure_scan.json", "manifest.json"):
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
