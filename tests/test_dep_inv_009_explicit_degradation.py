#!/usr/bin/env python3
"""Unit and adversarial fixture closure tests for DEP-INV-009 (fss-x4a.30.88.14)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "dep_inv_009_explicit_degradation_verifier.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dep_inv_009_explicit_degradation_verifier as mod  # noqa: E402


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
        "architecture/franken_imports.json",
        "crates/fss-core/Cargo.toml",
        "crates/fss-core/src/outcome.rs",
        "crates/fss-core/src/media_pressure.rs",
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    (dst / "crates" / "fss-core" / "src" / "lib.rs").write_text(
        '#![forbid(unsafe_code)]\npub const DOC: &str = "rusqlite and reqwest are forbidden";\npub fn ok() -> u8 { 1 }\n',
        encoding="utf-8",
    )


class TestDepInv009ExplicitDegradation(unittest.TestCase):
    def test_01_live_repo_passes_with_real_cargo_metadata_and_bundle_verified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv009_live_") as tmp:
            bdir = Path(tmp) / "bundle"
            r1 = run_cli(
                "verify",
                "--authority", "qual-dep-inv-009-live",
                "--generation", "9",
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["verdict"], "pass")
            self.assertEqual(doc["terminalState"], "completed")
            self.assertEqual(doc["findings"], [])
            self.assertEqual(doc["degradationContracts"]["importRecordCount"], 47)
            self.assertTrue(doc["degradationContracts"]["outcomeContractVerified"])
            self.assertTrue(doc["degradationContracts"]["pressureLadderVerified"])
            self.assertTrue(doc["closureScan"]["metadataExecuted"])
            self.assertGreater(doc["closureScan"]["metadataPackageCount"], 10)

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

    def test_02_adversarial_ecosystem_substitute_crates_and_metadata_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv009_sub_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            self.assertEqual(run_cli("verify", "--authority", "test", "--repo-root", str(base), "--skip-cargo-metadata").returncode, 0)

            for bad_sub in ("rusqlite", "tantivy", "petgraph", "reqwest", "ratatui", "clap"):
                rd = Path(tmp) / f"sub_{bad_sub}"
                shutil.copytree(base, rd)
                with (rd / "Cargo.lock").open("a", encoding="utf-8") as fh:
                    fh.write(f'\n[[package]]\nname = "{bad_sub}"\nversion = "1.0.0"\n')
                res = run_cli("verify", "--authority", "test", "--repo-root", str(rd), "--skip-cargo-metadata")
                self.assertEqual(res.returncode, 1, msg=bad_sub)
                self.assertEqual(json.loads(res.stdout)["errorCode"], "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001")

            # Feature-flag sneak-in of rusqlite when frankensqlite is absent.
            rf = Path(tmp) / "sub_feat"
            shutil.copytree(base, rf)
            with (rf / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\nfallback-sqlite = ["dep:rusqlite"]\n')
            resf = run_cli("verify", "--authority", "test", "--repo-root", str(rf), "--skip-cargo-metadata")
            self.assertEqual(resf.returncode, 1)
            self.assertEqual(json.loads(resf.stdout)["errorCode"], "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001")

            # Cargo metadata resolved substitute.
            meta_bad = Path(tmp) / "meta_bad.json"
            meta_bad.write_text(json.dumps({"packages": [{"name": "petgraph", "version": "0.6.5", "dependencies": []}]}), encoding="utf-8")
            resm = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--metadata-json", str(meta_bad))
            self.assertEqual(resm.returncode, 1)
            self.assertEqual(json.loads(resm.stdout)["errorCode"], "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001")

    def test_03_adversarial_runtime_fetch_and_source_substitute_bindings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv009_fetch_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Production source spawns `cargo` or `pip` or `curl` to fetch a missing tool/substitute.
            for tool in ("cargo", "pip", "curl"):
                rd = Path(tmp) / f"fetch_{tool}"
                shutil.copytree(base, rd)
                (rd / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                    f'use std::process::Command;\npub fn fallback() {{ let _ = Command::new("{tool}"); }}\n',
                    encoding="utf-8",
                )
                res = run_cli("verify", "--authority", "test", "--repo-root", str(rd), "--skip-cargo-metadata")
                self.assertEqual(res.returncode, 1, msg=tool)
                self.assertEqual(json.loads(res.stdout)["errorCode"], "ERR-DEP-INV-009-RUNTIME-FETCH-001")

            # 2. Production source binds rusqlite.
            r_bind = Path(tmp) / "bind_sub"
            shutil.copytree(base, r_bind)
            (r_bind / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                "use rusqlite::Connection;\npub fn fallback() {}\n",
                encoding="utf-8",
            )
            res_b = run_cli("verify", "--authority", "test", "--repo-root", str(r_bind), "--skip-cargo-metadata")
            self.assertEqual(res_b.returncode, 1)
            self.assertEqual(json.loads(res_b.stdout)["errorCode"], "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001")

            # 3. Build script downloads substitute over HTTPS.
            r_bs = Path(tmp) / "build_fetch"
            shutil.copytree(base, r_bs)
            (r_bs / "crates" / "fss-core" / "build.rs").write_text(
                'fn main() { let _ = "https://example.invalid/substitute.tar.gz"; }\n',
                encoding="utf-8",
            )
            res_bs = run_cli("verify", "--authority", "test", "--repo-root", str(r_bs), "--skip-cargo-metadata")
            self.assertEqual(res_bs.returncode, 1)
            self.assertEqual(json.loads(res_bs.stdout)["errorCode"], "ERR-DEP-INV-009-RUNTIME-FETCH-001")

    def test_04_adversarial_missing_reference_fallback_and_mirror_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv009_drift_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Strip referenceModel from a franken_imports.json sibling record -> fail closed!
            r1 = Path(tmp) / "r_imp"
            shutil.copytree(base, r1)
            ip = r1 / "architecture" / "franken_imports.json"
            idoc = json.loads(ip.read_text(encoding="utf-8"))
            idoc["imports"][0]["referenceModel"] = ""
            ip.write_text(json.dumps(idoc, indent=2), encoding="utf-8")
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001")

            # 2. Remove FSS-004 outcome.rs -> fail closed!
            r2 = Path(tmp) / "r_out"
            shutil.copytree(base, r2)
            (r2 / "crates" / "fss-core" / "src" / "outcome.rs").unlink()
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001")

            # 3. Root vs docs DEPENDENCY_CONSTITUTION.md drift.
            r3 = Path(tmp) / "r_mir"
            shutil.copytree(base, r3)
            with (r3 / "DEPENDENCY_CONSTITUTION.md").open("a", encoding="utf-8") as fh:
                fh.write("\n<!-- drifted -->\n")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-INV-009-MIRROR-DRIFT-001")

    def test_05_authority_stale_cancel_redaction_and_bundle_tamper(self) -> None:
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "   ").stdout)["errorCode"],
            "ERR-DEP-INV-009-UNAUTHORIZED-001",
        )
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "a", "--generation", "1", "--expected-generation", "2").stdout)["errorCode"],
            "ERR-DEP-INV-009-STALE-GENERATION-001",
        )
        rc = run_cli("verify", "--authority", "a", "--cancel-after-phase", "1", "--skip-cargo-metadata")
        self.assertEqual(rc.returncode, 1)
        self.assertEqual(json.loads(rc.stdout)["verdict"], "cancelled")

        with tempfile.TemporaryDirectory(prefix="dep_inv009_sec_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            bdir = Path(tmp) / "bundle"
            tok = "sk_live_DEPINV009SECRET3322"
            res = run_cli("verify", "--authority", f"Bearer {tok}", "--repo-root", str(base), "--skip-cargo-metadata", "--bundle-dir", str(bdir))
            self.assertEqual(res.returncode, 0, msg=res.stdout)
            for fname in ("report.json", "summary.md", "events.jsonl", "degradation_contracts.json", "closure_scan.json", "manifest.json"):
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
