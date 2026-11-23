#!/usr/bin/env python3
"""Unit and adversarial fixture closure tests for DEP-INV-001 (fss-x4a.30.88.6)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "dep_inv_001_async_semantics_verifier.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dep_inv_001_async_semantics_verifier as mod  # noqa: E402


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
        "crates/fss-runtime/Cargo.toml",
        "crates/fss-core/Cargo.toml",
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    shutil.copytree(REPO_ROOT / "crates" / "fss-runtime" / "src", dst / "crates" / "fss-runtime" / "src")
    (dst / "crates" / "fss-core" / "src").mkdir(parents=True, exist_ok=True)
    (dst / "crates" / "fss-core" / "src" / "lib.rs").write_text(
        '#![forbid(unsafe_code)]\n// Doc comment mentioning tokio and async-std must not false-positive.\npub const NOTE: &str = "tokio is forbidden";\npub fn ok() -> u8 { 1 }\n',
        encoding="utf-8",
    )


class TestDepInv001AsyncSemantics(unittest.TestCase):
    def test_01_live_repo_passes_with_real_cargo_metadata_and_bundle_verified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv001_live_") as tmp:
            bdir = Path(tmp) / "bundle"
            r1 = run_cli(
                "verify",
                "--authority", "qual-dep-inv-001-live",
                "--generation", "1",
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["verdict"], "pass")
            self.assertEqual(doc["terminalState"], "completed")
            self.assertEqual(doc["findings"], [])
            self.assertTrue(doc["runtimeClosure"]["metadataExecuted"])
            self.assertGreater(doc["runtimeClosure"]["metadataPackageCount"], 10)
            self.assertTrue(doc["runtimeClosure"]["asupersyncVersionsInLock"])
            self.assertTrue(doc["runtimeClosure"]["asupersyncVersionsInMetadata"])
            self.assertTrue(doc["sourceScan"]["asupersyncIntegrationDetected"])
            self.assertTrue(doc["sourceScan"]["cxAuthorityDetected"])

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
                    self.assertIn("asupersync=", rendered)
                elif surf == "human":
                    self.assertIn("[PASS]", rendered)

    def test_02_adversarial_lock_and_metadata_second_runtime_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv001_lock_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # Baseline clean snapshot passes (comments/strings mentioning tokio do NOT false-positive!).
            rc0 = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--skip-cargo-metadata")
            self.assertEqual(rc0.returncode, 0, msg=rc0.stdout)

            # 1. Inject tokio + async-io + rayon into Cargo.lock.
            for bad_pkg in ("tokio", "tokio-util", "async-io", "smol", "glommio", "monoio", "rayon"):
                rd = Path(tmp) / f"lock_{bad_pkg}"
                shutil.copytree(base, rd)
                with (rd / "Cargo.lock").open("a", encoding="utf-8") as fh:
                    fh.write(f'\n[[package]]\nname = "{bad_pkg}"\nversion = "1.0.0"\n')
                res = run_cli("verify", "--authority", "test", "--repo-root", str(rd), "--skip-cargo-metadata")
                self.assertEqual(res.returncode, 1, msg=f"failed to reject {bad_pkg}: {res.stdout}")
                self.assertEqual(json.loads(res.stdout)["errorCode"], "ERR-DEP-INV-001-RUNTIME-LEAK-001")

            # 2. Inject hidden optional tokio dependency into resolved cargo metadata for an fss-* crate.
            meta_bad = Path(tmp) / "meta_bad.json"
            meta_bad.write_text(
                json.dumps({
                    "packages": [
                        {"name": "asupersync", "version": "0.5.0", "dependencies": []},
                        {
                            "name": "fss-adapter-sneaky",
                            "version": "0.0.1",
                            "dependencies": [{"name": "tokio", "optional": True}],
                        },
                    ]
                }),
                encoding="utf-8",
            )
            res_meta = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--metadata-json", str(meta_bad))
            self.assertEqual(res_meta.returncode, 1)
            self.assertEqual(json.loads(res_meta.stdout)["errorCode"], "ERR-DEP-INV-001-FEATURE-EXECUTOR-001")

            # 3. Missing asupersync in Cargo.lock fails closed.
            r_no_as = Path(tmp) / "no_asupersync"
            shutil.copytree(base, r_no_as)
            (r_no_as / "Cargo.lock").write_text('version = 4\n[[package]]\nname = "fss-core"\nversion = "0.0.1"\n', encoding="utf-8")
            res_no_as = run_cli("verify", "--authority", "test", "--repo-root", str(r_no_as), "--skip-cargo-metadata")
            self.assertEqual(res_no_as.returncode, 1)
            self.assertEqual(json.loads(res_no_as.stdout)["errorCode"], "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001")

    def test_03_adversarial_hidden_feature_flag_and_target_executors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv001_feat_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Hidden second executor behind a Cargo feature flag even if API takes Cx.
            r1 = Path(tmp) / "r_feat"
            shutil.copytree(base, r1)
            with (r1 / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\ntokio-compat = ["dep:tokio"]\n')
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-INV-001-FEATURE-EXECUTOR-001")

            # 2. Target-specific dependency sneaking in async-std.
            r2 = Path(tmp) / "r_target"
            shutil.copytree(base, r2)
            with (r2 / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[target.\'cfg(unix)\'.dependencies]\nasync-std = "1.12"\n')
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-INV-001-RUNTIME-LEAK-001")

            # 3. Enabling default-features on asupersync fails policy check.
            r3 = Path(tmp) / "r_def"
            shutil.copytree(base, r3)
            rt_mf = r3 / "crates" / "fss-runtime" / "Cargo.toml"
            rt_mf.write_text(rt_mf.read_text(encoding="utf-8").replace("default-features = false", "default-features = true"), encoding="utf-8")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-INV-001-POLICY-DRIFT-001")

    def test_04_adversarial_production_source_second_runtime_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv001_src_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            cases = (
                ("tokio_main", '#[tokio::main]\nasync fn run() {}\n', "ERR-DEP-INV-001-SOURCE-LEAK-001"),
                ("tokio_import", "use tokio::runtime::Builder;\npub fn x() {}\n", "ERR-DEP-INV-001-SOURCE-LEAK-001"),
                ("smol_call", "pub fn x() { let _ = smol::block_on(async { 1 }); }\n", "ERR-DEP-INV-001-SOURCE-LEAK-001"),
                ("rayon_call", "pub fn x() { rayon::spawn(|| {}); }\n", "ERR-DEP-INV-001-SOURCE-LEAK-001"),
                ("hidden_cfg", '#[cfg(feature = "tokio")]\npub fn secret_adapter() {}\n', "ERR-DEP-INV-001-FEATURE-EXECUTOR-001"),
            )
            for label, code_str, expected_err in cases:
                rd = Path(tmp) / f"src_{label}"
                shutil.copytree(base, rd)
                (rd / "crates" / "fss-core" / "src" / "lib.rs").write_text(code_str, encoding="utf-8")
                res = run_cli("verify", "--authority", "test", "--repo-root", str(rd), "--skip-cargo-metadata")
                self.assertEqual(res.returncode, 1, msg=f"{label}: {res.stdout}")
                self.assertEqual(json.loads(res.stdout)["errorCode"], expected_err, msg=f"{label}: {res.stdout}")

    def test_05_constitution_mirror_authority_stale_cancel_redaction_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv001_sec_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Constitution asyncRuntime drift.
            r1 = Path(tmp) / "c_drift"
            shutil.copytree(base, r1)
            cp = r1 / "architecture" / "dependency_constitution.json"
            cdoc = json.loads(cp.read_text(encoding="utf-8"))
            cdoc["production"]["asyncRuntime"] = "asupersync-or-tokio"
            cp.write_text(json.dumps(cdoc, indent=2), encoding="utf-8")
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-INV-001-CONSTITUTION-DRIFT-001")

            # 2. Root vs docs DEPENDENCY_CONSTITUTION.md mirror drift.
            r2 = Path(tmp) / "m_drift"
            shutil.copytree(base, r2)
            with (r2 / "DEPENDENCY_CONSTITUTION.md").open("a", encoding="utf-8") as fh:
                fh.write("\n<!-- drifted -->\n")
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-INV-001-MIRROR-DRIFT-001")

            # 3. Allowlist bucket admitting tokio.
            r3 = Path(tmp) / "a_leak"
            shutil.copytree(base, r3)
            ap = r3 / "architecture" / "dependency_allowlist.toml"
            ap.write_text(ap.read_text(encoding="utf-8").replace('"zmij"]', '"zmij", "tokio"]'), encoding="utf-8")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-INV-001-RUNTIME-LEAK-001")

            # 4. Authority, stale generation, cooperative cancellation.
            ru = run_cli("verify", "--authority", "   ")
            self.assertEqual(ru.returncode, 1)
            self.assertEqual(json.loads(ru.stdout)["errorCode"], "ERR-DEP-INV-001-UNAUTHORIZED-001")

            rs = run_cli("verify", "--authority", "auth", "--generation", "1", "--expected-generation", "2")
            self.assertEqual(rs.returncode, 1)
            self.assertEqual(json.loads(rs.stdout)["errorCode"], "ERR-DEP-INV-001-STALE-GENERATION-001")

            rc = run_cli("verify", "--authority", "auth", "--cancel-after-phase", "1", "--skip-cargo-metadata")
            self.assertEqual(rc.returncode, 1)
            self.assertEqual(json.loads(rc.stdout)["verdict"], "cancelled")

            # 5. Secret redaction across all 6 bundle files & tamper/path-escape refusal.
            bdir = Path(tmp) / "bundle"
            tok = "sk_live_DEPINV001SECRET9988"
            res_ok = run_cli("verify", "--authority", f"Bearer {tok}", "--repo-root", str(base), "--skip-cargo-metadata", "--bundle-dir", str(bdir))
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stdout)
            for fname in ("report.json", "summary.md", "events.jsonl", "runtime_closure.json", "source_scan.json", "manifest.json"):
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
