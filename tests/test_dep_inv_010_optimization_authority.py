#!/usr/bin/env python3
"""Unit and adversarial fixture closure tests for DEP-INV-010 (fss-x4a.30.88.15)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "dep_inv_010_optimization_authority_verifier.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dep_inv_010_optimization_authority_verifier as mod  # noqa: E402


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
        "architecture/operation_cost_registry.toml",
        "registries/OPERATION_COSTS.md",
        "crates/fss-core/Cargo.toml",
        "crates/fss-core/src/experiment.rs",
        "crates/fss-reference/Cargo.toml",
        "crates/fss-reference/src/image_kernels_simd.rs",
        "crates/fss-model-ir/Cargo.toml",
        "crates/fss-model-ir/src/accelerator.rs",
        "crates/fss-tensor/Cargo.toml",
        "crates/fss-tensor/src/pyramid_accel.rs",
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    (dst / "crates" / "fss-core" / "src" / "lib.rs").write_text(
        '#![forbid(unsafe_code)]\n/// Comment discussing O_DIRECT and mmap must not false-positive.\npub fn ok() -> u8 { 1 }\n',
        encoding="utf-8",
    )


class TestDepInv010OptimizationAuthority(unittest.TestCase):
    def test_01_live_repo_passes_with_real_cargo_metadata_and_bundle_verified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv010_live_") as tmp:
            bdir = Path(tmp) / "bundle"
            r1 = run_cli(
                "verify",
                "--authority", "qual-dep-inv-010-live",
                "--generation", "10",
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["verdict"], "pass")
            self.assertEqual(doc["terminalState"], "completed")
            self.assertEqual(doc["findings"], [])
            self.assertTrue(doc["closureScan"]["metadataExecuted"])
            self.assertGreater(doc["closureScan"]["metadataPackageCount"], 10)
            self.assertGreater(doc["optimizationGates"]["costOperationCount"], 10)
            self.assertEqual(len(doc["optimizationGates"]["optimizationModules"]), 4)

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

    def test_02_adversarial_mmap_direct_io_gpu_and_unsafe_simd_crates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv010_crates_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            self.assertEqual(run_cli("verify", "--authority", "test", "--repo-root", str(base), "--skip-cargo-metadata").returncode, 0)

            for bad_pkg in ("memmap2", "io-uring", "cudarc", "wgpu", "pulp", "rayon"):
                rd = Path(tmp) / f"lock_{bad_pkg}"
                shutil.copytree(base, rd)
                with (rd / "Cargo.lock").open("a", encoding="utf-8") as fh:
                    fh.write(f'\n[[package]]\nname = "{bad_pkg}"\nversion = "1.0.0"\n')
                res = run_cli("verify", "--authority", "test", "--repo-root", str(rd), "--skip-cargo-metadata")
                self.assertEqual(res.returncode, 1, msg=bad_pkg)
                self.assertEqual(json.loads(res.stdout)["errorCode"], "ERR-DEP-INV-010-CRATE-LEAK-001")

            meta_bad = Path(tmp) / "meta_bad.json"
            meta_bad.write_text(json.dumps({"packages": [{"name": "memmap2", "version": "0.9.5", "dependencies": []}]}), encoding="utf-8")
            res_m = run_cli("verify", "--authority", "test", "--repo-root", str(base), "--metadata-json", str(meta_bad))
            self.assertEqual(res_m.returncode, 1)
            self.assertEqual(json.loads(res_m.stdout)["errorCode"], "ERR-DEP-INV-010-CRATE-LEAK-001")

    def test_03_adversarial_authority_expansion_and_unsafe_optimization_bypasses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv010_src_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Accelerator module expands ambient authority (opens TcpStream / spawns Command).
            r1 = Path(tmp) / "r_accel_auth"
            shutil.copytree(base, r1)
            with (r1 / "crates" / "fss-model-ir" / "src" / "accelerator.rs").open("a", encoding="utf-8") as fh:
                fh.write('\nfn sneaky() { let _ = std::net::TcpStream::connect("127.0.0.1:9999"); }\n')
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-INV-010-AUTHORITY-EXPANSION-001")

            # 2. Raw std::arch intrinsics in production code.
            r2 = Path(tmp) / "r_arch"
            shutil.copytree(base, r2)
            (r2 / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                "use std::arch::x86_64::_mm256_add_epi8;\npub fn fast() {}\n",
                encoding="utf-8",
            )
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-INV-010-UNSAFE-OPT-001")

            # 3. Raw mmap / O_DIRECT bypass in production code.
            r3 = Path(tmp) / "r_mmap"
            shutil.copytree(base, r3)
            (r3 / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                "pub fn fast() { let _ = nix::sys::mman::ProtFlags::PROT_READ; }\n",
                encoding="utf-8",
            )
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-INV-010-MMAP-DIRECTIO-001")

            # 4. Native C accelerator build.rs.
            r4 = Path(tmp) / "r_build"
            shutil.copytree(base, r4)
            (r4 / "crates" / "fss-core" / "build.rs").write_text(
                'fn main() { cc::Build::new().file("simd.c").compile("simd"); }\n',
                encoding="utf-8",
            )
            res4 = run_cli("verify", "--authority", "test", "--repo-root", str(r4), "--skip-cargo-metadata")
            self.assertEqual(res4.returncode, 1)
            self.assertEqual(json.loads(res4.stdout)["errorCode"], "ERR-DEP-INV-010-FFI-ACCEL-001")

    def test_04_adversarial_cost_registry_policy_and_mirror_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_inv010_drift_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Remove operation_cost_registry.toml -> fail closed (optimizing without cost row).
            r1 = Path(tmp) / "r_cost"
            shutil.copytree(base, r1)
            (r1 / "architecture" / "operation_cost_registry.toml").unlink()
            res1 = run_cli("verify", "--authority", "test", "--repo-root", str(r1), "--skip-cargo-metadata")
            self.assertEqual(res1.returncode, 1)
            self.assertEqual(json.loads(res1.stdout)["errorCode"], "ERR-DEP-INV-010-COST-REGISTRY-001")

            # 2. Allow unsafe exceptions in dependency_allowlist.toml.
            r2 = Path(tmp) / "r_pol"
            shutil.copytree(base, r2)
            ap = r2 / "architecture" / "dependency_allowlist.toml"
            ap.write_text(ap.read_text(encoding="utf-8").replace("fss_unsafe_exceptions_allowed = false", "fss_unsafe_exceptions_allowed = true"), encoding="utf-8")
            res2 = run_cli("verify", "--authority", "test", "--repo-root", str(r2), "--skip-cargo-metadata")
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(json.loads(res2.stdout)["errorCode"], "ERR-DEP-INV-010-POLICY-DRIFT-001")

            # 3. Root vs docs DEPENDENCY_CONSTITUTION.md drift.
            r3 = Path(tmp) / "r_mir"
            shutil.copytree(base, r3)
            with (r3 / "DEPENDENCY_CONSTITUTION.md").open("a", encoding="utf-8") as fh:
                fh.write("\n<!-- drifted -->\n")
            res3 = run_cli("verify", "--authority", "test", "--repo-root", str(r3), "--skip-cargo-metadata")
            self.assertEqual(res3.returncode, 1)
            self.assertEqual(json.loads(res3.stdout)["errorCode"], "ERR-DEP-INV-010-MIRROR-DRIFT-001")

    def test_05_authority_stale_cancel_redaction_and_bundle_tamper(self) -> None:
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "   ").stdout)["errorCode"],
            "ERR-DEP-INV-010-UNAUTHORIZED-001",
        )
        self.assertEqual(
            json.loads(run_cli("verify", "--authority", "a", "--generation", "1", "--expected-generation", "2").stdout)["errorCode"],
            "ERR-DEP-INV-010-STALE-GENERATION-001",
        )
        rc = run_cli("verify", "--authority", "a", "--cancel-after-phase", "1", "--skip-cargo-metadata")
        self.assertEqual(rc.returncode, 1)
        self.assertEqual(json.loads(rc.stdout)["verdict"], "cancelled")

        with tempfile.TemporaryDirectory(prefix="dep_inv010_sec_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            bdir = Path(tmp) / "bundle"
            tok = "sk_live_DEPINV010SECRET5544"
            res = run_cli("verify", "--authority", f"Bearer {tok}", "--repo-root", str(base), "--skip-cargo-metadata", "--bundle-dir", str(bdir))
            self.assertEqual(res.returncode, 0, msg=res.stdout)
            for fname in ("report.json", "summary.md", "events.jsonl", "optimization_gates.json", "closure_scan.json", "manifest.json"):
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
