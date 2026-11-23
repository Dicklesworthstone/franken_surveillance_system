#!/usr/bin/env python3
"""Unit, adversarial-fixture, authority/cancel, bundle-integrity, and live-repo tests for DEP-INV-004."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dep_inv_004_no_runtime_acquisition_verifier as v  # noqa: E402


def make_synthetic_clean_repo(base: Path) -> Path:
    repo = base / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "architecture").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "crates" / "fss-sample" / "src").mkdir(parents=True)

    for rel in (
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_constitution.json",
        "architecture/dependency_allowlist.toml",
        "architecture/release_qualification.json",
        "MODEL_REGISTRY.md",
        "rust-toolchain.toml",
    ):
        shutil.copy2(REPO_ROOT / rel, repo / rel)

    (repo / "scripts" / "qualify.sh").write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text(
        '[workspace]\nresolver = "3"\nmembers = ["crates/fss-sample"]\n',
        encoding="utf-8",
    )
    (repo / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "fss-sample"\nversion = "0.0.1"\n',
        encoding="utf-8",
    )
    (repo / "crates" / "fss-sample" / "Cargo.toml").write_text(
        '[package]\nname = "fss-sample"\nversion = "0.0.1"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (repo / "crates" / "fss-sample" / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\npub fn offline_sealed_sum(a: u64, b: u64) -> u64 { a + b }\n",
        encoding="utf-8",
    )
    return repo


class DepInv004LiveRepositoryTests(unittest.TestCase):
    def test_live_repo_passes_with_locked_offline_metadata_and_deterministic_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            rc1 = v.main([
                "verify",
                "--authority", "unittest-live-dep-inv-004",
                "--generation", "4",
                "--expected-generation", "4",
                "--bundle-dir", str(b1),
                "--surface", "json",
            ])
            rc2 = v.main([
                "verify",
                "--authority", "unittest-live-dep-inv-004",
                "--generation", "4",
                "--expected-generation", "4",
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
            self.assertEqual(rep["closureScan"]["metadataMode"], "live_locked_offline")
            self.assertGreaterEqual(rep["closureScan"]["workspaceCrateCount"], 20)
            self.assertGreater(rep["closureScan"]["resolvedPackageCount"], 0)
            self.assertEqual(
                rep["acquisitionScan"]["negativeControls"]["fired"],
                rep["acquisitionScan"]["negativeControls"]["total"],
            )
            self.assertIn("fss-ndxis", rep["closureScan"]["pendingOwnerDecisions"])

            ok, vb_doc = v.verify_bundle(b1)
            self.assertTrue(ok, vb_doc)
            self.assertEqual(vb_doc["verdict"], "pass")


class DepInv004AdversarialFixtureTests(unittest.TestCase):
    def _run_fixture(self, repo: Path, metadata: dict | None = None) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "bundle"
            argv = [
                "verify",
                "--authority", "unittest-adv",
                "--repo-root", str(repo),
                "--generation", "1",
                "--bundle-dir", str(bundle),
                "--surface", "json",
            ]
            if metadata is not None:
                mp = Path(td) / "meta.json"
                mp.write_text(json.dumps(metadata), encoding="utf-8")
                argv.extend(["--metadata-json", str(mp)])
            else:
                argv.append("--skip-cargo-metadata")
            rc = v.main(argv)
            rep = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
            return rc, rep

    def test_synthetic_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            rc, rep = self._run_fixture(repo)
            self.assertEqual(rc, 0, rep["findings"])
            self.assertEqual(rep["verdict"], "pass")

    def test_rejects_acquisition_crates_in_lockfile_manifest_and_metadata(self) -> None:
        for crate in ("reqwest", "ureq", "hyper", "hf-hub", "self_update", "curl"):
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as td:
                repo = make_synthetic_clean_repo(Path(td))
                with (repo / "Cargo.lock").open("a", encoding="utf-8") as fh:
                    fh.write(f'\n[[package]]\nname = "{crate}"\nversion = "0.1.0"\n')
                with (repo / "crates" / "fss-sample" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                    fh.write(f'\n[dependencies]\n{crate} = "0.1"\n')
                adv_meta = {
                    "packages": [
                        {"id": "fss-sample 0.0.1", "name": "fss-sample", "version": "0.0.1", "source": None},
                        {"id": f"{crate} 0.1.0", "name": crate, "version": "0.1.0", "source": "registry+https://github.com/rust-lang/crates.io-index"},
                    ],
                    "resolve": {"nodes": []},
                }
                rc, rep = self._run_fixture(repo, metadata=adv_meta)
                self.assertNotEqual(rc, 0)
                codes = {f["code"] for f in rep["findings"]}
                self.assertIn("ERR-DEP-INV-004-LOCK-ACQ-CRATE-001", codes)
                self.assertIn("ERR-DEP-INV-004-MANIFEST-ACQ-DEP-001", codes)
                self.assertIn("ERR-DEP-INV-004-METADATA-ACQ-CRATE-001", codes)

    def test_rejects_unpinned_git_dep_and_network_build_script(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            with (repo / "crates" / "fss-sample" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[dependencies]\nsome-crate = { git = "https://example.invalid/repo.git", branch = "main" }\n')
            (repo / "crates" / "fss-sample" / "build.rs").write_text(
                'fn main() { let _ = std::process::Command::new("curl").arg("https://huggingface.co/model.bin"); }\n',
                encoding="utf-8",
            )
            rc, rep = self._run_fixture(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-INV-004-UNPINNED-GIT-DEP-001", codes)
            self.assertIn("ERR-DEP-INV-004-BUILD-SCRIPT-NET-001", codes)

    def test_rejects_production_source_download_paths_urls_and_remote_code(self) -> None:
        cases = [
            ("reqwest_use", "use reqwest::Client;\n", "ERR-DEP-INV-004-SRC-ACQ-BINDING-001"),
            ("curl_cmd", 'pub fn f() { let _ = std::process::Command::new("curl"); }\n', "ERR-DEP-INV-004-SRC-ACQ-SUBPROCESS-001"),
            ("pip_cmd", 'pub fn f() { let _ = std::process::Command::new("pip3"); }\n', "ERR-DEP-INV-004-SRC-ACQ-SUBPROCESS-001"),
            ("hf_url", 'pub const U: &str = "https://huggingface.co/org/weights/resolve/main/w.safetensors";\n', "ERR-DEP-INV-004-SRC-DOWNLOAD-URL-001"),
            ("pypi_url", 'pub const U: &str = "https://pypi.org/simple/onnxruntime/";\n', "ERR-DEP-INV-004-SRC-DOWNLOAD-URL-001"),
            ("trust_remote", "pub fn f() { let trust_remote_code = true; let _ = trust_remote_code; }\n", "ERR-DEP-INV-004-SRC-REMOTE-CODE-OR-LATEST-001"),
            ("latest_fetch", "pub fn f() { download_latest_weights(); }\n", "ERR-DEP-INV-004-SRC-REMOTE-CODE-OR-LATEST-001"),
        ]
        for label, snippet, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                repo = make_synthetic_clean_repo(Path(td))
                (repo / "crates" / "fss-sample" / "src" / "bad.rs").write_text(snippet, encoding="utf-8")
                rc, rep = self._run_fixture(repo)
                self.assertNotEqual(rc, 0)
                codes = {f["code"] for f in rep["findings"]}
                self.assertIn(expected_code, codes)

    def test_rejects_constitution_policy_drift_and_unpinned_toolchain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "stable"\n', encoding="utf-8")
            cpath = repo / "architecture" / "dependency_constitution.json"
            cdoc = json.loads(cpath.read_text(encoding="utf-8"))
            cdoc["production"]["runtimeAcquisition"] = True
            cpath.write_text(json.dumps(cdoc), encoding="utf-8")
            rc, rep = self._run_fixture(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-INV-004-TOOLCHAIN-PIN-001", codes)
            self.assertIn("ERR-DEP-INV-004-CONSTITUTION-FIELD-001", codes)


class DepInv004AuthorityCancellationAndBundleTests(unittest.TestCase):
    def test_unauthorized_stale_and_cancel_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))

            b1 = Path(td) / "unauth"
            self.assertEqual(v.main(["verify", "--authority", "", "--repo-root", str(repo), "--skip-cargo-metadata", "--bundle-dir", str(b1)]), 1)
            self.assertEqual(json.loads((b1 / "report.json").read_text())["terminalState"], "unauthorized")

            b2 = Path(td) / "stale"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--generation", "1", "--expected-generation", "3", "--skip-cargo-metadata", "--bundle-dir", str(b2)]), 1)
            self.assertEqual(json.loads((b2 / "report.json").read_text())["terminalState"], "stale_generation")

            b3 = Path(td) / "cancel"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--cancel-after-phase", "1", "--skip-cargo-metadata", "--bundle-dir", str(b3)]), 1)
            self.assertEqual(json.loads((b3 / "report.json").read_text())["terminalState"], "cancelled")

    def test_bundle_tamper_traversal_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            bdir = Path(td) / "bundle"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--skip-cargo-metadata", "--bundle-dir", str(bdir)]), 0)
            ok, _ = v.verify_bundle(bdir)
            self.assertTrue(ok)

            tampered = Path(td) / "tampered"
            shutil.copytree(bdir, tampered)
            (tampered / "acquisition_scan.json").write_text('{"tampered":true}\n', encoding="utf-8")
            ok, doc = v.verify_bundle(tampered)
            self.assertFalse(ok)
            self.assertTrue(any("mismatch" in e for e in doc["errors"]))

            trav = Path(td) / "trav"
            shutil.copytree(bdir, trav)
            m = json.loads((trav / "manifest.json").read_text(encoding="utf-8"))
            m["artifacts"]["report.json"]["path"] = "../escape.json"
            m_no_d = {k: val for k, val in m.items() if k != "manifestDigest"}
            m["manifestDigest"] = v.sha256_bytes(v.canonical_json_bytes(m_no_d))
            (trav / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
            ok, doc = v.verify_bundle(trav)
            self.assertFalse(ok)
            self.assertTrue(any("unsafe bundle path" in e for e in doc["errors"]))

            redacted = v.redact_secrets("Authorization: Bearer topsecret999 hf_abcdefgh1234")
            self.assertNotIn("topsecret999", redacted)
            self.assertNotIn("hf_abcdefgh1234", redacted)

    def test_all_cli_surfaces_render(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            for surface in ("json", "cli", "mcp", "human"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS_DIR / "dep_inv_004_no_runtime_acquisition_verifier.py"),
                        "verify",
                        "--authority", "surface-test",
                        "--repo-root", str(repo),
                        "--skip-cargo-metadata",
                        "--surface", surface,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(proc.stdout.strip())


if __name__ == "__main__":
    unittest.main()
