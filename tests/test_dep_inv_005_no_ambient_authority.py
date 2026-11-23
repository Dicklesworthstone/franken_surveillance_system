#!/usr/bin/env python3
"""Unit, adversarial-fixture, proc-macro network isolation, bundle-integrity, and live-repo tests for DEP-INV-005."""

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

import dep_inv_005_no_ambient_authority_verifier as v  # noqa: E402


def make_synthetic_clean_repo(base: Path) -> Path:
    repo = base / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "architecture").mkdir(parents=True)
    (repo / "crates" / "fss-core" / "src").mkdir(parents=True)
    (repo / "crates" / "fss-runtime" / "src").mkdir(parents=True)
    (repo / "crates" / "fss-ledger" / "src").mkdir(parents=True)

    for rel in (
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_constitution.json",
        "architecture/dependency_allowlist.toml",
        "architecture/crate_topology.json",
    ):
        shutil.copy2(REPO_ROOT / rel, repo / rel)

    (repo / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "fss-core"\nversion = "0.0.1"\n',
        encoding="utf-8",
    )
    for cname in ("fss-core", "fss-runtime", "fss-ledger"):
        (repo / "crates" / cname / "Cargo.toml").write_text(
            f'[package]\nname = "{cname}"\nversion = "0.0.1"\nedition = "2024"\n',
            encoding="utf-8",
        )
    (repo / "crates" / "fss-core" / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\npub fn pure_math(a: u64, b: u64) -> u64 { a.saturating_add(b) }\n",
        encoding="utf-8",
    )
    (repo / "crates" / "fss-runtime" / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\npub struct Cx { pub budget: u64 }\n",
        encoding="utf-8",
    )
    (repo / "crates" / "fss-ledger" / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\npub fn open_path(p: &std::path::Path) -> std::io::Result<Vec<u8>> { std::fs::read(p) }\n",
        encoding="utf-8",
    )
    return repo


class DepInv005LiveRepositoryTests(unittest.TestCase):
    def test_live_repo_passes_with_locked_offline_metadata_and_deterministic_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            rc1 = v.main([
                "verify",
                "--authority", "unittest-live-dep-inv-005",
                "--generation", "5",
                "--expected-generation", "5",
                "--bundle-dir", str(b1),
                "--surface", "json",
            ])
            rc2 = v.main([
                "verify",
                "--authority", "unittest-live-dep-inv-005",
                "--generation", "5",
                "--expected-generation", "5",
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
            self.assertEqual(rep["authorityCensus"]["pureZeroAmbientIoCount"], 17)
            self.assertEqual(rep["authorityCensus"]["storageBoundaryCount"], 3)
            self.assertEqual(rep["authorityCensus"]["hostBoundaryCount"], 2)
            self.assertGreater(len(rep["closureScan"]["procMacroCrates"]), 0)
            self.assertEqual(
                rep["authorityCensus"]["negativeControls"]["fired"],
                rep["authorityCensus"]["negativeControls"]["total"],
            )
            self.assertGreater(rep["capabilityContext"]["runtimeCxFilesCount"], 0)
            self.assertIn("fss-ndxis", rep["closureScan"]["pendingOwnerDecisions"])

            ok, vb_doc = v.verify_bundle(b1)
            self.assertTrue(ok, vb_doc)
            self.assertEqual(vb_doc["verdict"], "pass")


class DepInv005AdversarialFixtureTests(unittest.TestCase):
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

    def test_rejects_ambient_authority_crates_and_proc_macro_network_deps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            with (repo / "Cargo.lock").open("a", encoding="utf-8") as fh:
                fh.write('\n[[package]]\nname = "dotenvy"\nversion = "0.15.0"\n')
            adv_meta = {
                "packages": [
                    {
                        "id": "evil-macro 0.1.0",
                        "name": "evil-macro",
                        "version": "0.1.0",
                        "targets": [{"name": "evil-macro", "kind": ["proc-macro"]}],
                        "dependencies": [{"name": "socket2", "kind": None}],
                    },
                    {
                        "id": "socket2 0.5.0",
                        "name": "socket2",
                        "version": "0.5.0",
                        "targets": [{"name": "socket2", "kind": ["lib"]}],
                        "dependencies": [],
                    },
                    {
                        "id": "dotenvy 0.15.0",
                        "name": "dotenvy",
                        "version": "0.15.0",
                        "targets": [{"name": "dotenvy", "kind": ["lib"]}],
                        "dependencies": [],
                    },
                ],
                "resolve": {
                    "nodes": [
                        {"id": "evil-macro 0.1.0", "dependencies": ["socket2 0.5.0"], "features": []},
                        {"id": "socket2 0.5.0", "dependencies": [], "features": []},
                    ]
                },
            }
            rc, rep = self._run_fixture(repo, metadata=adv_meta)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-INV-005-LOCK-AMBIENT-CRATE-001", codes)
            self.assertIn("ERR-DEP-INV-005-METADATA-AMBIENT-CRATE-001", codes)
            self.assertIn("ERR-DEP-INV-005-PROCMACRO-NET-DEP-001", codes)

    def test_rejects_ambient_fs_net_clock_env_entropy_thread_and_global_state_in_pure_crates(self) -> None:
        cases = [
            ("pure_fs", 'pub fn bad() { let _ = std::fs::read("x"); }\n', "ERR-DEP-INV-005-PURE-CRATE-AMBIENT-FS-001"),
            ("pure_net", 'pub fn bad() { let _ = std::net::TcpStream::connect("127.0.0.1:80"); }\n', "ERR-DEP-INV-005-CRATE-AMBIENT-NET-001"),
            ("pure_proc", 'pub fn bad() { let _ = std::process::Command::new("id"); }\n', "ERR-DEP-INV-005-CRATE-AMBIENT-PROC-001"),
            ("pure_env", 'pub fn bad() { let _ = std::env::var("HOME"); }\n', "ERR-DEP-INV-005-CRATE-AMBIENT-ENV-001"),
            ("pure_clock", "pub fn bad() { let _ = std::time::SystemTime::now(); }\n", "ERR-DEP-INV-005-CRATE-AMBIENT-CLOCK-001"),
            ("pure_entropy", "pub fn bad() { let _ = rand::thread_rng(); }\n", "ERR-DEP-INV-005-SRC-AMBIENT-ENTROPY-001"),
            ("pure_thread", "pub fn bad() { let _ = std::thread::spawn(|| {}); }\n", "ERR-DEP-INV-005-CRATE-DETACHED-THREAD-001"),
            ("global_mut", "static mut BAD: u64 = 0;\n", "ERR-DEP-INV-005-SRC-GLOBAL-STATE-001"),
            ("keyring_import", "use keyring::Entry;\n", "ERR-DEP-INV-005-SRC-AMBIENT-IMPORT-001"),
        ]
        for label, snippet, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                repo = make_synthetic_clean_repo(Path(td))
                (repo / "crates" / "fss-core" / "src" / "bad.rs").write_text(snippet, encoding="utf-8")
                rc, rep = self._run_fixture(repo)
                self.assertNotEqual(rc, 0)
                codes = {f["code"] for f in rep["findings"]}
                self.assertIn(expected_code, codes)

    def test_rejects_build_script_network_or_secret_access_and_topology_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            (repo / "crates" / "fss-core" / "build.rs").write_text(
                'fn main() { let _ = std::env::var("CAMERA_SECRET_TOKEN"); let _ = std::net::TcpStream::connect("1.2.3.4:443"); }\n',
                encoding="utf-8",
            )
            tpath = repo / "architecture" / "crate_topology.json"
            tdoc = json.loads(tpath.read_text(encoding="utf-8"))
            tdoc["rules"] = ["removed"]
            tpath.write_text(json.dumps(tdoc), encoding="utf-8")
            rc, rep = self._run_fixture(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-INV-005-BUILD-SCRIPT-AMBIENT-001", codes)
            self.assertIn("ERR-DEP-INV-005-TOPOLOGY-RULE-001", codes)

    def test_cfg_test_out_of_line_module_excluded_while_ungated_tests_name_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            (repo / "crates" / "fss-ledger" / "src" / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\n#[cfg(test)]\nmod tests;\npub fn ok() {}\n",
                encoding="utf-8",
            )
            (repo / "crates" / "fss-ledger" / "src" / "tests.rs").write_text(
                "fn tmp() { let _ = std::env::temp_dir(); }\n",
                encoding="utf-8",
            )
            rc_ok, rep_ok = self._run_fixture(repo)
            self.assertEqual(rc_ok, 0, rep_ok["findings"])
            self.assertIn(
                "crates/fss-ledger/src/tests.rs",
                rep_ok["authorityCensus"]["cfgTestModuleFilesExcluded"],
            )

            # Adversary tries to disguise production code as `stealth_tests.rs` without #[cfg(test)]:
            (repo / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\nmod stealth_tests;\npub fn ok() {}\n",
                encoding="utf-8",
            )
            (repo / "crates" / "fss-core" / "src" / "stealth_tests.rs").write_text(
                'pub fn leak() { let _ = std::env::var("SECRET"); }\n',
                encoding="utf-8",
            )
            rc_bad, rep_bad = self._run_fixture(repo)
            self.assertNotEqual(rc_bad, 0)
            codes = {f["code"] for f in rep_bad["findings"]}
            self.assertIn("ERR-DEP-INV-005-CRATE-AMBIENT-ENV-001", codes)


class DepInv005AuthorityCancellationAndBundleTests(unittest.TestCase):
    def test_unauthorized_stale_and_cancel_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))

            b1 = Path(td) / "unauth"
            self.assertEqual(v.main(["verify", "--authority", "", "--repo-root", str(repo), "--skip-cargo-metadata", "--bundle-dir", str(b1)]), 1)
            self.assertEqual(json.loads((b1 / "report.json").read_text())["terminalState"], "unauthorized")

            b2 = Path(td) / "stale"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--generation", "1", "--expected-generation", "5", "--skip-cargo-metadata", "--bundle-dir", str(b2)]), 1)
            self.assertEqual(json.loads((b2 / "report.json").read_text())["terminalState"], "stale_generation")

            b3 = Path(td) / "cancel"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--cancel-after-phase", "2", "--skip-cargo-metadata", "--bundle-dir", str(b3)]), 1)
            self.assertEqual(json.loads((b3 / "report.json").read_text())["terminalState"], "cancelled")

    def test_bundle_tamper_traversal_and_surfaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            bdir = Path(td) / "bundle"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--skip-cargo-metadata", "--bundle-dir", str(bdir)]), 0)
            ok, _ = v.verify_bundle(bdir)
            self.assertTrue(ok)

            tampered = Path(td) / "tampered"
            shutil.copytree(bdir, tampered)
            (tampered / "authority_census.json").write_text('{"tampered":true}\n', encoding="utf-8")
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

            for surface in ("json", "cli", "mcp", "human"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS_DIR / "dep_inv_005_no_ambient_authority_verifier.py"),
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
