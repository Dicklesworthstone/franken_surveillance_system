#!/usr/bin/env python3
"""Unit, adversarial-fixture, unstable-feature bijection, toolchain-pin, bundle, and live-repo tests for DEP-CLASS-F0."""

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

import dep_class_f0_rust_language_stdlib_verifier as v  # noqa: E402

GOOD_RUSTC_VV = (
    "rustc 1.100.0-nightly (908501772 2026-08-30)\n"
    "binary: rustc\n"
    "commit-hash: 90850177249efe0321573c569aec5d12b257f8d6\n"
    "commit-date: 2026-08-30\n"
    "host: x86_64-unknown-linux-gnu\n"
    "release: 1.100.0-nightly\n"
    "LLVM version: 23.1.0\n"
)

GOOD_CARGO_VV = (
    "cargo 1.100.0-nightly (e8cb624d5 2026-08-22)\n"
    "release: 1.100.0-nightly\n"
    "commit-hash: e8cb624d5701824f46a2ec5873cfd59ee3d2f66c\n"
    "commit-date: 2026-08-22\n"
    "host: x86_64-unknown-linux-gnu\n"
)


def make_synthetic_f0_repo(base: Path) -> Path:
    repo = base / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "architecture").mkdir(parents=True)
    (repo / "crates" / "fss-core" / "src").mkdir(parents=True)
    (repo / "crates" / "fss-core" / "tests").mkdir(parents=True)

    for rel in (
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_constitution.json",
        "architecture/dependency_allowlist.toml",
        "architecture/local_qualification.toml",
        "architecture/release_qualification.json",
        "rust-toolchain.toml",
    ):
        shutil.copy2(REPO_ROOT / rel, repo / rel)

    (repo / "architecture" / "crate_topology.json").write_text(
        json.dumps({
            "schema": "fss.crate_topology.v2",
            "rules": [],
            "layers": [
                {
                    "id": "L0",
                    "name": "foundation",
                    "crates": [{"name": "fss-core", "unsafe": "forbid", "status": "implemented"}],
                }
            ],
        }),
        encoding="utf-8",
    )
    (repo / "architecture" / "unstable_features.toml").write_text(
        'schema = "fss.unstable_features.v1"\nas_of = "2026-10-16"\n\n'
        '[[rows]]\nfeature = "tcp_linger"\nfiles = ["crates/fss-core/tests/reset_test.rs"]\n'
        'justification = "Deterministic RST in test only."\nreviewed = "2026-10-16"\n',
        encoding="utf-8",
    )
    (repo / "Cargo.toml").write_text(
        '[workspace]\nresolver = "3"\nmembers = ["crates/fss-core"]\n\n'
        '[workspace.package]\nversion = "0.0.1"\nedition = "2024"\n\n'
        '[workspace.lints.rust]\nunsafe_code = "forbid"\nunused_must_use = "deny"\n\n'
        '[workspace.lints.clippy]\nunwrap_used = "deny"\nexpect_used = "deny"\npanic = "deny"\n\n'
        '[workspace.metadata.fss]\nproduction_language = "rust"\n',
        encoding="utf-8",
    )
    (repo / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "fss-core"\nversion = "0.0.1"\n',
        encoding="utf-8",
    )
    (repo / "crates" / "fss-core" / "Cargo.toml").write_text(
        '[package]\nname = "fss-core"\nversion = "0.0.1"\nedition.workspace = true\n',
        encoding="utf-8",
    )
    (repo / "crates" / "fss-core" / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\npub fn add(a: u64, b: u64) -> u64 { a.saturating_add(b) }\n",
        encoding="utf-8",
    )
    (repo / "crates" / "fss-core" / "tests" / "reset_test.rs").write_text(
        "#![forbid(unsafe_code)]\n#![feature(tcp_linger)]\n#[test]\nfn ok() {}\n",
        encoding="utf-8",
    )
    return repo


class DepClassF0LiveRepositoryTests(unittest.TestCase):
    def test_live_repo_passes_with_locked_offline_metadata_and_deterministic_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            rc1 = v.main([
                "verify",
                "--authority", "unittest-live-f0",
                "--generation", "7",
                "--expected-generation", "7",
                "--bundle-dir", str(b1),
                "--surface", "json",
            ])
            rc2 = v.main([
                "verify",
                "--authority", "unittest-live-f0",
                "--generation", "7",
                "--expected-generation", "7",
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
            self.assertEqual(rep["f0Census"]["workspaceMemberCount"], 22)
            self.assertGreater(rep["f0Census"]["targetRootsChecked"], 22)
            self.assertEqual(rep["unstableFeatures"]["productionUnstableFeatureCount"], 0)
            self.assertEqual(rep["unstableFeatures"]["registeredFeatures"], rep["unstableFeatures"]["observedFeatures"])
            self.assertEqual(rep["toolchainReceipt"]["pinnedChannel"], "nightly-2026-08-31")
            self.assertEqual(rep["toolchainReceipt"]["platformScope"], "linux-x86_64")
            self.assertIn("fss-ndxis", rep["f0Census"]["pendingOwnerDecisions"])

            ok, doc = v.verify_bundle(b1)
            self.assertTrue(ok, doc)
            self.assertEqual(doc["verdict"], "pass")


class DepClassF0AdversarialFixtureTests(unittest.TestCase):
    def _run(
        self,
        repo: Path,
        *,
        rustc_vv: str = GOOD_RUSTC_VV,
        cargo_vv: str = GOOD_CARGO_VV,
        metadata: dict | None = None,
    ) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            rv = Path(td) / "rustc.txt"
            cv = Path(td) / "cargo.txt"
            rv.write_text(rustc_vv, encoding="utf-8")
            cv.write_text(cargo_vv, encoding="utf-8")
            argv = [
                "verify",
                "--authority", "unittest-f0-adv",
                "--repo-root", str(repo),
                "--generation", "1",
                "--bundle-dir", str(bdir),
                "--rustc-vv-file", str(rv),
                "--cargo-vv-file", str(cv),
                "--surface", "json",
            ]
            if metadata is not None:
                mp = Path(td) / "meta.json"
                mp.write_text(json.dumps(metadata), encoding="utf-8")
                argv.extend(["--metadata-json", str(mp)])
            else:
                argv.append("--skip-cargo-metadata")
            rc = v.main(argv)
            rep = json.loads((bdir / "report.json").read_text(encoding="utf-8"))
            return rc, rep

    def test_synthetic_clean_f0_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_f0_repo(Path(td))
            rc, rep = self._run(repo)
            self.assertEqual(rc, 0, rep["findings"])
            self.assertEqual(rep["verdict"], "pass")

    def test_rejects_unrecorded_unstable_feature_cfg_attr_and_cargo_config_dash_z(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_f0_repo(Path(td))
            (repo / "crates" / "fss-core" / "src" / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\n#![cfg_attr(all(), feature(portable_simd))]\npub fn x() {}\n",
                encoding="utf-8",
            )
            (repo / ".cargo").mkdir()
            (repo / ".cargo" / "config.toml").write_text(
                '[build]\nrustflags = ["-Z", "unstable-options"]\n[unstable]\nbuild-std = ["core"]\n',
                encoding="utf-8",
            )
            rc, rep = self._run(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-CLASS-F0-UNRECORDED-UNSTABLE-FEATURE-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-CARGO-CONFIG-UNSTABLE-FLAG-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-CARGO-CONFIG-UNSTABLE-TABLE-001", codes)

    def test_rejects_toolchain_drift_commit_mismatch_unregistered_host_and_legacy_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_f0_repo(Path(td))
            (repo / "rust-toolchain").write_text("stable\n", encoding="utf-8")
            (repo / "rust-toolchain.toml").write_text(
                '[toolchain]\nchannel = "stable"\nprofile = "default"\ncomponents = ["clippy"]\n',
                encoding="utf-8",
            )
            bad_rustc = (
                "rustc 1.99.0 (deadbeef 2026-01-01)\n"
                "commit-hash: deadbeef\n"
                "commit-date: 2026-01-01\n"
                "host: sparc64-unknown-linux-gnu\n"
                "release: 1.99.0\n"
            )
            rc, rep = self._run(repo, rustc_vv=bad_rustc)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-CLASS-F0-LEGACY-TOOLCHAIN-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-TOOLCHAIN-CHANNEL-MISMATCH-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-TOOLCHAIN-PROFILE-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-RUSTC-COMMIT-MISMATCH-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-HOST-TRIPLE-UNREGISTERED-001", codes)

    def test_rejects_missing_forbid_unsafe_workspace_build_rs_and_unclassified_metadata_crate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_f0_repo(Path(td))
            (repo / "crates" / "fss-core" / "src" / "lib.rs").write_text("pub fn unsafe_capable() {}\n", encoding="utf-8")
            (repo / "crates" / "fss-core" / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
            adv_meta = {
                "workspace_members": ["fss-core 0.0.1"],
                "packages": [
                    {
                        "id": "fss-core 0.0.1",
                        "name": "fss-core",
                        "version": "0.0.1",
                        "edition": "2024",
                        "targets": [{"name": "fss-core", "kind": ["lib"]}],
                    },
                    {
                        "id": "mystery-crate 0.1.0",
                        "name": "mystery-crate",
                        "version": "0.1.0",
                        "edition": "2021",
                        "targets": [{"name": "mystery-crate", "kind": ["lib"]}],
                    },
                    {
                        "id": "tokio 1.40.0",
                        "name": "tokio",
                        "version": "1.40.0",
                        "edition": "2021",
                        "targets": [{"name": "tokio", "kind": ["lib"]}],
                    },
                ],
            }
            rc, rep = self._run(repo, metadata=adv_meta)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-CLASS-F0-MISSING-FORBID-UNSAFE-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-MEMBER-BUILD-SCRIPT-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-UNCLASSIFIED-CRATE-001", codes)
            self.assertIn("ERR-DEP-CLASS-F0-FORBIDDEN-CRATE-IN-CLOSURE-001", codes)


class DepClassF0AuthorityCancellationAndBundleTests(unittest.TestCase):
    def test_unauthorized_stale_cancel_and_bundle_tamper_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_f0_repo(Path(td))
            rv = Path(td) / "rustc.txt"
            cv = Path(td) / "cargo.txt"
            rv.write_text(GOOD_RUSTC_VV, encoding="utf-8")
            cv.write_text(GOOD_CARGO_VV, encoding="utf-8")

            b1 = Path(td) / "unauth"
            self.assertEqual(v.main(["verify", "--authority", "", "--repo-root", str(repo), "--skip-cargo-metadata", "--bundle-dir", str(b1)]), 1)
            self.assertEqual(json.loads((b1 / "report.json").read_text())["terminalState"], "unauthorized")

            b2 = Path(td) / "stale"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--generation", "1", "--expected-generation", "3", "--skip-cargo-metadata", "--bundle-dir", str(b2)]), 1)
            self.assertEqual(json.loads((b2 / "report.json").read_text())["terminalState"], "stale_generation")

            b3 = Path(td) / "cancel"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--cancel-after-phase", "2", "--rustc-vv-file", str(rv), "--cargo-vv-file", str(cv), "--skip-cargo-metadata", "--bundle-dir", str(b3)]), 1)
            self.assertEqual(json.loads((b3 / "report.json").read_text())["terminalState"], "cancelled")

            b4 = Path(td) / "good"
            self.assertEqual(v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--rustc-vv-file", str(rv), "--cargo-vv-file", str(cv), "--skip-cargo-metadata", "--bundle-dir", str(b4)]), 0)
            ok, _ = v.verify_bundle(b4)
            self.assertTrue(ok)

            tampered = Path(td) / "tampered"
            shutil.copytree(b4, tampered)
            (tampered / "toolchain_receipt.json").write_text('{"tampered":true}\n', encoding="utf-8")
            ok_t, doc_t = v.verify_bundle(tampered)
            self.assertFalse(ok_t)
            self.assertTrue(any("sha256" in e or "byte length" in e for e in doc_t["errors"]))


if __name__ == "__main__":
    unittest.main()
