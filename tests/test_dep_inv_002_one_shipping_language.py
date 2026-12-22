#!/usr/bin/env python3
"""Unit, adversarial-fixture, bundle-integrity, and live-repo verification tests for DEP-INV-002."""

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

import dep_inv_002_one_shipping_language_verifier as v  # noqa: E402


def make_synthetic_clean_repo(base: Path) -> Path:
    """Create a minimal compliant synthetic FSS repository for adversarial mutation tests."""
    repo = base / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "architecture").mkdir(parents=True)
    (repo / "registries").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "crates" / "fss-sample" / "src").mkdir(parents=True)

    # Copy real normative constitution/policy files so SHA-256 and clauses match verbatim.
    for rel in (
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_constitution.json",
        "architecture/dependency_allowlist.toml",
        "architecture/dependencies.json",
        "registries/DEPENDENCIES.md",
        "rust-toolchain.toml",
    ):
        shutil.copy2(REPO_ROOT / rel, repo / rel)

    (repo / "scripts" / "qualify.sh").write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
    (repo / "scripts" / "check-policy.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text(
        """[workspace]
resolver = "3"
members = ["crates/fss-sample"]

[workspace.package]
version = "0.0.1"
edition = "2024"

[workspace.metadata.fss]
production_language = "rust"
sole_async_runtime = "asupersync"
dependency_policy = "architecture/dependency_allowlist.toml"
canonical_history = "EvidenceDeltaBatch"
release_authority = "local_dsr_receipt"
foreign_runtime_role = "sealed_laboratory_oracle_only"
""",
        encoding="utf-8",
    )
    (repo / "Cargo.lock").write_text(
        """version = 4

[[package]]
name = "fss-sample"
version = "0.0.1"
""",
        encoding="utf-8",
    )
    (repo / "crates" / "fss-sample" / "Cargo.toml").write_text(
        """[package]
name = "fss-sample"
version = "0.0.1"
edition.workspace = true
""",
        encoding="utf-8",
    )
    (repo / "crates" / "fss-sample" / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\npub fn pure_rust_add(a: u64, b: u64) -> u64 { a.saturating_add(b) }\n",
        encoding="utf-8",
    )
    return repo


class DepInv002LiveRepositoryTests(unittest.TestCase):
    def test_live_repo_passes_with_locked_offline_metadata_and_deterministic_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "bundle1"
            b2 = Path(td) / "bundle2"
            rc1 = v.main([
                "verify",
                "--authority", "unittest-live-dep-inv-002",
                "--generation", "2",
                "--expected-generation", "2",
                "--bundle-dir", str(b1),
                "--surface", "json",
            ])
            rc2 = v.main([
                "verify",
                "--authority", "unittest-live-dep-inv-002",
                "--generation", "2",
                "--expected-generation", "2",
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
            self.assertGreaterEqual(rep["closureScan"]["workspaceCrateCount"], 20)
            self.assertGreater(rep["closureScan"]["resolvedPackageCount"], 0)
            self.assertEqual(rep["closureScan"]["metadataMode"], "live_locked_offline")
            self.assertNotIn("fss-ndxis", rep["closureScan"]["pendingOwnerDecisions"])
            self.assertIn("ADR-0015", rep["closureScan"]["resolvedDrifts"]["fss-ndxis"])
            self.assertEqual(rep["languageCensus"]["bootstrapProcesses"], [v.QUALIFY_BOOTSTRAP])
            self.assertTrue(v.verify_bundle(b1, require_live=True)[0])
            self.assertEqual(
                rep["languageCensus"]["negativeControls"]["fired"],
                rep["languageCensus"]["negativeControls"]["total"],
            )
            self.assertEqual(rep["bootstrapBoundary"]["futureOwnerTracked"], "fss-qualify")

            ok, vb_doc = v.verify_bundle(b1)
            self.assertTrue(ok, vb_doc)
            self.assertEqual(vb_doc["verdict"], "pass")

            events = [json.loads(line) for line in (b1 / "events.jsonl").read_bytes().splitlines()]
            for field, value in (
                ("closureScan", {"lockPackageCount": 1}),
                ("constitution", {"digests": {}}),
                ("languageCensus", {"negativeControls": {"fired": 1, "total": 1}}),
                ("languageCensus", {"bootstrapProcesses": [{"entrypoint": "other.sh"}]}),
            ):
                with self.subTest(field=field, value=value):
                    changed = {**rep, field: {**rep[field], **value}}
                    v.publish_bundle(b2, report=changed, events=events, census=changed["languageCensus"],
                                     closure_summary=changed["closureScan"])
                    self.assertFalse(v.verify_bundle(b2, require_live=True)[0])


class DepInv002AdversarialFixtureTests(unittest.TestCase):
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

    def test_exact_clause_includes_bootstrap_limits_even_with_identical_mirrors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            for doc in [repo / "DEPENDENCY_CONSTITUTION.md", repo / "docs/DEPENDENCY_CONSTITUTION.md"]:
                doc.write_text(doc.read_text().replace("does not own surveillance", "owns surveillance"))
            rc, rep = self._run_fixture(repo)
            self.assertEqual(rc, 1)
            self.assertIn("ERR-DEP-INV-002-CONTRACT-CLAUSE-001", {f["code"] for f in rep["findings"]})

    def test_source_scan_cannot_disappear_under_target_and_binds_file_contents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td) / "target")
            src = repo / "crates/fss-sample/src/lib.rs"
            before = v.verify_production_source_and_controls(repo, [])
            self.assertEqual(before["productionRustFilesScanned"], 1)
            src.write_text('fn bad() { let _ = Command::new("/bin/bash"); }\n')
            findings = []
            after = v.verify_production_source_and_controls(repo, findings)
            self.assertIn("ERR-DEP-INV-002-SRC-FOREIGN-PROCESS-001", {f["code"] for f in findings})
            self.assertNotEqual(before["sourceDigest"], after["sourceDigest"])

    def test_only_the_fixed_bootstrap_invocation_is_admitted(self) -> None:
        rel = "crates/fss-cli/src/fss_cmd.rs"
        source = (REPO_ROOT / rel).read_text()
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            dest = repo / rel
            dest.parent.mkdir(parents=True)
            for name, text in (
                ("original", source),
                ("script", source.replace('.arg("scripts/qualify.sh")', '.arg("scripts/other.sh")')),
                ("inline", source.replace('.arg("--")', '.arg("-c")')),
                ("extra", source + '\nfn extra() { let _ = Command::new("bash"); }\n'),
                ("caller", source + '\nfn other() { run_qualification_bootstrap(root, args); }\n'),
            ):
                with self.subTest(name=name):
                    dest.write_text(text)
                    findings = []
                    result = v.verify_production_source_and_controls(repo, findings)
                    if name == "original":
                        self.assertEqual(findings, [])
                        self.assertEqual(len(result["bootstrapProcesses"]), 1)
                    else:
                        self.assertIn("ERR-DEP-INV-002-SRC-FOREIGN-PROCESS-001", {f["code"] for f in findings})

    def test_empty_closure_and_invalid_injected_metadata_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            for data in ({}, {"packages": [], "resolve": None}, {"packages": [None]}):
                rc, rep = self._run_fixture(repo, metadata=data)
                self.assertEqual(rc, 1)
                self.assertTrue(rep["findings"])
            shutil.rmtree(repo / "crates")
            rc, rep = self._run_fixture(repo)
            self.assertEqual(rc, 1)
            self.assertTrue(rep["findings"])

    def test_lock_counts_package_versions_and_refuses_unlocked_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            lock = repo / "Cargo.lock"
            with lock.open("a", encoding="utf-8") as out:
                out.write('\n[[package]]\nname = "fss-sample"\nversion = "0.0.2"\n')
            rc, report = self._run_fixture(repo)
            self.assertEqual(rc, 0, report["findings"])
            self.assertEqual(report["closureScan"]["lockPackageCount"], 2)
            metadata = {
                "workspace_members": ["sample"],
                "packages": [{"id": "sample", "name": "fss-sample", "edition": "2024",
                              "version": "0.0.1", "targets": [{"kind": ["lib"]}]}],
                "resolve": {"nodes": [{"id": "sample", "features": []}]},
            }
            rc, report = self._run_fixture(repo, metadata)
            self.assertEqual(rc, 0, report["findings"])
            metadata["packages"][0]["version"] = "0.0.3"
            rc, report = self._run_fixture(repo, metadata)
            self.assertEqual(rc, 1)
            self.assertIn("ERR-DEP-INV-002-METADATA-PARSE-001", {f["code"] for f in report["findings"]})
            lock.write_text('[[package]]\nname = "fss-sample"\n', encoding="utf-8")
            self.assertEqual(self._run_fixture(repo)[0], 1)

    def test_rejects_foreign_crates_in_lockfile_and_metadata(self) -> None:
        for crate in ("pyo3", "deno_core", "jni", "cxx", "cc", "libloading", "ort", "opencv"):
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as td:
                repo = make_synthetic_clean_repo(Path(td))
                with (repo / "Cargo.lock").open("a", encoding="utf-8") as fh:
                    fh.write(f'\n[[package]]\nname = "{crate}"\nversion = "0.1.0"\n')
                adv_meta = {
                    "workspace_members": ["fss-sample 0.0.1"],
                    "packages": [
                        {"id": "fss-sample 0.0.1", "name": "fss-sample", "version": "0.0.1", "edition": "2024", "links": None, "targets": [{"name": "fss-sample", "kind": ["lib"]}]},
                        {"id": f"{crate} 0.1.0", "name": crate, "version": "0.1.0", "edition": "2021", "links": None, "targets": [{"name": crate, "kind": ["lib"]}]},
                    ],
                    "resolve": {"nodes": []},
                }
                rc, rep = self._run_fixture(repo, metadata=adv_meta)
                self.assertNotEqual(rc, 0)
                codes = {f["code"] for f in rep["findings"]}
                self.assertIn("ERR-DEP-INV-002-LOCK-FOREIGN-CRATE-001", codes)
                self.assertIn("ERR-DEP-INV-002-METADATA-FOREIGN-CRATE-001", codes)

    def test_rejects_cdylib_target_and_native_links_and_non_2024_edition(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            (repo / "crates" / "fss-sample" / "Cargo.toml").write_text(
                '[package]\nname = "fss-sample"\nversion = "0.0.1"\nedition = "2021"\nlinks = "avcodec"\n',
                encoding="utf-8",
            )
            adv_meta = {
                "workspace_members": ["fss-sample 0.0.1"],
                "packages": [
                    {
                        "id": "fss-sample 0.0.1",
                        "name": "fss-sample",
                        "version": "0.0.1",
                        "edition": "2021",
                        "links": "avcodec",
                        "targets": [{"name": "fss-sample", "kind": ["cdylib"]}],
                    },
                ],
                "resolve": {"nodes": []},
            }
            rc, rep = self._run_fixture(repo, metadata=adv_meta)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-INV-002-CRATE-EDITION-001", codes)
            self.assertIn("ERR-DEP-INV-002-CRATE-LINKS-001", codes)
            self.assertIn("ERR-DEP-INV-002-METADATA-FFI-TARGET-001", codes)

    def test_rejects_production_source_ffi_dynamic_load_and_foreign_interpreters(self) -> None:
        cases = [
            ("extern_c", 'extern "C" { fn bad(); }\n', "ERR-DEP-INV-002-SRC-EXTERN-FFI-001"),
            ("link_attr", '#[link(name = "cuda")]\nextern "Rust" {}\n', "ERR-DEP-INV-002-SRC-LINK-ATTR-001"),
            ("pyo3_use", "use pyo3::Python;\n", "ERR-DEP-INV-002-SRC-FOREIGN-BINDING-001"),
            ("dlopen", "pub fn x() { let _ = libloading::Library::new(\"a\"); }\n", "ERR-DEP-INV-002-SRC-DYNAMIC-LOAD-001"),
            ("python_cmd", 'pub fn x() { let _ = std::process::Command::new("python3"); }\n', "ERR-DEP-INV-002-SRC-FOREIGN-PROCESS-001"),
            ("node_cmd", 'pub fn x() { let _ = std::process::Command::new("node"); }\n', "ERR-DEP-INV-002-SRC-FOREIGN-PROCESS-001"),
            ("bash_cmd", 'pub fn x() { let _ = std::process::Command::new("bash"); }\n', "ERR-DEP-INV-002-SRC-FOREIGN-PROCESS-001"),
        ]
        for label, snippet, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                repo = make_synthetic_clean_repo(Path(td))
                (repo / "crates" / "fss-sample" / "src" / "bad.rs").write_text(snippet, encoding="utf-8")
                rc, rep = self._run_fixture(repo)
                self.assertNotEqual(rc, 0)
                codes = {f["code"] for f in rep["findings"]}
                self.assertIn(expected_code, codes)

    def test_rejects_non_rust_files_foreign_manifests_and_native_build_rs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            (repo / "crates" / "fss-sample" / "src" / "helper.py").write_text("print('bad')\n", encoding="utf-8")
            (repo / "crates" / "fss-sample" / "src" / "shim.cpp").write_text("int f(){return 0;}\n", encoding="utf-8")
            (repo / "crates" / "fss-sample" / "package.json").write_text('{"name":"bad"}\n', encoding="utf-8")
            (repo / "crates" / "fss-sample" / "build.rs").write_text(
                'fn main() { cc::Build::new().file("x.c").compile("x"); }\n',
                encoding="utf-8",
            )
            rc, rep = self._run_fixture(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-INV-002-NON-RUST-SRC-001", codes)
            self.assertIn("ERR-DEP-INV-002-FOREIGN-MANIFEST-001", codes)
            self.assertIn("ERR-DEP-INV-002-BUILD-SCRIPT-FOREIGN-001", codes)

    def test_rejects_constitution_drift_and_unpinned_toolchain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "nightly"\n', encoding="utf-8")
            cpath = repo / "architecture" / "dependency_constitution.json"
            cdoc = json.loads(cpath.read_text(encoding="utf-8"))
            cdoc["production"]["cCppFfi"] = True
            cpath.write_text(json.dumps(cdoc), encoding="utf-8")
            rc, rep = self._run_fixture(repo)
            self.assertNotEqual(rc, 0)
            codes = {f["code"] for f in rep["findings"]}
            self.assertIn("ERR-DEP-INV-002-TOOLCHAIN-PIN-001", codes)
            self.assertIn("ERR-DEP-INV-002-CONSTITUTION-FIELD-001", codes)


class DepInv002AuthorityCancellationAndBundleIntegrityTests(unittest.TestCase):
    def test_bundle_consistency_and_live_gate_reject_incomplete_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = make_synthetic_clean_repo(root)
            bundle = root / "bundle"
            self.assertEqual(v.main([
                "verify", "--authority", "test", "--repo-root", str(repo),
                "--skip-cargo-metadata", "--bundle-dir", str(bundle),
            ]), 0)
            path = bundle / "manifest.json"
            original = path.read_bytes()
            for field in ("terminalState", "artifacts", "contractBasis"):
                with self.subTest(field=field):
                    manifest = json.loads(original)
                    if field == "artifacts":
                        manifest[field]["findings.json"] = manifest[field]["report.json"]
                    else:
                        manifest[field] = "inconsistent"
                    del manifest["manifestDigest"]
                    manifest["manifestDigest"] = v.sha256_bytes(v.canonical_json_bytes(manifest))
                    path.write_bytes(v.canonical_json_bytes(manifest))
                    self.assertFalse(v.verify_bundle(bundle)[0])
            path.write_bytes(b"[]")
            self.assertFalse(v.verify_bundle(bundle)[0])
            path.write_bytes(original)
            self.assertTrue(v.verify_bundle(bundle)[0])
            self.assertFalse(v.verify_bundle(bundle, require_live=True)[0])

            # Even a correctly checksummed set cannot omit a phase or disagree
            # about which files the verifier scanned.
            report = json.loads((bundle / "report.json").read_bytes())
            events = [json.loads(line) for line in (bundle / "events.jsonl").read_bytes().splitlines()]
            for changed_events, census in (
                (events[:-1], report["languageCensus"]),
                (events, {**report["languageCensus"], "productionRustFilesScanned": 7}),
            ):
                v.publish_bundle(bundle, report=report, events=changed_events, census=census,
                                 closure_summary=report["closureScan"])
                self.assertFalse(v.verify_bundle(bundle)[0])

    def test_unauthorized_stale_generation_and_cancellation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))

            b_unauth = Path(td) / "unauth"
            rc = v.main(["verify", "--authority", "", "--repo-root", str(repo), "--skip-cargo-metadata", "--bundle-dir", str(b_unauth)])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads((b_unauth / "report.json").read_text())["terminalState"], "unauthorized")

            b_stale = Path(td) / "stale"
            rc = v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--generation", "1", "--expected-generation", "2", "--skip-cargo-metadata", "--bundle-dir", str(b_stale)])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads((b_stale / "report.json").read_text())["terminalState"], "stale_generation")

            b_cancel = Path(td) / "cancel"
            rc = v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--cancel-after-phase", "2", "--skip-cargo-metadata", "--bundle-dir", str(b_cancel)])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads((b_cancel / "report.json").read_text())["terminalState"], "cancelled")
            for negative in (b_stale, b_cancel):
                self.assertTrue(v.verify_bundle(negative)[0])
                self.assertFalse(v.verify_bundle(negative, require_live=True)[0])

    def test_verify_bundle_rejects_tamper_traversal_and_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            bdir = Path(td) / "bundle"
            rc = v.main(["verify", "--authority", "a", "--repo-root", str(repo), "--skip-cargo-metadata", "--bundle-dir", str(bdir)])
            self.assertEqual(rc, 0)
            ok, _ = v.verify_bundle(bdir)
            self.assertTrue(ok)

            # 1. Tamper report.json -> sha256 mismatch
            tampered = Path(td) / "tampered"
            shutil.copytree(bdir, tampered)
            (tampered / "report.json").write_text('{"tampered":true}\n', encoding="utf-8")
            ok, doc = v.verify_bundle(tampered)
            self.assertFalse(ok)
            self.assertTrue(any("sha256 mismatch" in e or "byte length mismatch" in e for e in doc["errors"]))

            # 2. Path traversal in manifest.json -> rejected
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

            # 3. Secret redaction works on raw strings
            redacted = v.redact_secrets("Authorization: Bearer supersecret12345 sk_live_abcd12345")
            self.assertNotIn("supersecret12345", redacted)
            self.assertNotIn("sk_live_abcd12345", redacted)

    def test_cli_surfaces_render_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = make_synthetic_clean_repo(Path(td))
            for surface in ("json", "cli", "mcp", "human"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS_DIR / "dep_inv_002_one_shipping_language_verifier.py"),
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
