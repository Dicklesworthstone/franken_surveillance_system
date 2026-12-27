#!/usr/bin/env python3
from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "scripts"))
import importlib.util
spec = importlib.util.spec_from_file_location("check_policy", ROOT / "scripts/check-policy.py")
check_policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_policy)
import dependency_audit


def make_clean_policy_dict() -> dict:
    return {
        "policy": {
            "closed_universe": True,
            "direct_crates_must_be_allowlisted": True,
            "transitive_closure_must_be_censused": True,
            "new_external_dependency_requires_dep_record_and_adr": True,
            "fss_crates_must_forbid_unsafe": True,
            "fss_unsafe_exceptions_allowed": False,
            "c_or_cpp_ffi_allowed": False,
            "dynamic_loading_allowed": False,
            "foreign_runtime_production_boundary_allowed": False,
            "release_resolution_must_be_locked_and_offline": True,
            "build_scripts_may_not_use_network": True,
            "runtime_acquisition_allowed": False,
            "foreign_executables_allowed_in_production": False,
            "serde_may_not_define_durable_bytes": True,
            "hosted_ci_is_not_release_authority": True,
            "asupersync_is_only_async_runtime": True,
        },
        "in_house": {
            "allowed_families": [
                "asupersync", "frankensqlite", "fsqlite-*", "frankenfs", "ffs-*",
                "frankensearch", "frankensearch-*", "franken_markdown", "fmd-*",
                "frankengraphdb", "fgdb-*", "franken_networkx", "fnx-*",
                "frankentorch", "ft-*", "fastmcp_rust", "fastmcp-*",
                "eidetic_engine_cli", "ee-*", "frankentui", "frankentui-*"
            ]
        },
        "fundamental": {
            "allowed_subject_to_audit": ["serde", "serde_json"]
        },
        "forbidden": {
            "crates": [
                "tokio", "async-std", "smol", "glommio", "monoio", "rayon",
                "reqwest", "hyper", "rusqlite", "sqlx", "diesel", "rocksdb",
                "pyo3", "opencv", "ffmpeg-next", "gstreamer", "ort", "tch"
            ]
        },
    }


def make_valid_crate(crate_dir: Path, name: str, extra_manifest: str = "") -> None:
    crate_dir.mkdir(parents=True, exist_ok=True)
    manifest = f"""[package]
name = "{name}"
version = "0.0.1"
edition = "2024"
{extra_manifest}
"""
    (crate_dir / "Cargo.toml").write_text(manifest, encoding="utf-8")
    src_dir = crate_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "lib.rs").write_text("#![forbid(unsafe_code)]\npub fn ok() {}\n", encoding="utf-8")


class CheckPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "nightly-2026-08-31"\n', encoding="utf-8")
        (self.root / "Cargo.lock").write_text('version = 3\n', encoding="utf-8")
        self.old_root = check_policy.ROOT
        self.old_errors = list(check_policy.errors)
        check_policy.ROOT = self.root
        check_policy.errors = []

    def tearDown(self) -> None:
        check_policy.ROOT = self.old_root
        check_policy.errors = self.old_errors
        self.tmp.cleanup()

    def test_cargo_policy_clean_passes(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a", "crates/crate-b"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a")
        make_valid_crate(self.root / "crates" / "crate-b", "crate-b", extra_manifest='[dependencies]\ncrate-a = { path = "../crate-a" }\n')

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertEqual(check_policy.errors, [])

    def test_cargo_policy_target_cfg_forbidden_dependency_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        a_extra = """[target.'cfg(windows)'.dependencies]
tokio = { version = "1.0", default-features = false }
"""
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a", extra_manifest=a_extra)

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("forbidden direct dependency: tokio" in err or "DEP-AUD-015" in err for err in check_policy.errors))

    def test_cargo_policy_target_cfg_build_dependency_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        a_extra = """[target.'cfg(target_os = "linux")'.build-dependencies]
serde = { version = "1.0", default-features = false }
"""
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a", extra_manifest=a_extra)

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("build dependency is prohibited" in err or "DEP-AUD-014" in err for err in check_policy.errors))

    def test_cargo_policy_target_root_missing_forbid_unsafe_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a")
        bin_dir = self.root / "crates" / "crate-a" / "src" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        (bin_dir / "bypass.rs").write_text('fn main() { println!("no forbid"); }\n', encoding="utf-8")

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("target root lacks unconditional #![forbid(unsafe_code)]" in err or "DEP-AUD-021" in err for err in check_policy.errors))

    def test_cargo_policy_path_dependency_undeclared_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        make_valid_crate(self.root / "crates" / "rogue", "rogue")
        a_extra = """[dependencies]
rogue = { path = "../rogue" }
"""
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a", extra_manifest=a_extra)

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("undeclared non-member crate" in err or "DEP-AUD-019" in err or "DEP-AUD-016" in err for err in check_policy.errors))

    def test_cargo_policy_path_dependency_escaping_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        a_extra = """[dependencies]
outside = { path = "../../../outside" }
"""
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a", extra_manifest=a_extra)

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("escapes the frozen repository/sibling closure" in err or "DEP-AUD-012" in err for err in check_policy.errors))

    def test_cargo_policy_out_of_repo_patch_fails(self) -> None:
        """Round-4 item 5: the policy lane runs manifest_source_override_audit (DEP-AUD-048)."""
        outside = self.root.parent / (self.root.name + "-patchsrc")
        (outside / "serde" / "src").mkdir(parents=True, exist_ok=True)
        (outside / "serde" / "Cargo.toml").write_text('[package]\nname = "serde"\nversion = "1.0.0"\nedition = "2024"\n', encoding="utf-8")
        self.addCleanup(shutil.rmtree, outside, True)
        root_cargo = (
            '[workspace]\nresolver = "3"\nmembers = ["crates/crate-a"]\n\n'
            '[workspace.lints.rust]\nunsafe_code = "forbid"\n\n'
            f'[patch.crates-io]\nserde = {{ path = "{outside / "serde"}" }}\n'
        )
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a")
        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("DEP-AUD-048" in err for err in check_policy.errors), check_policy.errors)

    def test_cargo_policy_git_unpinned_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        a_extra = """[dependencies]
asupersync = { git = "https://github.com/example/asupersync", default-features = false }
"""
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a", extra_manifest=a_extra)

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("Git dependency lacks an exact 40-hex rev" in err or "DEP-AUD-013" in err for err in check_policy.errors))

    def test_cargo_policy_external_without_default_features_false_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        a_extra = """[dependencies]
serde = { version = "1.0" }
"""
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a", extra_manifest=a_extra)

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("external dependency must set default-features = false" in err or "DEP-AUD-017" in err for err in check_policy.errors))

    def test_cargo_policy_duplicate_member_fails(self) -> None:
        root_cargo = """[workspace]
resolver = "3"
members = ["crates/crate-a", "crates/*"]

[workspace.lints.rust]
unsafe_code = "forbid"
"""
        (self.root / "Cargo.toml").write_text(root_cargo, encoding="utf-8")
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a")

        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any("workspace membership duplicate or ambiguous" in err or "DEP-AUD-024" in err for err in check_policy.errors))

    def test_manifest_files_excluded_from_source_files(self) -> None:
        manifest_files = check_policy.MANIFEST_FILES
        self.assertIn(Path("MANIFEST.sha256"), manifest_files)
        self.assertIn(Path("MANIFEST.delta.sha256"), manifest_files)
        self.assertFalse(check_policy.included(self.root / "MANIFEST.sha256"))
        self.assertFalse(check_policy.included(self.root / "MANIFEST.delta.sha256"))

    def test_source_files_prunes_excluded_trees_and_matches_included(self) -> None:
        (self.root / "docs").mkdir()
        (self.root / "docs" / "keep.md").write_text("# keep\n", encoding="utf-8")
        (self.root / "docs" / "data.json").write_text("{}\n", encoding="utf-8")
        for excluded_rel in (
            "target/debug/skip.json",
            ".git/objects/skip.json",
            ".agent_mail.db/skip.json",
            "qualification-artifacts/run/skip.json",
            "device-fixtures/private/skip.md",
            "website/node_modules/pkg/skip.json",
            "website/.next/cache/skip.json",
            "website/out/index.json",
            "website/.wrangler/state/skip.md",
            "scripts/__pycache__/skip.md",
        ):
            p = self.root / excluded_rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("ignored\n", encoding="utf-8")
            self.assertFalse(check_policy.included(p), excluded_rel)
        self.assertEqual(
            [p.relative_to(self.root).as_posix() for p in check_policy.source_files(".json")],
            ["docs/data.json"],
        )
        self.assertEqual(
            [p.relative_to(self.root).as_posix() for p in check_policy.source_files(".md")],
            ["docs/keep.md"],
        )

    def test_live_check_policy_cargo_policy_passes(self) -> None:
        check_policy.ROOT = ROOT
        check_policy.errors = []
        policy_dict = check_policy.load_toml("architecture/dependency_allowlist.toml")
        check_policy.cargo_policy(policy_dict)
        self.assertEqual(check_policy.errors, [])

    def test_live_workflow_policy_passes(self) -> None:
        check_policy.ROOT = ROOT
        check_policy.errors = []
        check_policy.workflow_policy()
        self.assertEqual(check_policy.errors, [])

    def test_workflow_policy_unpinned_action_fails(self) -> None:
        workflows_dir = self.root / ".github" / "workflows"
        workflows_dir.mkdir(parents=True, exist_ok=True)
        bad_wf = """name: test
# local authoritative, hosted workflow is supplementary only
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: bash scripts/qualify.sh
"""
        (workflows_dir / "ci.yml").write_text(bad_wf, encoding="utf-8")
        check_policy.ROOT = self.root
        check_policy.errors = []
        check_policy.workflow_policy()
        self.assertTrue(any("unpinned or comment-lacking workflow action" in err for err in check_policy.errors))

    def test_workflow_policy_named_step_and_missing_ref_fail(self) -> None:
        workflows_dir = self.root / ".github" / "workflows"
        workflows_dir.mkdir(parents=True, exist_ok=True)
        cases = [
            (
                "named_step_mutable_tag",
                "      - name: Upload\n        uses: actions/upload-artifact@v4\n",
                "unpinned or comment-lacking workflow action",
            ),
            (
                "named_step_unreviewed_sha",
                "      - name: Upload\n        uses: actions/upload-artifact@b4b15b8c7c6ac21ea08fcf65892d2ee8f75cf882 # v4.4.3\n",
                "unreviewed workflow action",
            ),
            (
                "missing_at_ref",
                "      - name: Checkout\n        uses: actions/checkout # v4.2.2\n",
                "unpinned or comment-lacking workflow action",
            ),
            (
                "multi_space_dash_unpinned",
                "      -   uses: actions/checkout@v4\n",
                "unpinned or comment-lacking workflow action",
            ),
        ]
        for label, step_snippet, expected_substr in cases:
            with self.subTest(case=label):
                wf = (
                    "name: test\n"
                    "# local authoritative, hosted workflow is supplementary only\n"
                    "on: push\n"
                    "jobs:\n"
                    "  test:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      # uses: actions/checkout@v4\n"
                    f"{step_snippet}"
                    "      - run: bash scripts/qualify.sh\n"
                )
                (workflows_dir / "ci.yml").write_text(wf, encoding="utf-8")
                check_policy.ROOT = self.root
                check_policy.errors = []
                check_policy.workflow_policy()
                self.assertEqual(len(check_policy.errors), 1, check_policy.errors)
                self.assertIn(expected_substr, check_policy.errors[0])

    def test_workflow_policy_named_step_pinned_allowed_passes(self) -> None:
        workflows_dir = self.root / ".github" / "workflows"
        workflows_dir.mkdir(parents=True, exist_ok=True)
        good_wf = """name: test
# local authoritative, hosted workflow is supplementary only
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      # uses: actions/checkout@v4
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - name: Upload
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
      - run: bash scripts/qualify.sh
"""
        (workflows_dir / "ci.yml").write_text(good_wf, encoding="utf-8")
        check_policy.ROOT = self.root
        check_policy.errors = []
        check_policy.workflow_policy()
        self.assertEqual(check_policy.errors, [])

    def test_slo_validate_failure_fails_policy_even_without_error_severity(self) -> None:
        import slo_validate
        orig_validate = slo_validate.validate_slos
        try:
            slo_validate.validate_slos = lambda root=ROOT, slos_path=None, costs_path=None, claims_path=None: (
                False, [slo_validate.SloFinding("warning", "CODE-WARN-001", "path/to/file", "warning message")], {}
            )
            check_policy.ROOT = ROOT
            check_policy.errors = []
            check_policy.check_slo_policy(ROOT)
            self.assertTrue(
                any("SLO-VAL-FAILED" in err or "CODE-WARN-001" in err for err in check_policy.errors),
                f"check-policy must record an error when slo_valid is False even with only warnings, got: {check_policy.errors}",
            )
        finally:
            slo_validate.validate_slos = orig_validate


class CheckPolicyFixtureCase(unittest.TestCase):
    """Temp-root fixture shared by the enforcement tests below (no inherited test methods)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "nightly-2026-08-31"\n', encoding="utf-8")
        (self.root / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
        self.old_root = check_policy.ROOT
        self.old_errors = list(check_policy.errors)
        check_policy.ROOT = self.root
        check_policy.errors = []

    def tearDown(self) -> None:
        check_policy.ROOT = self.old_root
        check_policy.errors = self.old_errors
        self.tmp.cleanup()


class CheckPolicySerdeDurableBytesTests(CheckPolicyFixtureCase):
    """fss-x4a.9.17: check-policy's cargo_policy enforces DEP-AUD-023, not just the policy boolean."""

    def _workspace(self, lib_body: str) -> None:
        (self.root / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["crates/crate-a"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n',
            encoding="utf-8",
        )
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a")
        (self.root / "crates" / "crate-a" / "src" / "lib.rs").write_text("#![forbid(unsafe_code)]\n" + lib_body, encoding="utf-8")

    def test_cargo_policy_serde_derive_fails(self) -> None:
        self._workspace("#[derive(serde::Serialize)]\npub struct Durable;\n")
        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any(err.startswith("DEP-AUD-023") and "src/lib.rs:2" in err for err in check_policy.errors), check_policy.errors)

    @unittest.skipUnless(sys.version_info >= (3, 14), "isolated interpreter fast path")
    def test_concurrent_source_scans_return_all_diagnostics_in_serial_order(self) -> None:
        self._workspace('#[derive(serde::Serialize)]\nconst TEST_DOMAIN: &str = "fss.unknown.v1";\n')
        scripts = self.root / "scripts"
        scripts.mkdir()
        receipt = scripts / "example_qualification.py"
        receipt.write_text('receipt = {"status": "passed"}\n', encoding="utf-8")
        registry = self.root / "registries"
        registry.mkdir()
        for name in ("SCHEMAS.md", "DIGEST_DOMAINS.md"):
            (registry / name).write_text("", encoding="utf-8")
        policy = make_clean_policy_dict()
        check_policy.cargo_policy(policy)
        check_policy._domain_and_receipt_checks()
        expected = list(check_policy.errors)
        self.assertTrue(any("DEP-AUD-023" in e for e in expected), expected)
        self.assertTrue(any("fss.unknown.v1" in e for e in expected), expected)
        self.assertTrue(any("example_qualification.py" in e for e in expected), expected)
        check_policy.errors.clear()
        with check_policy.ThreadPoolExecutor(max_workers=2) as pool:
            cargo = pool.submit(check_policy._isolated_scan, policy)
            domains = pool.submit(check_policy._isolated_scan, None)
            right, right_notes = domains.result()
            left, left_notes = cargo.result()
        self.assertEqual(check_policy.errors, [])
        self.assertEqual(left + right, expected)
        self.assertEqual(left_notes + right_notes, [])
        receipt.write_text('x = 1\n', encoding="utf-8")
        fresh, _ = check_policy._isolated_scan(None)
        self.assertFalse(any("example_qualification.py" in e for e in fresh))

    def test_cargo_policy_commented_serde_derive_passes(self) -> None:
        self._workspace("// #[derive(serde::Serialize)]\npub struct Durable;\n")
        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertEqual(check_policy.errors, [])

    def test_cargo_policy_serde_grouped_use_and_raw_ident_fails(self) -> None:
        cases = [
            "use {bincode};\n",
            "pub use {postcard};\n",
            "use {serde, rmp_serde};\n",
            "use {postcard as pc};\n",
            "use r#bincode;\n",
            "extern crate r#serde;\n",
        ]
        for src in cases:
            with self.subTest(src=src):
                check_policy.errors.clear()
                self._workspace(src)
                check_policy.cargo_policy(make_clean_policy_dict())
                self.assertTrue(
                    any(err.startswith("DEP-AUD-023") and "src/lib.rs:2" in err for err in check_policy.errors),
                    (src, check_policy.errors),
                )



class CheckPolicyOfflineBuildTests(CheckPolicyFixtureCase):
    """fss-x4a.26.3: check-policy enforces DEP-AUD-026 (build-script network deny-list) and
    DEP-AUD-027 (sealed-offline qualify.sh), not just build_scripts_may_not_use_network = true."""

    def test_cargo_policy_build_script_network_fails(self) -> None:
        (self.root / "Cargo.toml").write_text(
            '[workspace]\nresolver = "3"\nmembers = ["crates/crate-a"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n',
            encoding="utf-8",
        )
        make_valid_crate(self.root / "crates" / "crate-a", "crate-a")
        (self.root / "crates" / "crate-a" / "build.rs").write_text(
            '#![forbid(unsafe_code)]\nfn main() { let _ = std::process::Command::new("curl"); }\n', encoding="utf-8"
        )
        check_policy.cargo_policy(make_clean_policy_dict())
        self.assertTrue(any(err.startswith("DEP-AUD-026") and "build.rs:2" in err for err in check_policy.errors), check_policy.errors)

    def test_cargo_policy_build_script_network_wrapped_command_fails(self) -> None:
        cases = [
            '#![forbid(unsafe_code)]\nfn main() { let _ = std::process::Command::new(&"curl"); }\n',
            '#![forbid(unsafe_code)]\nfn main() { let _ = std::process::Command::new(("git")); }\n',
        ]
        for body in cases:
            with self.subTest(body=body):
                check_policy.errors.clear()
                (self.root / "Cargo.toml").write_text(
                    '[workspace]\nresolver = "3"\nmembers = ["crates/crate-a"]\n\n[workspace.lints.rust]\nunsafe_code = "forbid"\n',
                    encoding="utf-8",
                )
                make_valid_crate(self.root / "crates" / "crate-a", "crate-a")
                (self.root / "crates" / "crate-a" / "build.rs").write_text(body, encoding="utf-8")
                check_policy.cargo_policy(make_clean_policy_dict())
                self.assertTrue(any(err.startswith("DEP-AUD-026") and "build.rs:2" in err for err in check_policy.errors), check_policy.errors)


    def test_qualify_offline_policy_missing_offline_fails(self) -> None:
        script = self.root / "scripts" / "qualify.sh"
        script.parent.mkdir(parents=True)
        script.write_text(
            '#!/usr/bin/env bash\nexport CARGO_NET_OFFLINE=true\nrun check rustup run "$tc" cargo check --locked --workspace\n',
            encoding="utf-8",
        )
        check_policy.qualify_offline_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-027") and "scripts/qualify.sh:3" in err for err in check_policy.errors), check_policy.errors)

    def test_qualify_offline_policy_missing_script_fails(self) -> None:
        check_policy.qualify_offline_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-027") for err in check_policy.errors), check_policy.errors)

    def test_live_qualify_offline_policy_passes(self) -> None:
        check_policy.ROOT = ROOT
        check_policy.qualify_offline_policy()
        self.assertEqual(check_policy.errors, [])


class CheckPolicyDoctestStepTests(CheckPolicyFixtureCase):
    """fss-tgwit: check-policy mirrors DEP-AUD-028, the recorded `cargo test --workspace --doc` step
    that scripts/qualify.sh's rust lane needs because `--all-targets` never runs doctests."""

    def test_qualify_doctest_policy_missing_step_fails(self) -> None:
        script = self.root / "scripts" / "qualify.sh"
        script.parent.mkdir(parents=True)
        script.write_text(
            '#!/usr/bin/env bash\nexport CARGO_NET_OFFLINE=true\nrust_lane() {\n'
            '  run test rustup run "$tc" cargo test --locked --offline --workspace --all-targets\n}\n',
            encoding="utf-8",
        )
        check_policy.qualify_doctest_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-028") and "scripts/qualify.sh:3" in err for err in check_policy.errors), check_policy.errors)

    def test_qualify_doctest_policy_missing_script_fails(self) -> None:
        check_policy.qualify_doctest_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-028") for err in check_policy.errors), check_policy.errors)

    def test_qualify_doctest_policy_echo_and_colon_bypass_fails(self) -> None:
        cases = [
            '  run doctest echo cargo test --workspace --doc\n',
            '  run doctest : # cargo test --workspace --doc\n',
        ]
        for line in cases:
            with self.subTest(line=line):
                check_policy.errors.clear()
                script = self.root / "scripts" / "qualify.sh"
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text(
                    '#!/usr/bin/env bash\nexport CARGO_NET_OFFLINE=true\nrust_lane() {\n'
                    + line + '}\n',
                    encoding="utf-8",
                )
                check_policy.qualify_doctest_policy()
                self.assertTrue(any(err.startswith("DEP-AUD-028") and "scripts/qualify.sh:3" in err for err in check_policy.errors), check_policy.errors)


    def test_live_qualify_doctest_policy_passes(self) -> None:
        check_policy.ROOT = ROOT
        check_policy.qualify_doctest_policy()
        self.assertEqual(check_policy.errors, [])


SEALED_QUALIFY_SH = (
    "#!/usr/bin/env bash\nexport CARGO_NET_OFFLINE=true\nexport RUSTUP_AUTO_INSTALL=0\n"
    'run check rustup run "$tc" cargo check --locked --offline --workspace\n'
)


class CheckPolicyRustupAndReleaseSealTests(CheckPolicyFixtureCase):
    """fss-x4a.26.3 follow-up: check-policy's DEP-AUD-027 mirror requires the top-level
    `export RUSTUP_AUTO_INSTALL=0` and polices scripts/release_qualify.sh as well as qualify.sh."""

    def write(self, name: str, text: str) -> None:
        script = self.root / "scripts" / name
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(text, encoding="utf-8")

    def test_qualify_offline_policy_requires_rustup_export(self) -> None:
        self.write("qualify.sh", SEALED_QUALIFY_SH.replace("export RUSTUP_AUTO_INSTALL=0\n", ""))
        self.write("release_qualify.sh", SEALED_QUALIFY_SH)
        check_policy.qualify_offline_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-027") and "RUSTUP_AUTO_INSTALL" in err and "scripts/qualify.sh" in err for err in check_policy.errors), check_policy.errors)

    def test_qualify_offline_policy_polices_release_script(self) -> None:
        self.write("qualify.sh", SEALED_QUALIFY_SH)
        self.write("release_qualify.sh", SEALED_QUALIFY_SH.replace("--locked --offline --workspace", "--locked --workspace"))
        check_policy.qualify_offline_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-027") and "scripts/release_qualify.sh:4" in err for err in check_policy.errors), check_policy.errors)

    def test_qualify_offline_policy_missing_release_script_fails(self) -> None:
        self.write("qualify.sh", SEALED_QUALIFY_SH)
        check_policy.qualify_offline_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-027") and "release_qualify.sh" in err for err in check_policy.errors), check_policy.errors)

    def test_positive_control_both_sealed_scripts_pass(self) -> None:
        self.write("qualify.sh", SEALED_QUALIFY_SH)
        self.write("release_qualify.sh", SEALED_QUALIFY_SH)
        check_policy.qualify_offline_policy()
        self.assertEqual(check_policy.errors, [])


class CheckPolicyRustupInstallAndQuotingTests(CheckPolicyFixtureCase):
    """fss-x4a.26.3 follow-up: check-policy's DEP-AUD-027 mirror rejects network-fetching rustup
    commands with file:line and ignores quoted `cargo ...` text in messages."""

    def write(self, name: str, text: str) -> None:
        script = self.root / "scripts" / name
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(text, encoding="utf-8")

    def test_rustup_install_forms_fail_with_line(self) -> None:
        for extra in ('rustup run --install "$tc" cargo build --offline\n', 'rustup toolchain install "$tc"\n', 'rustup install "$tc"\n', "rustup update\n"):
            with self.subTest(extra=extra):
                check_policy.errors = []
                self.write("qualify.sh", SEALED_QUALIFY_SH)
                self.write("release_qualify.sh", SEALED_QUALIFY_SH + extra)
                check_policy.qualify_offline_policy()
                self.assertEqual(len(check_policy.errors), 1, check_policy.errors)
                self.assertTrue(check_policy.errors[0].startswith("DEP-AUD-027"), check_policy.errors)
                self.assertIn("scripts/release_qualify.sh:5:", check_policy.errors[0])

    def test_quoted_cargo_text_passes_but_unquoted_cargo_after_it_fails(self) -> None:
        self.write("qualify.sh", SEALED_QUALIFY_SH + "printf 'cargo metadata receipt missing: %s\\n' \"$f\" >&2 # cargo build\n")
        self.write("release_qualify.sh", SEALED_QUALIFY_SH)
        check_policy.qualify_offline_policy()
        self.assertEqual(check_policy.errors, [])
        self.write("release_qualify.sh", SEALED_QUALIFY_SH + "printf 'cargo ok\\n'; bash -c \"cargo build --locked\"\n")
        check_policy.qualify_offline_policy()
        self.assertTrue(any(err.startswith("DEP-AUD-027") and "scripts/release_qualify.sh:5:" in err for err in check_policy.errors), check_policy.errors)


class CheckPolicyDigestDomainRegistrationTests(CheckPolicyFixtureCase):
    """fss-rir2v: every non-test DOMAIN constant with an fss.*.vN value must be registered."""

    REGISTRY_HEADER = "| ID | Domain | Scope | Authority | Invariant rule |\n|---|---|---|---|---|\n"

    def _registries(self, digest_rows: str = "", schema_rows: str = "") -> None:
        registries = self.root / "registries"
        registries.mkdir(exist_ok=True)
        (registries / "DIGEST_DOMAINS.md").write_text("# Domains\n\n" + self.REGISTRY_HEADER + digest_rows, encoding="utf-8")
        (registries / "SCHEMAS.md").write_text(
            "# Schemas\n\n| ID | Schema | File | Authority | Compatibility rule |\n|---|---|---|---|---|\n" + schema_rows,
            encoding="utf-8",
        )

    def _rust(self, relative: str, body: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")

    def test_domain_prefilters_keep_positions_and_see_edits(self) -> None:
        path = "crates/fss-x/src/lib.rs"
        self._rust(path, 'const DOMAIN: &str = "x";\nenc.text("value");\n')
        self.assertEqual(check_policy.digest_domain_constants(self.root), [])
        self.assertEqual(check_policy.inline_encoder_digest_domains(self.root), [])
        self._rust(
            path,
            '#[cfg(test)] mod tests {\nconst DOMAIN: &str = "fss.hidden.v1";\n'
            'fn f() { enc.text("fss.hidden.v2"); }\n}\n'
            'pub(crate) const TEST_DOMAIN_1: &[u8] =\nb"fss.live.v1";\n'
            'fn f() { enc.text(\n"fss.live.v2"); }\n',
        )
        self.assertEqual(check_policy.digest_domain_constants(self.root),
                         [("fss.live.v1", path, 5, "TEST_DOMAIN_1")])
        self.assertEqual(check_policy.inline_encoder_digest_domains(self.root),
                         [("fss.live.v2", path, 7)])

    def test_planted_unregistered_domain_constant_fails(self) -> None:
        self._registries("| `SCHEMA-DOMAIN-KNOWN-001` | `fss.known.v1` | Core | authority | rule |\n")
        self._rust(
            "crates/fss-x/src/lib.rs",
            'pub const KNOWN_DOMAIN: &str = "fss.known.v1";\n'
            'pub(crate) const ROGUE_DIGEST_DOMAIN: &[u8] =\n    b"fss.rogue_planted.v2\\0";\n',
        )
        problems = check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset())
        self.assertEqual(len(problems), 1, problems)
        self.assertTrue(problems[0].startswith("DIGEST-DOMAIN-UNREGISTERED: crates/fss-x/src/lib.rs:2:"), problems)
        self.assertIn("ROGUE_DIGEST_DOMAIN = 'fss.rogue_planted.v2'", problems[0])

    def test_check_entrypoint_fails_on_planted_constant(self) -> None:
        # Uses the committed allowlist: a planted domain is never admitted by it.
        self._registries()
        self._rust("crates/fss-x/src/codec.rs", '    const DOMAIN: &str = "fss.planted_entrypoint.v1";\n')
        check_policy.check_digest_domain_registration(self.root)
        self.assertTrue(
            any(err.startswith("DIGEST-DOMAIN-UNREGISTERED:") and "fss.planted_entrypoint.v1" in err for err in check_policy.errors),
            check_policy.errors,
        )

    def test_registered_in_either_registry_passes(self) -> None:
        self._registries(
            "| `SCHEMA-DOMAIN-A-001` | `fss.a.v1` | Core | authority | rule |\n",
            "| `SCHEMA-B-001` | `fss.b.v1` | `schemas/b.v1.json` | authority | rule |\n",
        )
        self._rust("crates/fss-x/src/lib.rs", 'const A_DOMAIN: &str = "fss.a.v1";\nconst B_DOMAIN_TAG: &str = "fss.b.v1";\n')
        self.assertEqual(check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset()), [])

    def test_test_code_and_non_domain_names_are_out_of_scope(self) -> None:
        self._registries()
        self._rust("crates/fss-x/tests/contract.rs", 'const T_DOMAIN: &str = "fss.test_only.v1";\n')
        self._rust("crates/fss-x/src/tests.rs", 'const T_DOMAIN: &str = "fss.test_only_two.v1";\n')
        self._rust(
            "crates/fss-x/src/lib.rs",
            'const SCHEMA: &str = "fss.not_a_domain_name.v1";\n'
            '#[cfg(test)]\nmod tests {\n    const INNER_DOMAIN: &str = "fss.inline_test.v1";\n}\n'
            '/// const DOC_DOMAIN: &str = "fss.doc_example.v1";\n',
        )
        self.assertEqual(check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset()), [])

    def test_allowlist_admits_baseline_and_refuses_stale_entries(self) -> None:
        self._registries("| `SCHEMA-DOMAIN-DONE-001` | `fss.done.v1` | Core | authority | rule |\n")
        self._rust("crates/fss-x/src/lib.rs", 'const OLD_DOMAIN: &str = "fss.baseline.v1";\nconst DONE_DOMAIN: &str = "fss.done.v1";\n')
        self.assertEqual(check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset({"fss.baseline.v1"})), [])
        stale = check_policy.digest_domain_registration_policy(
            self.root, allowlist=frozenset({"fss.baseline.v1", "fss.done.v1", "fss.gone.v1"})
        )
        self.assertEqual(len(stale), 2, stale)
        self.assertTrue(all(problem.startswith("DIGEST-DOMAIN-ALLOWLIST-STALE:") for problem in stale), stale)

    def test_live_tree_passes_with_the_committed_allowlist(self) -> None:
        self.assertEqual(check_policy.digest_domain_registration_policy(ROOT), [])

    def test_planted_inline_encoder_tag_fails(self) -> None:
        self._registries()
        self._rust(
            "crates/fss-x/src/codec.rs",
            'fn encode(e: &mut CanonicalEncoder) {\n'
            '    e.text("fss.planted_inline.v1");\n'
            '}\n',
        )
        problems = check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset())
        self.assertEqual(len(problems), 1, problems)
        self.assertTrue(problems[0].startswith("DIGEST-DOMAIN-UNREGISTERED: crates/fss-x/src/codec.rs:2:"), problems)
        self.assertIn("inline encoder tag 'fss.planted_inline.v1'", problems[0])

    def test_registered_inline_encoder_tag_passes(self) -> None:
        self._registries(digest_rows="| `SCHEMA-DOMAIN-INLINE-001` | `fss.registered_inline.v1` | Core | authority | rule |\n")
        self._rust(
            "crates/fss-x/src/codec.rs",
            'fn encode(e: &mut CanonicalEncoder) {\n    e.text("fss.registered_inline.v1");\n}\n',
        )
        self.assertEqual(check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset()), [])

    def test_observer_window_requires_unique_registered_producers(self) -> None:
        prefix = "fss.agent_report_catalog.observer_window."
        registry = ROOT / "registries/DIGEST_DOMAINS.md"
        rows = [line for line in registry.read_text(encoding="utf-8").splitlines() if prefix in line]
        self.assertEqual(len(rows), 8)
        for name in ("window.rs", "window_result.rs"):
            source = f"crates/fss-reference/src/agent_report_catalog/{name}"
            self._rust(source, (ROOT / source).read_text(encoding="utf-8"))

        def problems(entries: list[str]) -> list[str]:
            self._registries(digest_rows="\n".join(entries) + "\n")
            return check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset())

        self.assertEqual(problems(rows[::-1]), [])
        for i, row in enumerate(rows):
            tag = row.split("|")[2].strip().strip("`")
            others = rows[:i] + rows[i + 1:]
            for case, replacement in (
                ("missing", []),
                ("duplicate", [row, row]),
                ("wrong owner", [row.replace("fss-reference::", "other::")]),
                ("wrong authority", [row.replace("derived metadata", "effect")]),
                ("wrong stable ID", [row.replace("-001`", "-002`")]),
            ):
                with self.subTest(tag=tag, case=case):
                    errors = problems(others + replacement)
                    self.assertTrue(any(tag in error for error in errors), errors)

        # An otherwise valid tag in a second Rust module is an unregistered producer.
        tag = prefix + "scope.v1"
        self._rust("crates/fss-x/src/lib.rs", f'fn write() {{ encoder.text("{tag}"); }}\n')
        errors = problems(rows)
        self.assertTrue(any(tag in error and "fss-x" in error for error in errors), errors)

    def test_inline_tag_comment_lines_do_not_fire(self) -> None:
        self._registries()
        self._rust(
            "crates/fss-x/src/codec.rs",
            '// e.text("fss.doc_comment_example.v1"); classic doc example\n'
            'fn encode(e: &mut CanonicalEncoder) {}\n',
        )
        self.assertEqual(check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset()), [])

    def test_inline_tag_test_code_is_out_of_scope(self) -> None:
        self._registries()
        self._rust(
            "crates/fss-x/src/lib.rs",
            '#[cfg(test)]\nmod tests {\n    fn t(e: &mut CanonicalEncoder) { e.text("fss.inline_test_tag.v1"); }\n}\n',
        )
        self.assertEqual(check_policy.digest_domain_registration_policy(self.root, allowlist=frozenset()), [])

    def test_baseline_allowlist_reached_its_deletion_condition(self) -> None:
        # All 63 const baseline domains are registered; that allowlist stays empty forever.
        self.assertEqual(check_policy.DIGEST_DOMAIN_BASELINE_ALLOWLIST, frozenset())

    def test_inline_baseline_allowlist_is_exactly_the_live_unregistered_set(self) -> None:
        # Ratchet start (fss-bja6m, 2026-10-12): the inline baseline must exactly equal the
        # domains currently emitted unregistered in non-test code. Any drift — registered (retire
        # the entry), removed (retire it), or newly planted (fails the live-tree check) — shows up
        # here first. It may only shrink.
        registered = check_policy.registered_digest_domain_names(ROOT)
        live = {domain for domain, _, _ in check_policy.inline_encoder_digest_domains(ROOT)}
        self.assertEqual(
            check_policy.DIGEST_DOMAIN_INLINE_BASELINE_ALLOWLIST,
            frozenset(live - registered),
            "inline baseline drifted: registered/removed entries must be retired from the allowlist",
        )


if __name__ == "__main__":
    unittest.main()
