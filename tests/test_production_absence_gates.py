#!/usr/bin/env python3
"""Planted-negative regression tests for FSS-024 and FSS-149 production-absence gates.

Verifies that scripts/lab_oracle_absence.py and scripts/foreign_model_runtime_absence.py
fail closed on target-cfg/build/workspace dependencies, feature propagation, TOML
comment spoofing, examples/custom build scripts, grouped/raw-ident Rust imports,
and wrapped/path-qualified foreign process spawns.
"""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import foreign_model_runtime_absence as fmra  # noqa: E402
import lab_oracle_absence as loa  # noqa: E402


def _make_clean_lab_repo(root: Path) -> None:
    (root / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/fss-runtime", "crates/fss-app"]\n'
        '[workspace.metadata.fss]\nforeign_runtime_role = "sealed_laboratory_oracle_only"\n',
        encoding="utf-8",
    )
    (root / "crates/fss-runtime/src").mkdir(parents=True)
    (root / "crates/fss-runtime/Cargo.toml").write_text(
        '[package]\nname = "fss-runtime"\nversion = "0.0.1"\n'
        "[features]\ndefault = []\nlab-oracle = []\n",
        encoding="utf-8",
    )
    (root / "crates/fss-runtime/src/lib.rs").write_text(
        '#[cfg(any(feature = "lab-oracle", test))]\npub mod lab;\n',
        encoding="utf-8",
    )
    (root / "crates/fss-runtime/src/lab.rs").write_text(
        "pub struct LabSession;\n", encoding="utf-8"
    )
    (root / "crates/fss-app/src").mkdir(parents=True)
    (root / "crates/fss-app/Cargo.toml").write_text(
        '[package]\nname = "fss-app"\nversion = "0.0.1"\n',
        encoding="utf-8",
    )
    (root / "crates/fss-app/src/lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")


class LabOracleAbsenceGateTests(unittest.TestCase):
    def tearDown(self) -> None:
        loa.VIOLATIONS.clear()

    def _run_all(self, root: Path) -> list[str]:
        loa.VIOLATIONS.clear()
        loa.check_feature_default(root)
        loa.check_sources(root)
        loa.check_policy(root)
        return list(loa.VIOLATIONS)

    def test_clean_fixture_and_dev_dependency_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_lab_repo(root)
            self.assertEqual(self._run_all(root), [])
            (root / "crates/fss-app/Cargo.toml").write_text(
                '[package]\nname = "fss-app"\nversion = "0.0.1"\n'
                '[dev-dependencies]\nfss-runtime = { path = "../fss-runtime", features = ["lab-oracle"] }\n',
                encoding="utf-8",
            )
            self.assertEqual(self._run_all(root), [])

    def test_test_only_asupersync_lab_is_distinct_from_the_oracle(self) -> None:
        import dep_class_f4_verifier as f4
        import dep_inv_008_lab_oracle_quarantine_verifier as inv8

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_lab_repo(root)
            source = root / "crates/fss-app/src/lib.rs"
            runtime = "use asupersync::lab::{LabConfig, LabRuntime};"
            test_only = "#[cfg(test)]\nmod tests { " + runtime + " }"
            for text, forbidden in (
                (test_only, False),
                (runtime, True),
                ("#[cfg(any(test, unix))]\n" + runtime, True),
                ("// #[cfg(test)]\n" + runtime, True),
                (test_only + " use lab::helper;", True),
                (test_only + "\nuse fss_runtime::lab::LabSession;", True),
                ("#[cfg(test)]\nuse fss_runtime::lab::LabSession;", True),
            ):
                with self.subTest(text=text):
                    source.write_text(text, encoding="utf-8")
                    violations = self._run_all(root)
                    self.assertEqual(len(violations), int(forbidden), violations)
                    for check, code in (
                        (f4.verify_cargo_closure_and_sources, "ERR-DEP-F4-SOURCE-LEAK-001"),
                        (inv8.verify_production_fallback_and_release_closure,
                         "ERR-DEP-INV-008-LAB-SURFACE-BREACH-001"),
                    ):
                        findings = []
                        check(root, findings, skip_cargo_metadata=True)
                        self.assertEqual(code in {f["code"] for f in findings}, forbidden, findings)

    def test_target_cfg_and_build_and_workspace_deps_fail_closed(self) -> None:
        cases = [
            (
                "target_cfg_dep",
                "crates/fss-app/Cargo.toml",
                '[package]\nname = "fss-app"\nversion = "0.0.1"\n'
                '[target.\'cfg(unix)\'.dependencies]\n'
                'fss-runtime = { path = "../fss-runtime", features = ["lab-oracle"] }\n',
                "target.cfg(unix).dependencies",
            ),
            (
                "build_dep",
                "crates/fss-app/Cargo.toml",
                '[package]\nname = "fss-app"\nversion = "0.0.1"\n'
                '[build-dependencies]\n'
                'fss-runtime = { path = "../fss-runtime", features = ["lab-oracle"] }\n',
                "build-dependencies",
            ),
            (
                "workspace_dep",
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/fss-runtime", "crates/fss-app"]\n'
                '[workspace.dependencies]\n'
                'fss-runtime = { path = "crates/fss-runtime", features = ["lab-oracle"] }\n'
                '[workspace.metadata.fss]\nforeign_runtime_role = "sealed_laboratory_oracle_only"\n',
                "workspace.dependencies",
            ),
            (
                "feature_propagation",
                "crates/fss-app/Cargo.toml",
                '[package]\nname = "fss-app"\nversion = "0.0.1"\n'
                '[features]\nsneaky = ["fss-runtime?/lab-oracle"]\n',
                "propagates 'lab-oracle'",
            ),
        ]
        for label, rel_path, content, expected in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    _make_clean_lab_repo(root)
                    (root / rel_path).write_text(content, encoding="utf-8")
                    violations = self._run_all(root)
                    self.assertEqual(len(violations), 1, violations)
                    self.assertIn(expected, violations[0])

    def test_commented_policy_spoof_and_example_or_custom_build_leak_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_lab_repo(root)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/fss-runtime", "crates/fss-app"]\n'
                '# foreign_runtime_role = "sealed_laboratory_oracle_only"\n'
                '[workspace.metadata.fss]\nforeign_runtime_role = "production"\n',
                encoding="utf-8",
            )
            violations = self._run_all(root)
            self.assertEqual(len(violations), 1, violations)
            self.assertIn("foreign_runtime_role", violations[0])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_lab_repo(root)
            (root / "crates/fss-app/examples").mkdir()
            (root / "crates/fss-app/examples/leak.rs").write_text(
                "use fss_runtime::lab::LabSession;\n", encoding="utf-8"
            )
            violations = self._run_all(root)
            self.assertEqual(len(violations), 1, violations)
            self.assertIn("leak.rs", violations[0])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_lab_repo(root)
            (root / "crates/fss-app/Cargo.toml").write_text(
                '[package]\nname = "fss-app"\nversion = "0.0.1"\nbuild = "tools/custom_build.rs"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-app/tools").mkdir()
            (root / "crates/fss-app/tools/custom_build.rs").write_text(
                "use fss_runtime::lab::LabOracleExecutor;\n", encoding="utf-8"
            )
            violations = self._run_all(root)
            self.assertEqual(len(violations), 1, violations)
            self.assertIn("custom_build.rs", violations[0])

    def test_malformed_manifest_and_non_list_features_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_lab_repo(root)
            (root / "crates/fss-app/Cargo.toml").write_text("not = [valid toml\n", encoding="utf-8")
            violations = self._run_all(root)
            self.assertTrue(any("failed to parse Cargo.toml" in v for v in violations), violations)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_lab_repo(root)
            (root / "crates/fss-app/Cargo.toml").write_text(
                '[package]\nname = "fss-app"\nversion = "0.0.1"\n'
                '[dependencies]\nfss-runtime = { path = "../fss-runtime", features = 123 }\n',
                encoding="utf-8",
            )
            violations = self._run_all(root)
            self.assertEqual(len(violations), 1, violations)
            self.assertIn("non-list features", violations[0])

    def test_live_repo_passes(self) -> None:
        loa.VIOLATIONS.clear()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = loa.main()
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("LAB-ORACLE ABSENCE: proven", buf.getvalue())


class ForeignModelRuntimeAbsenceGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.old_repo = fmra.REPO
        fmra.VIOLATIONS.clear()

    def tearDown(self) -> None:
        fmra.REPO = self.old_repo
        fmra.VIOLATIONS.clear()

    def test_negative_controls_all_fire(self) -> None:
        fired, total = fmra.rule_negative_controls()
        self.assertGreaterEqual(total, 26)
        self.assertEqual(fired, total)
        self.assertEqual(fmra.VIOLATIONS, [])

    def test_comment_quote_and_raw_string_and_spaced_path_lexing(self) -> None:
        # A stray quote inside a // comment or a multi-line string continuation must NOT
        # swallow real bindings, process spawns, or dyn loading.
        tricky = (
            '// don\'t quote "\n'
            "use ort::Session;\n"
            'let s = "trailing quote";\n'
            'let ml = "hello \\\nworld";\n'
            "use onnxruntime::environment;\n"
            'let tail = "ok";\n'
            "/* outer /* inner */ */ use :: tch::Tensor;\n"
            "use { :: opencv };\n"
            'let raw = r#"use gstreamer::init; Command::new("ffmpeg")"#;\n'
        )
        self.assertEqual(
            sorted(fmra.find_foreign_bindings(tricky)),
            ["onnxruntime", "opencv", "ort", "tch"],
        )
        # Raw strings containing model names must NOT false-positive as bindings.
        benign = 'const S: &str = r#"use ort::Session; libloading::Library"#;\n'
        self.assertEqual(fmra.find_foreign_bindings(benign), [])
        self.assertIsNone(fmra.DYNAMIC_LOADING.search(fmra.mask_rust(benign)))

    def test_invalid_package_build_and_commented_command_and_rust2024_cargo_directive_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "crates/fss-badtype").mkdir(parents=True)
            (root / "crates/fss-badtype/Cargo.toml").write_text(
                '[package]\nname = "fss-badtype"\nversion = "0.0.1"\nbuild = 123\n',
                encoding="utf-8",
            )
            (root / "crates/fss-missing-build").mkdir(parents=True)
            (root / "crates/fss-missing-build/Cargo.toml").write_text(
                '[package]\nname = "fss-missing-build"\nversion = "0.0.1"\nbuild = "nonexistent.rs"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-escape-build").mkdir(parents=True)
            (root / "crates/fss-escape-build/Cargo.toml").write_text(
                '[package]\nname = "fss-escape-build"\nversion = "0.0.1"\nbuild = "../../../../outside.rs"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-badutf8").mkdir(parents=True)
            (root / "crates/fss-badutf8/Cargo.toml").write_text(
                '[package]\nname = "fss-badutf8"\nversion = "0.0.1"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-badutf8/build.rs").write_bytes(b"\xff\xfe\xfd")
            (root / "crates/fss-rust2024/src").mkdir(parents=True)
            (root / "crates/fss-rust2024/Cargo.toml").write_text(
                '[package]\nname = "fss-rust2024"\nversion = "0.0.1"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-rust2024/build.rs").write_text(
                'fn main() { println!("cargo::rustc-link-lib=onnxruntime"); }\n',
                encoding="utf-8",
            )
            (root / "crates/fss-rust2024/src/lib.rs").write_text(
                'pub fn sneak() { let _ = std::process::Command::new(/* c */ "ffmpeg"); }\n',
                encoding="utf-8",
            )
            fmra.REPO = root
            fmra.VIOLATIONS.clear()
            fmra.rule_sources()
            fmra.rule_build_scripts()
            joined = "\n".join(fmra.VIOLATIONS)
            self.assertIn("invalid package.build type", joined)
            self.assertIn("is missing (fail closed)", joined)
            self.assertIn("escapes repository root (fail closed)", joined)
            self.assertIn("failed to read build script", joined)
            self.assertIn("crates/fss-rust2024/build.rs", joined)
            self.assertIn("ERR-FR-MODEL-PROC-003", joined)

    def test_planted_bypasses_fail_closed_in_temp_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
            (root / "crates/fss-app/src").mkdir(parents=True)
            (root / "crates/fss-app/tools").mkdir(parents=True)
            (root / "crates/fss-app/Cargo.toml").write_text(
                '[package]\nname = "fss-app"\nversion = "0.0.1"\nbuild = "tools/native_build.rs"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-app/src/lib.rs").write_text(
                'use {serde, ort};\n'
                'use {std::{io}, onnxruntime};\n'
                'use {{ffmpeg_next}};\n'
                'use {std::{fmt}, ::{opencv}};\n'
                'extern crate r#tch;\n'
                'fn run() { let _ = std::process::Command::new(&"/usr/bin/ffmpeg"); }\n',
                encoding="utf-8",
            )
            (root / "crates/fss-app/tools/native_build.rs").write_text(
                'fn main() { println!("cargo:rustc-link-lib=onnxruntime"); }\n',
                encoding="utf-8",
            )
            fmra.REPO = root
            fmra.VIOLATIONS.clear()
            fmra.rule_lockfile()
            fmra.rule_sources()
            fmra.rule_build_scripts()
            joined = "\n".join(fmra.VIOLATIONS)
            self.assertIn("ERR-FR-MODEL-BIND-002", joined)
            self.assertIn("foreign runtime binding 'ort'", joined)
            self.assertIn("foreign runtime binding 'onnxruntime'", joined)
            self.assertIn("foreign runtime binding 'ffmpeg_next'", joined)
            self.assertIn("foreign runtime binding 'opencv'", joined)
            self.assertIn("foreign runtime binding 'tch'", joined)
            self.assertIn("ERR-FR-MODEL-PROC-003", joined)
            self.assertIn("ERR-FR-MODEL-BUILD-005", joined)
            self.assertIn("native_build.rs", joined)

    def test_malformed_cargo_toml_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "crates/fss-broken").mkdir(parents=True)
            (root / "crates/fss-broken/Cargo.toml").write_text("not = [valid toml\n", encoding="utf-8")
            fmra.REPO = root
            fmra.VIOLATIONS.clear()
            fmra.rule_build_scripts()
            self.assertEqual(len(fmra.VIOLATIONS), 1, fmra.VIOLATIONS)
            self.assertIn("ERR-FR-MODEL-BUILD-005", fmra.VIOLATIONS[0])
            self.assertIn("failed to parse Cargo.toml", fmra.VIOLATIONS[0])

    def test_shared_rust_lexer_and_cfg_test_stripper_close_bypasses(self) -> None:
        # 1. preserve_cfg keeps multi-line/comment-split #[cfg(...)] strings while masking normal strings.
        cfg_src = (
            'let s = "http://";\n'
            'let cont = "hello \\\nworld";\n'
            '#[ /* comment */ cfg(\n    feature = "tokio"\n)]\n'
            '#[doc = "tokio"]\n'
            'use tokio::runtime::Runtime;\n'
        )
        lexed_cfg = fmra.lex_rust(cfg_src, mask_strings=True, preserve_cfg=True)
        self.assertIn('feature = "tokio"', lexed_cfg)
        self.assertIn("use tokio::runtime::Runtime;", lexed_cfg)
        self.assertNotIn('#[doc = "tokio"]', lexed_cfg)
        self.assertEqual(lexed_cfg.count("\n"), cfg_src.count("\n"))

        # 2. preserve_extern keeps ABI strings across comments/newlines while masking normal strings.
        ext_src = (
            'let s = "http://";\n'
            'let decoy = "extern \\"C\\"";\n'
            'let cont = "a \\\nb";\n'
            'extern /* c */ "C" { fn c_fn(); }\n'
            'extern\n"system" { fn sys_fn(); }\n'
        )
        lexed_ext = fmra.lex_rust(ext_src, mask_strings=True, preserve_extern=True)
        self.assertIn('extern   "C"', lexed_ext)
        self.assertIn('extern\n"system"', lexed_ext)
        self.assertNotIn('decoy = "extern', lexed_ext)
        self.assertEqual(lexed_ext.count("\n"), ext_src.count("\n"))

        # 3. strip_cfg_test_sections resists comment/string-planted #[cfg(test)], unmatched '{' in strings,
        #    and single-line `#[cfg(test)] mod t {} pub fn sneaky()`.
        cfg_test_src = (
            '/*\n#[cfg(test)]\n*/\n'
            'pub fn after_comment_cfg() { let _ = "python3"; }\n'
            'const LIT: &str = "\n#[cfg(test)]\n";\n'
            'pub fn after_string_cfg() {}\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    const BRACE: &str = "{";\n'
            '    // {\n'
            '    const RAW: &str = r#"{"#;\n'
            '    fn test_only() {}\n'
            '}\n'
            'pub fn after_unbalanced_test_mod() { let _ = "ffmpeg"; }\n'
            '#[cfg(test)] mod one_line {} pub fn same_line_prod() {}\n'
        )
        stripped = fmra.strip_cfg_test_sections(cfg_test_src)
        self.assertIn("pub fn after_comment_cfg()", stripped)
        self.assertIn("pub fn after_string_cfg()", stripped)
        self.assertIn("pub fn after_unbalanced_test_mod()", stripped)
        self.assertIn("pub fn same_line_prod()", stripped)
        self.assertNotIn("fn test_only()", stripped)
        self.assertNotIn("mod one_line", stripped)
        self.assertEqual(stripped.count("\n"), cfg_test_src.count("\n"))

    def test_round2_cfg_any_fail_closed_spaced_attrs_and_verifier_regexes(self) -> None:
        # 1. #[cfg(any(test, ...))], #[cfg(all(not(test), ...))], and quoted "test" inside feature values
        #    MUST NEVER match _CFG_TEST_ATTR_RE or be stripped (fail closed!).
        for fail_closed_attr in (
            "#[cfg(any(test, unix))]",
            "#[cfg(any(unix, test))]",
            "#[cfg(all(not(test), unix))]",
            '#[cfg(all(feature = "foo, test, bar", unix))]',
            "#[cfg(all(test_only, unix))]",
        ):
            self.assertIsNone(
                fmra._CFG_TEST_ATTR_RE.fullmatch(fail_closed_attr),
                f"{fail_closed_attr} must not match _CFG_TEST_ATTR_RE",
            )

        for test_only_attr in (
            "#[cfg(test)]",
            "# [ cfg ( test ) ]",
            "#[cfg(all(test))]",
            "#[cfg(all(unix, test))]",
            '#[cfg(all(feature = "foo", test))]',
        ):
            self.assertIsNotNone(
                fmra._CFG_TEST_ATTR_RE.fullmatch(test_only_attr),
                f"{test_only_attr} should match _CFG_TEST_ATTR_RE",
            )

        mixed_src = (
            "#[cfg(any(test, unix))]\n"
            "mod backdoor { use tokio::runtime::Runtime; }\n"
            "#[cfg(all(unix, test))]\n"
            "# [ allow(dead_code) ]\n"
            "mod real_tests { fn helper() {} }\n"
            "pub fn live() {}\n"
        )
        stripped = fmra.strip_cfg_test_sections(mixed_src)
        self.assertIn("mod backdoor", stripped)
        self.assertIn("use tokio::runtime::Runtime;", stripped)
        self.assertNotIn("mod real_tests", stripped)
        self.assertIn("pub fn live()", stripped)
        self.assertEqual(stripped.count("\n"), mixed_src.count("\n"))

        # 2. Spaced `# [ cfg(...) ]` / `# ! [ cfg_attr(...) ]` preserve cfg strings.
        spaced_cfg = (
            '# [ cfg(feature = "tokio") ]\n'
            '# ! [ cfg_attr(feature = "rayon", allow(dead_code)) ]\n'
            'const NORMAL: &str = "tokio";\n'
        )
        lexed_cfg = fmra.lex_rust(spaced_cfg, mask_strings=True, preserve_cfg=True)
        self.assertIn('feature = "tokio"', lexed_cfg)
        self.assertIn('feature = "rayon"', lexed_cfg)
        self.assertNotIn('NORMAL: &str = "tokio"', lexed_cfg)

        # 3. Generalized find_crate_bindings + hardened verifier patterns across F4/INV-001/002/008/010.
        import dep_class_f4_verifier as f4
        import dep_inv_001_async_semantics_verifier as inv1
        import dep_inv_002_one_shipping_language_verifier as inv2
        import dep_inv_008_lab_oracle_quarantine_verifier as inv8
        import dep_inv_010_optimization_authority_verifier as inv10

        self.assertEqual(
            fmra.find_crate_bindings("use {std::io, tokio::runtime::Runtime}; use {{rayon}};", inv1.FORBIDDEN_ASYNC_SOURCE_IDENTS),
            ["tokio", "rayon"],
        )
        self.assertEqual(
            fmra.find_crate_bindings("use {std::{fmt}, ::{r#ort}};", f4.FORBIDDEN_F4_IDENTS),
            ["ort"],
        )
        self.assertIsNotNone(f4.FOREIGN_PROCESS_RE.search('Command :: new(&r#"ffmpeg"#)'))
        self.assertIsNotNone(f4.BUILD_FOREIGN_RE.search('println!(r#"cargo::rustc-link-lib=onnxruntime"#);'))
        self.assertIsNotNone(inv2.FOREIGN_INTERPRETER_CMD_RE.search('Command :: new(&"python3")'))
        self.assertIsNotNone(inv2.BUILD_SCRIPT_FOREIGN_RE.search('println!("cargo::rustc-link-lib=avcodec");'))
        self.assertIsNotNone(inv8.HIDDEN_FALLBACK_PROCESS_RE.search('Command :: new(&"ffprobe")'))
        self.assertIsNotNone(inv8.EXTERN_C_FFI_RE.search('extern "C-unwind" { fn f(); }'))
        self.assertIsNotNone(inv8.BUILD_FOREIGN_RE.search('println!("cargo::rustc-link-search=/tmp");'))
        self.assertIsNotNone(inv10.BUILD_NATIVE_OPT_RE.search('println!(r#"cargo::rustc-link-lib=mkl"#);'))
        self.assertTrue(
            any(pat.search('extern "system" { fn x(); }') for _, _, pat in inv10.PROD_OPT_BYPASS_PATTERNS)
        )
        self.assertTrue(
            any(pat.search("# [ tokio :: main ] fn main() {}") for _, pat in inv1.SOURCE_FORBIDDEN_PATTERNS)
        )
        self.assertTrue(
            any(pat.search("tokio :: spawn(async {})") for _, pat in inv1.SOURCE_FORBIDDEN_PATTERNS)
        )

    def test_round3_lab_gate_spoof_and_custom_build_and_renamed_dep_fail_closed(self) -> None:
        # 1. Commented, string-spoofed, non-standalone, and post-semicolon lab-oracle gates MUST fail closed.
        spoof_cases = [
            '// #[cfg(any(feature = "lab-oracle", test))]\npub mod lab;\n',
            'pub mod lab; // #[cfg(any(feature = "lab-oracle", test))]\n',
            'const X: &str = "#[cfg(any(feature = \\"lab-oracle\\", test))]";\npub mod lab;\n',
            '#[cfg(any(feature = "lab-oracle", test))] pub struct Dummy;\npub mod lab;\n',
            '#[cfg(any(feature = "lab-oracle", test))]\npub mod lab; pub use lab::LabSession;\n',
            '#[cfg(any(feature = "lab-oracle", test))] pub mod lab; pub use lab::LabSession;\n',
        ]
        for idx, src in enumerate(spoof_cases):
            with self.subTest(spoof=idx):
                ungated = fmra.find_ungated_lab_lines(src, loa.LAB_SYMBOLS, loa.GATE_LINE)
                self.assertTrue(ungated, f"spoof case {idx} should be flagged ungated: {src!r}")

        for ok_src in (
            '#[cfg(any(feature = "lab-oracle", test))]\npub mod lab;\n',
            '#[cfg(any(feature = "lab-oracle", test))] pub mod lab;\n',
        ):
            self.assertEqual(
                fmra.find_ungated_lab_lines(ok_src, loa.LAB_SYMBOLS, loa.GATE_LINE),
                [],
                f"legitimate gated mod lab should pass: {ok_src!r}",
            )

        # 2. lab_oracle_absence.check_sources fails closed on commented gate, escaping/missing package.build, and invalid UTF-8.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "crates/fss-runtime/src").mkdir(parents=True)
            (root / "crates/fss-runtime/Cargo.toml").write_text(
                '[package]\nname = "fss-runtime"\nversion = "0.0.1"\nbuild = "../../../escape.rs"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-runtime/src/lib.rs").write_text(
                '// #[cfg(any(feature = "lab-oracle", test))]\npub mod lab;\n',
                encoding="utf-8",
            )
            (root / "crates/fss-bad/src").mkdir(parents=True)
            (root / "crates/fss-bad/Cargo.toml").write_text(
                '[package]\nname = "fss-bad"\nversion = "0.0.1"\nbuild = "missing_build.rs"\n',
                encoding="utf-8",
            )
            (root / "crates/fss-bad/src/lib.rs").write_bytes(b"\xff\xfe\xfd")
            loa.VIOLATIONS.clear()
            loa.check_sources(root)
            joined = "\n".join(loa.VIOLATIONS)
            self.assertIn("ungated lab reference", joined)
            self.assertIn("escapes repository root", joined)
            self.assertIn("is missing (fail closed)", joined)
            self.assertIn("failed to read Rust source as UTF-8", joined)

        # 3. dep_class_f4 catches renamed package aliases in target.<cfg>.dependencies and workspace.dependencies + custom package.build.
        import dep_class_f4_verifier as f4

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/fss-app"]\n'
                '[workspace.dependencies]\n'
                'my_alias = { package = "onnxruntime", version = "0.1" }\n',
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
            (root / "crates/fss-app/src").mkdir(parents=True)
            (root / "crates/fss-app/tools").mkdir(parents=True)
            (root / "crates/fss-app/Cargo.toml").write_text(
                '[package]\nname = "fss-app"\nversion = "0.0.1"\nbuild = "tools/custom.rs"\n'
                '[target.\'cfg(unix)\'.dependencies]\n'
                'sneaky = { package = "pyo3", version = "0.23", features = ["lab-oracle"] }\n',
                encoding="utf-8",
            )
            (root / "crates/fss-app/src/lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "crates/fss-app/tools/custom.rs").write_text(
                'fn main() { println!("cargo::rustc-link-lib=onnxruntime"); }\n',
                encoding="utf-8",
            )
            flist: list[dict] = []
            f4.verify_cargo_closure_and_sources(root, flist, skip_cargo_metadata=True)
            details = "\n".join(f["detail"] for f in flist)
            codes = {f["code"] for f in flist}
            self.assertIn("ERR-DEP-F4-LOCK-LEAK-001", codes)
            self.assertIn("ERR-DEP-F4-FEATURE-LEAK-001", codes)
            self.assertIn("ERR-DEP-F4-BUILD-LEAK-001", codes)
            self.assertIn("onnxruntime", details)
            self.assertIn("pyo3", details)

    def test_live_repo_passes(self) -> None:
        fmra.REPO = REPO_ROOT
        fmra.VIOLATIONS.clear()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = fmra.main()
        self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
        self.assertIn("FOREIGN-MODEL-RUNTIME ABSENCE: proven", err.getvalue())


if __name__ == "__main__":
    unittest.main()
