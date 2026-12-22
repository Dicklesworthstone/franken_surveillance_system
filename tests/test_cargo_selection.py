#!/usr/bin/env python3
"""Refuse stale targets, incomplete harness output and successful zero-test runs."""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_cargo_tests import main, parse, resolve_targets, verify  # noqa: E402

LIST = """     Running unittests src/lib.rs (target/bin)
module::a: test
module::b: test
extra: test

3 tests, 0 benchmarks"""
RUN = """     Running unittests src/lib.rs (target/bin)
running 2 tests
test module::b ... ok
test module::a ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s"""


class CargoSelection(unittest.TestCase):
    def test_exact_means_one_discovered_name_not_a_substring(self):
        discovered = parse(LIST, ["lib"], listing=True)
        one = {"lib": ({"module::a"}, 2)}
        verify(discovered, one, "", exact="module::a")
        for wrong in ("a", "module::", "module::missing", "module::b"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                verify(discovered, one, "", exact=wrong)
        with self.assertRaises(ValueError):
            verify(discovered, parse(RUN, ["lib"]), "", exact="module::a")

    def test_binary_name_comes_from_manifest_and_harness_kind(self):
        metadata = {"packages": [{"name": "cli", "manifest_path": "/ws/cli/Cargo.toml",
                                  "targets": [
                                      {"name": "fss", "kind": ["bin"], "src_path": "/ws/cli/src/main.rs"},
                                      {"name": "fss", "kind": ["test"], "src_path": "/ws/cli/tests/fss.rs"},
                                  ]}]}
        paths = resolve_targets(metadata, "cli", [("bin", "fss")])
        listing = LIST.replace("src/lib.rs", "src/main.rs")
        self.assertEqual(parse(listing, paths, listing=True)["bin:fss"], {"module::a", "module::b", "extra"})
        with self.assertRaises(ValueError):
            parse(listing.replace("unittests src/main", "tests/fss"), paths, listing=True)
        for package, name in (("cli", "fss-infer"), ("other", "fss")):
            with self.assertRaises(ValueError):
                resolve_targets(metadata, package, [("bin", name)])

    def test_locked_workspace_owns_the_declared_lane_targets(self):
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
            cwd=ROOT, timeout=60))
        from package_cli import OWNERS, companion_names
        binaries = [(target["name"], package["name"]) for package in metadata["packages"]
                    for target in package["targets"] if target["kind"] == ["bin"]]
        self.assertCountEqual(binaries, OWNERS.items())
        companions = set(companion_names())
        for script in ("check_onnx_package.sh", "check_reference_rust.sh", "lanes/macos_parity.sh"):
            source = (ROOT / "scripts" / script).read_text().replace("\\\n", " ")
            self.assertTrue(set(re.findall(r"--alias ([\w-]+)", source)) <= companions)
            declarations = 0
            for line in source.splitlines():
                if " -p " not in line or not re.search(r"--(?:lib|bin|test)\b", line):
                    continue
                args = shlex.split(line)
                package = args[args.index("-p") + 1]
                selectors = [(arg[2:], None if arg == "--lib" else args[i + 1])
                             for i, arg in enumerate(args) if arg in ("--lib", "--bin", "--test")]
                with self.subTest(script=script, package=package, selectors=selectors):
                    self.assertTrue(resolve_targets(metadata, package, selectors))
                declarations += 1
            self.assertGreater(declarations, 0, script)

    @unittest.skipUnless(os.name == "posix", "requires Bash")
    def test_parity_check_preserves_first_failure_under_a_successful_tail(self):
        src = (ROOT / "scripts/lanes/macos_parity.sh").read_text()
        functions = src[src.index("now_ms() {"):src.index('echo "[QL-MACOS-001] Host:')]
        with tempfile.TemporaryDirectory() as folder:
            matrix = Path(folder) / "matrix.jsonl"
            program = """set -euo pipefail
FSS_MACOS_PARITY_LOG_DIR=$1
MATRIX_FILE=$1/matrix.jsonl
OS_NAME=test
ARCH_NAME=test
""" + functions + """
bad() { (exit 19) | cat; echo success; }
good() { echo next; }
run_check earlier bad
run_check next good
exit "$OVERALL_FAIL"
"""
            proc = subprocess.run(["bash", "-c", program, "parity", folder],
                                  text=True, capture_output=True, timeout=15)
            rows = [json.loads(line) for line in matrix.read_text().splitlines()]
            self.assertEqual([(r["verdict"], r["exit_code"]) for r in rows],
                             [("FAIL", 19), ("PASS", 0)], proc.stdout + proc.stderr)
            self.assertEqual(proc.returncode, 1)

    def test_filtered_callers_require_checked_discovery(self):
        onnx = (ROOT / "scripts/check_onnx_package.sh").read_text()
        self.assertIn("scripts/check_cargo_tests.py", onnx)
        self.assertIn("--bin fss -- legacy_bins::fss_infer::onnx_cli::", onnx)
        reference = (ROOT / "scripts/check_reference_rust.sh").read_text()
        for line in reference.splitlines():
            if "cargo " in line and " test " in line:
                self.assertNotRegex(line, r"--(?:lib|bin|test) .*::")
        mac = (ROOT / "scripts/lanes/macos_parity.sh").read_text()
        self.assertIn("scripts/check_cargo_tests.py", mac)
        self.assertNotIn("if [[ -f \"$ROOT/crates/fss-cli/tests/mcp_14_ops_adversarial_e2e.rs", mac)
        self.assertIn("stdio::tests::aliased_duplex_descriptors_preserve_the_true_original_flags", mac)

    def test_slo_provenance_points_to_the_exercised_module(self):
        owner = ROOT / "crates/fss-qual-sim"
        for suite in (owner / "tests").glob("slo_*_qualification_contract.rs"):
            module = suite.name.removesuffix("_qualification_contract.rs")
            for path in re.findall(r'hash_repo_file\("([^"]+)"\)', suite.read_text()):
                with self.subTest(suite=suite.name, path=path):
                    self.assertTrue((ROOT / path).is_file())
                    if path.endswith(".rs"):
                        self.assertEqual(ROOT / path, owner / "src" / (module + ".rs"))

    def test_expected_names_and_counts(self):
        expected = parse(LIST, ["lib"], listing=True)
        verify(expected, parse(RUN, ["lib"]), "module::")
        for scope in ("", "moved::", "module::a"):
            with self.assertRaises(ValueError):
                verify(expected, parse(RUN, ["lib"]), scope)

    def test_malformed_or_incomplete(self):
        for text in ("", LIST + "\n" + LIST, LIST.replace("3 tests", "2 tests"),
                     LIST.replace("extra", "module::b"), LIST.replace("src/lib", "tests/stale"),
                     LIST.split("extra:")[0], "Running tests/a.rs (a)\n0 tests, 0 benchmarks"):
            with self.assertRaises(ValueError):
                parse(text, ["lib"], listing=True)
        for text in (RUN.replace("a ... ok", "a ... ignored"), RUN.replace("0 ignored", "1 ignored"),
                     RUN.replace("1 filtered", "0 filtered"), RUN.replace("module::a", "wrong"),
                     RUN.replace("module::b", "module::a"), RUN.replace("2 passed", "1 passed"),
                     RUN.replace("running 2", "running 3"), RUN.split("test result")[0]):
            with self.assertRaises(ValueError):
                verify(parse(LIST, ["lib"], listing=True), parse(text, ["lib"]), "module::")

    def test_each_integration_target_must_run(self):
        a = LIST.replace("unittests src/lib", "tests/a")
        b = a.replace("tests/a", "tests/b")
        self.assertEqual(len(parse(a + "\n" + b, ["a", "b"], listing=True)), 2)
        with self.assertRaises(ValueError):
            parse(a, ["a", "b"], listing=True)

    def test_remote_stdout_can_precede_the_only_cargo_header(self):
        for sample, listing in ((LIST, True), (RUN, False)):
            header, body = sample.split("\n", 1)
            remote = body + "\n    Finished test profile\n" + header
            self.assertEqual(parse(remote, ["lib"], listing=listing),
                             parse(sample, ["lib"], listing=listing))
            for invalid in (body, remote + "\n" + header,
                            remote.replace("src/lib.rs", "src/main.rs"),
                            body + "\n" + remote):
                with self.assertRaises(ValueError):
                    parse(invalid, ["lib"], listing=listing)

    def test_only_the_documented_onnx_timing_experiment_is_outside_conformance(self):
        import check_cargo_tests as checks
        profile = "optimized_executor::matmul_tests::profile_matmul_same_binary"
        target = "test:onnx_attention_execution"
        probes = checks.timing_experiments("fss-model-ir", [target])
        self.assertEqual(probes, {target: {profile}})
        self.assertFalse(checks.timing_experiments("other", [target]))
        self.assertFalse(checks.timing_experiments("fss-model-ir", ["lib"]))
        paths = {(False, "tests/onnx_attention_execution.rs"): target}
        listing = LIST.replace("unittests src/lib", "tests/onnx_attention_execution").replace("extra", profile)
        expected = parse(listing, paths, listing=True)
        run = (RUN.replace("unittests src/lib", "tests/onnx_attention_execution")
               .replace("running 2 tests", f"running 3 tests\ntest {profile} ... ignored, timing")
               .replace("0 ignored", "1 ignored").replace("1 filtered", "0 filtered"))
        observed = parse(run, paths, experiments=probes)
        self.assertEqual(observed[target], ({"module::a", "module::b"}, 0))
        verify(expected, observed, "", experiments=probes)
        for bad in (run.replace(profile, "other"), run.replace("1 ignored", "0 ignored"),
                    run.replace("module::a ... ok", "module::a ... ignored"),
                    run.replace("running 3 tests", "running 2 tests")):
            with self.assertRaises(ValueError):
                parse(bad, paths, experiments=probes)
        with self.assertRaises(ValueError):
            parse(run, paths)
        with self.assertRaises(ValueError):
            verify({target: {"module::a", "module::b"}}, observed, "", experiments=probes)

    def test_captured_output_cannot_supply_an_assertion_or_summary(self):
        output = RUN.replace("test module::a", "successes:\ntest module::a")
        with self.assertRaises(ValueError):
            parse(output, ["lib"])
        with self.assertRaises(ValueError):
            parse(RUN + "\n" + RUN.splitlines()[-1], ["lib"])
        printed = RUN.replace("\ntest result:", "\nsuccesses:\ntest extra ... ok\ntest result:")
        self.assertEqual(parse(printed, ["lib"]), parse(RUN, ["lib"]))

    def test_reject_filters_during_discovery_and_partial_module_names(self):
        for extra in (["test_name"], ["--", "module"], ["--", "--skip", "module"],
                      ["--lib"], ["--test"], ["--", "--exact"], ["--", "--exact", ""],
                      ["--", "--exact", "a", "b"], ["--", "--exact", "--ignored"],
                      ["--", "--include-ignored"], ["--test", "two", "--", "module::"],
                      ["-p", "other"], ["--", "module::", "--skip", "wrong"]):
            with self.assertRaises(ValueError):
                main(["cargo", "test", "--locked", "--offline", "-p", "example", "--lib", *extra])

    def test_recovery_replay_rebuilds_the_reader_pair(self):
        for suite in ("qualification", "external_reader"):
            path = ROOT / f"crates/fss-qual-sim/tests/slo_recovery_001_{suite}_contract.rs"
            self.assertIn('"bash scripts/e2e/rc_t35_contract.sh --working-tree"', path.read_text())
        runner = (ROOT / "scripts/e2e/rc_t35_contract.sh").read_text()
        for key in ("FSS_BIN_FSS", "FSS_BIN_FSS_MCP"):
            self.assertIn(f"export {key}=", runner)

    @unittest.skipUnless(os.name == "posix", "requires Bash")
    def test_failed_rerun_invalidates_previous_success_before_running_cargo(self):
        with tempfile.TemporaryDirectory() as directory:
            for n in (34, 35, 36, 39):
                script = ROOT / f"scripts/e2e/rc_t{n}_contract.sh"
                summary = Path(directory) / f"rc_t{n}_working_tree_summary.json"
                summary.write_text('{"status":"PASS"}')
                result = subprocess.run(
                    ["bash", script, "--working-tree", "--out-dir", directory],
                    env={**os.environ, f"FSS_RC_T{n}_TIMEOUT_SECS": "0"},
                    text=True, capture_output=True, timeout=15)
                if n == 36:
                    # RC-53 makes RC-T36 slots single-use. An old attempt is
                    # preserved and the next attempt needs its own result.
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("ERR-RC53-REUSED-OUTPUT", result.stderr)
                    self.assertEqual(summary.read_text(), '{"status":"PASS"}')
                    summary = Path(directory) / "fresh" / summary.name
                    result = subprocess.run(
                        ["bash", script, "--working-tree", "--out-dir", summary.parent],
                        env={**os.environ, "FSS_RC_T36_TIMEOUT_SECS": "0"},
                        text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("positive timeout", result.stderr)
                self.assertEqual(json.loads(summary.read_text())["status"], "INCOMPLETE")

    def test_runners_pin_actual_owners(self):
        for n, module in [(34, "model"), (35, "recovery"), (36, "release"), (39, "accounting")]:
            script = (ROOT / f"scripts/e2e/rc_t{n}_contract.sh").read_text()
            self.assertIn("scripts/check_cargo_tests.py", script)
            self.assertRegex(script, rf"-p fss-qual-sim --lib .*-- slo_{module}_001::tests::")
            if n == 39:
                self.assertEqual(re.findall(r"--test (slo_(?:query|cost)_\d+)_qualification_contract", script),
                                 ["slo_query_001", "slo_cost_001", "slo_cost_002"])


if __name__ == "__main__":
    unittest.main()
