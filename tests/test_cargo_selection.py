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
            proc = subprocess.run(["bash", "-s", "--", folder], input=program,
                                  text=True, capture_output=True, timeout=15)
            rows = [json.loads(line) for line in matrix.read_text().splitlines()]
            self.assertEqual([(r["verdict"], r["exit_code"]) for r in rows],
                             [("FAIL", 19), ("PASS", 0)], proc.stdout + proc.stderr)
            self.assertEqual(proc.returncode, 1)

    @unittest.skipUnless(os.name == "posix", "requires Bash")
    def test_parity_dispatch_owns_its_logs_and_refuses_reuse(self):
        # Stop at the matrix boundary even if the early refusal regresses.
        # A test timeout on the parent shell cannot supervise a nested build.
        src = (ROOT / "scripts/qualify.sh").read_text()
        dispatch = src[src.index("claim_lane() {"):src.index("\n}", src.index("claim_lane() {")) + 2]
        lane = (ROOT / "scripts/lanes/macos_parity.sh").read_text()
        preflight = lane[lane.index("export RCH_SHIM_LOCAL_IDE="):lane.index("\nMATRIX_FILE=")]
        program = """set -euo pipefail
ROOT=$1
RECEIPT_DIR=$2
cd "$ROOT"
LANE=macos-parity
policy_lane() { test -d "$RECEIPT_DIR"; }
run() {
    test "$1" = "$LANE"
    test "$2" = "$ROOT/scripts/lanes/macos_parity.sh"
    printf '%s\\n' "$FSS_MACOS_PARITY_BUNDLE_DIR"
""" + preflight + """
}
""" + dispatch + "\nclaim_lane\n"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            selected = root / "lane-bundle-macos_parity"
            inherited = root / "other invocation"
            for output in (selected, inherited):
                output.mkdir()
                (output / "macos_parity_matrix.jsonl").write_bytes(b"old report\n")
            env = dict(os.environ, FSS_MACOS_PARITY_BUNDLE_DIR=str(inherited),
                       FSS_MACOS_PARITY_LOG_DIR=str(inherited), FSS_MACOS_PARITY_KEEP_WORK="1")
            proc = subprocess.run(["bash", "-s", "--", str(ROOT), str(root)],
                                  input=program, env=env, text=True, capture_output=True, timeout=15)
            self.assertEqual(proc.stdout.strip(), str(selected), proc.stderr)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("macOS parity requires an empty log directory", proc.stderr)
            for output in (selected, inherited):
                self.assertEqual(list(output.iterdir()), [output / "macos_parity_matrix.jsonl"])
                self.assertEqual((output / "macos_parity_matrix.jsonl").read_bytes(), b"old report\n")

    @unittest.skipUnless(os.name == "posix", "requires Bash")
    def test_parity_requires_all_seven_successful_checks_on_one_host(self):
        src = (ROOT / "scripts/lanes/macos_parity.sh").read_text()
        report = src[src.index('python3 - "$MATRIX_FILE" "$REPORT_FILE"'):]
        program = """set -euo pipefail
MATRIX_FILE=$1/matrix.jsonl
REPORT_FILE=$1/report.json
CLIPPY_LOG=$1/clippy.log
OS_NAME=Linux
ARCH_NAME=x86_64
OVERALL_FAIL=$2
SKIP_CLIPPY=$3
""" + report
        names = (
            "clippy_zero_warnings", "fss_doctor_healthy", "session_open_refusal_atomicity",
            "symlink_root_and_backup_roundtrip", "mcp_14_tool_lifecycle",
            "dashboard_snapshot_and_live_smoke", "macos_unit_parity_tests",
        )
        good = [dict(check_id=name, verdict="PASS", exit_code=0, os="Linux", arch="x86_64",
                     duration_ms=1, detail="ok") for name in names]
        skip = dict(good[0], verdict="SKIP")
        for case, rows, failed, debug, status in (
            ("all", good, 0, 0, "PASS"),
            ("debug", [skip, *good[1:]], 0, 1, "INCOMPLETE"),
            ("silent skip", [skip, *good[1:]], 0, 0, "FAIL"),
            ("missing", good[:-1], 0, 0, "FAIL"),
            ("duplicate", [good[1], *good[1:]], 0, 0, "FAIL"),
            ("extra", good + [good[0]], 0, 0, "FAIL"),
            ("wrong host", [dict(good[0], os="Darwin"), *good[1:]], 0, 0, "FAIL"),
            ("nonzero", [dict(good[0], exit_code=1), *good[1:]], 0, 0, "FAIL"),
            ("boolean", [dict(good[0], exit_code=False), *good[1:]], 0, 0, "FAIL"),
            ("failed row", [dict(good[0], verdict="FAIL"), *good[1:]], 0, 0, "FAIL"),
            ("failed parent", good, 1, 0, "FAIL"),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as folder:
                (Path(folder) / "matrix.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
                proc = subprocess.run(["bash", "-s", "--", folder, str(failed), str(debug)],
                                      input=program, text=True, capture_output=True, timeout=15)
                try:
                    with (Path(folder) / "report.json").open(encoding="utf-8") as stream:
                        result = json.load(stream)
                except (OSError, ValueError) as exc:
                    self.fail(f"missing or malformed parity report: {exc}\n{proc.stderr}")
                self.assertEqual(result["status"], status, proc.stdout + proc.stderr)
                self.assertEqual(result["checks"], rows)
                self.assertEqual(proc.returncode, int(status == "FAIL"), proc.stdout + proc.stderr)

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
            for n in (34, 35, 36, 39, 40, 41):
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
        for n, module in [(34, "slo_model_001"), (35, "slo_recovery_001"), (36, "slo_release_001"),
                          (39, "slo_accounting_001"), (40, "bti_chain_qualification"),
                          (41, "scenario_receipt_verifier")]:
            script = (ROOT / f"scripts/e2e/rc_t{n}_contract.sh").read_text()
            self.assertIn('python3 -B scripts/check_cargo_tests.py "$@"', script)
            package = {40: "fss-twin", 41: "fss-reference"}.get(n, "fss-qual-sim")
            self.assertRegex(script, rf"-p {package} --lib .*-- {module}::tests::")
            self.assertIn("read_campaign_stages(", script)
            self.assertIn('"cost_scope": "reported_fields_only_no_peak_memory_or_slo_claim"', script)
            if n == 39:
                self.assertEqual(re.findall(r"--test (slo_(?:query|cost)_\d+)_qualification_contract", script),
                                 ["slo_query_001", "slo_cost_001", "slo_cost_002"])


class CampaignStage(unittest.TestCase):
    def setUp(self):
        self.case = "inventory_28_slos_41_costs_16_lanes_audit"
        self.cases = {self.case: ("verified", "OK")}
        self.row = {
            "case": self.case, "seed": 39039,
            "source_digest": "sha256:" + "a" * 64,
            "fixture_digest": "sha256:" + "b" * 64,
            "expected_disposition": "verified", "observed_disposition": "verified",
            "generations": "frozen", "wall_time_ms": 0.123, "peak_bytes": 0,
            "leaked_obligations": 0, "exit_identity": "OK",
            "replay_command": "scripts/e2e/rc_t39_contract.sh --working-tree",
        }

    def check(self, *lines, log="", cases=None):
        from check_cargo_tests import campaign_step, read_campaign_stages
        expected = self.cases if cases is None else cases
        stage = ("qual", ["test:campaign"], "")
        transcript = campaign_step(*stage, b"", "".join(line + "\n" for line in lines).encode())
        return read_campaign_stages(
            lines, log + "\n" + transcript, expected, 39039, ["stage-marker"],
            steps=[(*stage, expected)],
        )

    def test_elapsed_and_bytes_are_bounded_numbers_with_distinct_units(self):
        for peak, ms in [(0, 0), (12, 0.01), (2**64 - 1, 2**64 - 1)]:
            row = dict(self.row, peak_bytes=peak, wall_time_ms=ms)
            self.assertEqual(self.check(json.dumps(row))[0]["peak_bytes"], peak)
        for field in ("wall_time_ms", "peak_bytes"):
            for wrong in (None, "0", True, False, [], {}, -1, 2**64, float("nan"), float("inf")):
                with self.subTest(field=field, wrong=wrong), self.assertRaisesRegex(ValueError, "cost"):
                    self.check(json.dumps({**self.row, field: wrong}))
            with self.assertRaisesRegex(ValueError, "cost"):
                self.check(json.dumps({k: v for k, v in self.row.items() if k != field}))
        for value in ("-1e-999", "1e999", "18446744073709551615.001"):
            with self.assertRaisesRegex(ValueError, "cost"):
                self.check(json.dumps(self.row).replace("0.123", value))
        with self.assertRaisesRegex(ValueError, "cost"):
            self.check(json.dumps(dict(self.row, peak_bytes=1.25)))

    def test_verdict_requires_every_checked_harness_and_its_exact_rows(self):
        from check_cargo_tests import campaign_step, read_campaign_stages
        a = json.dumps(self.row)
        b = json.dumps(dict(self.row, case="two"))
        cases = {**self.cases, "two": ("verified", "OK")}
        steps = [("first", ["lib"], "module::", ()),
                 ("second", ["test:stages"], "", cases)]
        first = campaign_step("first", ["lib"], "module::", b"", b"")
        second = campaign_step("second", ["test:stages"], "", b"", (a + "\n" + b + "\n").encode())
        self.assertNotIn("inventory_", second)
        log = "ordinary test log\n" + first + "\n" + second + "\n"

        def verdict(transcript, lines):
            return read_campaign_stages(lines, transcript, cases, 39039, [], steps=steps)

        self.assertEqual(len(verdict(log, [b, a])), 2)
        for invalid in ("", first, second, log + second, second + "\n" + first,
                        log.replace("test:stages", "test:other"), log.replace("module::", "")):
            with self.assertRaisesRegex(ValueError, "execution"):
                verdict(invalid, [a, b])
        for change in ({"peak_bytes": 1}, {"wall_time_ms": 0},
                       {"source_digest": self.row["fixture_digest"]},
                       {"fixture_digest": self.row["source_digest"]}):
            with self.assertRaisesRegex(ValueError, "execution"):
                verdict(log, [json.dumps({**self.row, **change}), b])
        with self.assertRaisesRegex(ValueError, "append"):
            campaign_step("other", ["lib"], "", b"first\n", b"replaced\n")
        with self.assertRaisesRegex(ValueError, "append"):
            campaign_step("other", ["lib"], "", b"first\n", b"first\npartial")

    def test_case_identity_is_external_to_both_dispositions(self):
        first = json.dumps(self.row)
        second = json.dumps(dict(self.row, case="two"))
        cases = {**self.cases, "two": ("verified", "OK")}
        self.assertEqual(len(self.check(second, first, cases=cases)), 2)
        for rows in ([], [first], [first, first], [first, second, first], [first, second, "{}"]):
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):
                self.check(*rows, cases=cases)
        for update in ({"case": "other"}, {"observed_disposition": "refused"},
                       {"expected_disposition": "other", "observed_disposition": "other"},
                       {"leaked_obligations": 1}, {"leaked_obligations": False},
                       {"leaked_obligations": "0"}, {"source_digest": "stale"},
                       {"fixture_digest": None}, {"seed": 39039.0}, {"seed": 35035},
                       {"exit_identity": "UNKNOWN"}, {"replay_command": "unrelated"},
                       {"generations": " "}, {"unexpected": "raw content"}):
            with self.subTest(keys=list(update)), self.assertRaises(ValueError):
                self.check(json.dumps({**self.row, **update}))

    def test_invalid_rows_and_protected_content_have_bounded_diagnostics(self):
        raw = json.dumps(self.row)
        for value in ("null", "[]", "{", '{"case":"first",' + raw[1:],
                      raw.replace("frozen", "JFIF"), raw.replace("frozen", "stage-marker"),
                      raw.replace("frozen", r"stage\u002dmarker"), raw.replace("frozen", r"\u00ff\u00d8\u00ff")):
            with self.assertRaises(ValueError) as fail:
                self.check(value)
            self.assertNotIn("stage-marker", str(fail.exception))
            self.assertLess(len(str(fail.exception)), 100)
        with self.assertRaisesRegex(ValueError, "log"):
            self.check(raw, log="stage-marker")


if __name__ == "__main__":
    unittest.main()
