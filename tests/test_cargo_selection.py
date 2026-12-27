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
    def test_parity_verifies_the_installed_binary_for_a_full_run(self):
        src = (ROOT / "scripts/lanes/macos_parity.sh").read_text()
        build = src[src.index('BIN_DIR="$WORK_BASE/bin"'):src.index('FSS_BIN="$BIN_DIR/fss"')]
        program = """set -euo pipefail
WORK_BASE='private work'
SKIP_CLIPPY=$1
RUN=(printf '%s\\n')
""" + build + """
RUN=(bash -c 'exit 19')
""" + build + """
echo unexpected-continuation
"""
        from package_cli import parse_args
        for skip in (0, 1):
            with self.subTest(skip_clippy=skip):
                result = subprocess.run(["bash", "-s", "--", str(skip)], input=program,
                                        text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 19, result.stderr)
                argv = result.stdout.splitlines()
                self.assertEqual(argv[:3], ["python3", "-B", "scripts/package_cli.py"])
                args = parse_args(argv[3:])
                self.assertEqual(args.dest, Path("private work/bin"))
                self.assertEqual(args.build, "debug")
                self.assertCountEqual(args.alias, ["fss-file", "fss-backup", "fss-dashboard"])
                self.assertIs(args.require_clean, not skip)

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
        binding = src[src.index("bind_rust_source() {"):src.index("\n}", src.index("bind_rust_source() {")) + 2]
        dispatch = src[src.index("claim_lane() {"):src.index("\n}", src.index("claim_lane() {")) + 2]
        lane = (ROOT / "scripts/lanes/macos_parity.sh").read_text()
        preflight = lane[lane.index("export RCH_SHIM_LOCAL_IDE="):lane.index("\nMATRIX_FILE=")]
        program = """set -euo pipefail
ROOT=$1
RECEIPT_DIR=$2
cd "$ROOT"
LANE=macos-parity
unbound_source=unbound
entry_source=$unbound_source
policy_lane() { test -d "$RECEIPT_DIR"; }
run() {
    if [[ "$1" == rust-source-binding ]]; then
        shift
        [[ "$*" == "python3 $ROOT/scripts/tree_admission_check.py --root $ROOT --emit-env" ]]
        "$@" > "$RECEIPT_DIR/rust-source-binding.log"
        return
    fi
    [[ "$FSS_BUILD_CLEAN_TREE" == false && "$FSS_BUILD_ADMISSION_DIGEST" == sha256:* ]]
    [[ -z "${FSS_BUILD_GIT_COMMIT:-}" && -z "${FSS_BUILD_GIT_TREE:-}" ]]
    test "$1" = "$LANE"
    test "$2" = "$ROOT/scripts/lanes/macos_parity.sh"
    printf '%s\\n' "$FSS_MACOS_PARITY_BUNDLE_DIR"
""" + preflight + """
}
""" + binding + "\n" + dispatch + "\nclaim_lane\n"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Exercise the actual source binder in an unbound claim. A tiny
            # manifest-free fixture keeps the checkout and build out of the test.
            fixture = root / "unbound"
            fixture.mkdir()
            (fixture / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
            selected = root / "lane-bundle-macos_parity"
            inherited = root / "other invocation"
            for output in (selected, inherited):
                output.mkdir()
                (output / "macos_parity_matrix.jsonl").write_bytes(b"old report\n")
            env = dict(os.environ, FSS_MACOS_PARITY_BUNDLE_DIR=str(inherited),
                       FSS_BUILD_CLEAN_TREE="true", FSS_BUILD_GIT_COMMIT="stale", FSS_BUILD_GIT_TREE="stale",
                       FSS_BUILD_ADMISSION_DIGEST="stale",
                       FSS_MACOS_PARITY_LOG_DIR=str(inherited), FSS_MACOS_PARITY_KEEP_WORK="1")
            proc = subprocess.run(["bash", "-s", "--", str(fixture), str(root)],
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


class GateEvidenceTests(unittest.TestCase):
    """A successful summary alone cannot establish that a gate's inputs still exist."""

    def setUp(self):
        import hashlib
        sys.path.insert(0, str(ROOT))
        self.addCleanup(sys.path.remove, str(ROOT))
        from scripts import gate_010_evidence as gate
        self.gate = gate
        self.hash = lambda raw: "sha256:" + hashlib.sha256(raw).hexdigest()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.artifacts = self.root / "qualification-artifacts"
        self.stamp = "20261223T040000Z"
        self.slug = "schema-status-001"
        self.run = self.artifacts / self.slug / ("run_" + self.stamp)
        self.shared = self.artifacts / "gate010-schemas-shared" / self.run.name
        self.identity = {"sourceAnchor": "git:" + "a" * 40, "sourceTree": "git-tree:" + "b" * 40,
                         "manifestRoot": self.hash(b"files"), "cargoLockDigest": self.hash(b"lock"),
                         "toolchainChannel": "nightly-2026-12-07"}
        self.constitution = self.hash(b"schemas")
        self.schema_log = f"constitutionDigest={self.constitution}\nstatus=passed\n".encode()
        self.py_log = b"Ran 1 test in 0.01s\n\nOK\n"
        self.stage = self.slug + "-01-fss-cli"
        self.log = (b"     Running tests/status_real_root.rs (target/debug/deps/status_real_root-11)\n"
                    b"\nrunning 1 test\ntest reads_status ... ok\n\n"
                    b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n")
        self.events = self.run / (self.slug + "_events.jsonl")
        self.summary = self.run.parent / ("summary_" + self.stamp + ".json")

    def issue(self, *, event=None, summary=None, copies=1, omit=None):
        # Independently recalculate the outer hashes even for wrong targets and counts.
        self.run.mkdir(parents=True)
        self.shared.mkdir(parents=True)
        shared = self.hash(self.schema_log + self.py_log)
        log = self.run / (self.stage + ".log")
        row = dict(test_id=self.stage, anchor_root=self.identity["sourceAnchor"],
                   expected_outcome="passed:1_suites", actual_outcome="passed:1_tests_1_suites",
                   resource_vector=dict(log_bytes=len(self.log), network_calls=0, unsafe_blocks=0),
                   failure_identity="none", artifact_hash=self.hash(self.log),
                   repro_cmd="cargo --offline test --locked -p fss-cli --test status_real_root")
        row.update(event or {})
        doc = dict(schemaId=self.slug.upper(), schemaName="fss.status.v1", beadId="fss-x4a.30.56",
                   anchorRoot=self.identity["sourceAnchor"], sourceBasis=self.identity,
                   status="passed", timestampUtc=self.stamp, eventsJsonl=str(self.events),
                   compiledRustTestsPassed=copies, compiledRustSuitesPassed=copies, stages=copies,
                   sharedConstitutionDigest=shared,
                   bundleSha256=self.hash((shared + row["artifact_hash"] * copies).encode()))
        doc.update(summary or {})
        for path, data in [(self.shared / "schema_validate.log", self.schema_log),
                           (self.shared / "schema_python_tests.log", self.py_log), (log, self.log),
                           (self.events, (json.dumps(row) + "\n").encode() * copies),
                           (self.summary, json.dumps(doc).encode())]:
            if path.name != omit:
                with path.open("xb") as output:
                    output.write(data)
        return doc

    def inspect(self, **changes):
        return self.gate.summary(self.root, self.slug, {**self.identity, **changes}, self.constitution)

    def test_producer_refuses_incomplete_input_before_creating_a_summary(self):
        doc = self.issue(omit=self.summary.name)
        for changed in [dict(doc, compiledRustTestsPassed=2), dict(doc, stages=True),
                        dict(doc, eventsJsonl=str(self.events.parent / "unrelated.jsonl")),
                        dict(doc, sharedConstitutionDigest=self.hash(self.py_log))]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.gate.publish_summary(self.root, self.slug, self.summary, changed)
            self.assertFalse(self.summary.exists())
        with self.assertRaisesRegex(ValueError, "summary path"):
            self.gate.publish_summary(self.root, self.slug, self.run / self.summary.name, doc)
        self.assertFalse((self.run / self.summary.name).exists())

    def test_schema_producer_checks_all_nine_and_gate_consumes_its_eight(self):
        self.assertEqual(len(self.gate.SCHEMAS), 8)
        self.assertEqual(self.gate.SCHEMA_PRODUCERS.keys() - self.gate.SCHEMAS.keys(),
                         {"schema-coverage-witness-001"})
        self.assertEqual(self.gate.SCHEMA_PRODUCERS["schema-coverage-witness-001"],
                         (11, "coverage_witness", "fss-core coverage_witness_canonical",
                          "fss-reference watch_coverage_golden decode_gap_coverage_contract"))
        for script in ("doc_003_walking_vertical_slice", "gate010_schemas_realization",
                       "test_replay_001", "wpq_010_integrated_qualification"):
            content = (ROOT / f"scripts/e2e/{script}.sh").read_text()
            self.assertIn("publish_summary(", content)
            self.assertNotIn("atomic_write_bytes(summary_path", content)

    def test_exact_schema_proof_then_wrong_source_generation(self):
        doc = self.issue()
        proof = self.inspect()
        self.assertEqual(proof["sha256"], self.hash(self.summary.read_bytes()))
        self.assertEqual(proof["bundleSha256"], doc["bundleSha256"])
        self.assertEqual(proof["path"], self.summary.relative_to(self.root).as_posix())
        for name in self.identity:
            with self.subTest(field=name), self.assertRaises(ValueError):
                self.inspect(**{name: "other"})

    def test_missing_cargo_log_with_complete_summary(self):
        self.issue(omit=self.stage + ".log")
        with self.assertRaises(ValueError):
            self.inspect()

    def test_missing_event_stream_with_complete_summary(self):
        self.issue(omit=self.events.name)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_shared_schema_log_is_indispensable(self):
        self.issue(omit="schema_validate.log")
        with self.assertRaises(ValueError):
            self.inspect()

    def test_shared_plan_cannot_belong_to_another_constitution(self):
        self.schema_log = self.schema_log.replace(self.constitution.encode(), self.hash(b"other").encode())
        self.issue()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_different_harness_with_valid_outer_hashes(self):
        self.log = self.log.replace(b"status_real_root", b"another")
        self.issue()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_summary_requires_individual_assertions(self):
        self.log = self.log.replace(b"test reads_status ... ok", b"")
        self.issue()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_repeating_whole_stage_does_not_count(self):
        self.issue(copies=2)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_a_later_invalid_summary_must_not_fall_back(self):
        self.issue()
        later = self.summary.with_name("summary_20261223T040001Z.json")
        later.write_bytes(self.summary.read_bytes().replace(b"{", b'{"status":"passed",', 1))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.inspect()

    def test_a_symlink_is_not_the_cited_log(self):
        self.issue(omit=self.stage + ".log")
        self.summary.with_suffix(".data").write_bytes(self.log)
        (self.run / (self.stage + ".log")).symlink_to(self.summary.with_suffix(".data"))
        with self.assertRaises(ValueError):
            self.inspect()

    def test_boolean_counts_are_not_evidence(self):
        self.issue(summary={"compiledRustTestsPassed": True})
        with self.assertRaises(ValueError):
            self.inspect()

    def test_source_and_paths_come_from_the_expected_run(self):
        self.issue(summary={"eventsJsonl": str(self.root / "unrelated.jsonl")})
        with self.assertRaises(ValueError):
            self.inspect()

    def test_filtered_library_requires_the_named_selection(self):
        log = self.log.replace(b"tests/status_real_root.rs", b"unittests src/lib.rs")
        log = log.replace(b"0 filtered", b"17 filtered")
        with self.assertRaises(ValueError):
            self.gate.cargo_counts(log, ("lib",))
        self.assertEqual(self.gate.cargo_counts(log.replace(b"reads_status", b"fss_cmd::status"),
                                                ("lib",)), (1, 1))


    def test_changed_failure_does_not_hide_behind_valid_tail(self):
        self.log = self.log.replace(b"test reads_status", b"test other ... FAILED\ntest reads_status")
        self.issue()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_changed_owner_and_missing_raw_log_are_independent_checks(self):
        self.issue(summary={"beadId": "fss-x4a.30.55"})
        with self.assertRaisesRegex(ValueError, "owner"):
            self.inspect()

    def test_nonfinite_value_cannot_be_a_gate_count(self):
        self.issue(summary={"compiledRustSuitesPassed": float("inf")})
        with self.assertRaisesRegex(ValueError, "finite"):
            self.inspect()

    def test_last_incomplete_run_blocks_an_older_pass(self):
        self.issue()
        (self.run.parent / "run_20261223T040001Z").mkdir()
        with self.assertRaisesRegex(ValueError, "superseded"):
            self.inspect()

    def test_a_new_event_log_cannot_keep_the_original_summary(self):
        self.issue(omit=self.events.name)
        self.events.write_text('{"test_id":"unrelated"}\n')
        with self.assertRaisesRegex(ValueError, "stage"):
            self.inspect()

    def test_shared_logs_must_have_original_bytes(self):
        self.issue(omit="schema_python_tests.log")
        (self.shared / "schema_python_tests.log").write_bytes(b"new\n" + self.py_log)
        with self.assertRaisesRegex(ValueError, "shared"):
            self.inspect()

    def test_model_gate_keeps_both_integrity_steps_and_the_named_verifier(self):
        script = (ROOT / "scripts/e2e/dec_model_route_001_and_gate_050.sh").read_text()
        lines = [line.strip() for line in script.splitlines()]
        pos = lines.index('python3 "$ROOT/scripts/check-policy.py" --skip-manifest')
        self.assertEqual(lines[pos + 1], 'python3 "$ROOT/scripts/manifest_audit.py"')
        self.assertIn("proofs = model_prerequisites(root, source, schema)", lines)
        self.assertLess(script.rindex("model_prerequisites("), script.rindex("atomic_write_bytes("))

    def test_blockers_require_both_the_committed_graph_and_live_closure(self):
        owner = "fss-x4a.7.9"
        ids = [f"case-{i}" for i in range(13)]
        tracker = self.root / ".beads/issues.jsonl"
        tracker.parent.mkdir()
        rows = [dict(id=owner, status="open", dependencies=[
            dict(depends_on_id=name, type="blocks") for name in ids])]
        rows.extend(dict(id=name, status="closed") for name in ids)
        tracker.write_text("".join(json.dumps(r) + "\n" for r in rows))
        snapshot = dict(id=owner, dependencies=[dict(id=name, status="closed", dependency_type="blocks")
                                                for name in ids])
        self.assertEqual(self.gate.blockers(self.root, owner, snapshot), sorted(ids))
        for change in ({"id": "other"}, {"id": ids[0]}, {"status": "open"}, {"dependency_type": "related"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                alternate = snapshot["dependencies"][:-1] + [{**snapshot["dependencies"][-1], **change}]
                self.gate.blockers(self.root, owner, dict(snapshot, dependencies=alternate))

        another = self.root / "reopened"
        (another / ".beads").mkdir(parents=True)
        rows[-1]["status"] = "open"
        (another / ".beads/issues.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        with self.assertRaisesRegex(ValueError, "open blocking"):
            self.gate.blockers(another, owner, snapshot)

    def test_a_closed_parent_cannot_hide_a_reopened_dependency_or_cycle(self):
        owner = "fss-x4a.2.2"
        ids = [f"prereq-{i}" for i in range(24)]

        def edge(target):
            return dict(depends_on_id=target, type="blocks")

        def check(case, *extra):
            tracker = self.root / case / ".beads/issues.jsonl"
            tracker.parent.mkdir(parents=True)
            rows = [dict(id=owner, status="open", dependencies=list(map(edge, ids)))]
            rows.extend(dict(id=name, status="closed", dependencies=[edge("nested")])
                        for name in ids[:2])
            rows.extend(dict(id=name, status="closed") for name in ids[2:])
            rows.extend(extra)
            tracker.write_text("".join(json.dumps(r) + "\n" for r in rows))
            return self.gate.blockers(self.root / case, owner)

        leaf = dict(id="nested", status="closed")
        self.assertEqual(check("valid", leaf), sorted(ids))
        self.assertEqual(check("related", dict(leaf, dependencies=[
            dict(depends_on_id="external", type="related")])), sorted(ids))
        for case, extra in [
            ("missing", []),
            ("reopened", [dict(leaf, status="open")]),
            ("cycle", [dict(leaf, dependencies=[edge(ids[1])])]),
            ("duplicate", [dict(leaf, dependencies=[edge(ids[2]), edge(ids[2])])]),
        ]:
            with self.subTest(case=case), self.assertRaises(ValueError):
                check(case, *extra)

    def test_model_header_alone_cannot_supply_lane_steps(self):
        run = self.artifacts / "ql-model-001" / ("run_" + self.stamp)
        run.mkdir(parents=True)
        identity = self.identity
        receipt = dict(schema="fss.release_qualification_receipt.v1", laneId="QL-MODEL-001",
                       sourceTree=identity["sourceTree"], sourceCommit=identity["sourceAnchor"],
                       cargoLockDigest=identity["cargoLockDigest"], toolchain=identity["toolchainChannel"],
                       status="passed", commands=[{"status": "passed"}] * 8)
        (run / "model-receipt.json").write_text(json.dumps(receipt))
        with self.assertRaises(subprocess.CalledProcessError) as refusal:
            self.gate.model_lane(self.root, identity, self.constitution)
        self.assertEqual(refusal.exception.returncode, 2)
        self.assertIn("--verify-receipt", refusal.exception.cmd)
        self.assertNotIn("--allow-static-only", refusal.exception.cmd)

    def route(self, *, reverse=False, truncated=False, lost=None, drift=None):
        plan = {
            "fss-core": ["decision_card_contract", "schema_decision_card_v1_contract"],
            "fss-model-ir": ["fss_148_model_decision_cards_contract"],
            "fss-reference": ["fss_150_model_scheduler_contract"],
            "fss-tensor": ["model_inv_008_hard_resource_envelopes", "test_model_host_001_proof_family"],
        }
        run = self.artifacts / "dec-model-route-001" / self.run.name
        run.mkdir(parents=True)
        anchor = self.identity["sourceAnchor"]
        events = []
        for package, targets in plan.items():
            log = b"".join(self.log.replace(b"status_real_root", name.encode()) for name in targets)
            if lost != package:
                (run / (package + ".log")).write_bytes(log)
            events.append(dict(stage=package, anchor=anchor, artifact_hash=self.hash(log),
                               passed=len(targets), suites=len(targets),
                               args=" ".join("--test " + name for name in targets)))
        if reverse:
            events.reverse()
        if truncated:
            events.pop()
        path = run / "dec_model_route_001_events.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in events))
        total = sum(row["suites"] for row in events)
        doc = dict(eventsJsonl=str(path), compiledRustTestsPassed=total, compiledRustSuitesPassed=total,
                   bundleSha256=self.hash("".join(row["artifact_hash"] for row in events).encode()))
        doc.update(decisionCardId="DEC-MODEL-ROUTE-001", beadId="fss-x4a.30.108.9",
                   title="Kernel/device/model specialization routing Decision Card",
                   hardClamp="model/numeric/shape generation compatibility",
                   safeFallback="CPU scalar/reference path",
                   promotion="shadow-first with paired outcome evidence and rollback root",
                   status="passed", timestampUtc=self.stamp, anchorRoot=anchor, sourceBasis=self.identity,
                   reproCmd="bash scripts/e2e/dec_model_route_001_and_gate_050.sh dec")
        doc.update(drift or {})
        return self.gate.model_stages(self.root, run, doc, anchor)

    def test_route_checks_semantics_even_when_all_six_suites_match(self):
        for i, drift in enumerate([{"safeFallback": "none"}, {"promotion": "immediate"},
                                   {"status": "failed"}, {"status": True},
                                   {"hardClamp": "disabled"}, {"unreviewedClaim": "qualified"}]):
            self.artifacts = self.root / str(i)
            with self.subTest(changed=drift), self.assertRaises(ValueError):
                self.route(drift=drift)

    def test_four_copies_of_one_fault_cannot_finish_the_walking_skeleton(self):
        # Isolate the publication stage. Even a correctly hashed log must
        # account for four different failures and the exact decision.
        self.run.mkdir(parents=True)
        events = self.run / "gate_010_events.jsonl"
        key = "g010-07-decision-verify"
        log = b"[FAULT-OK] tamper_detected: rejected\n" * 4
        (self.run / (key + ".log")).write_bytes(log)
        anchor = self.identity["sourceAnchor"]
        outcome = "passed:nominal_plus_4_faults"
        row = self.gate.walk_event(key, "decision_emission_and_fault_matrix", anchor, outcome, outcome,
                                   7, log, self.gate.walk_scope()["reproCmd"])
        self.gate.record_walk_event(events, row)
        live = dict(eventsJsonl=str(events), stages=0, compiledRustTestsPassed=0,
                    compiledRustSuitesPassed=0, bundleSha256=self.hash(b""))
        with self.assertRaisesRegex(ValueError, "fault log"):
            self.gate.verify_stages(self.root, "gate-010", self.run, live, {}, anchor,
                                    self.constitution, decision_digest=self.hash(b"decision"))

    def test_publication_requires_distinct_refusal_reasons_and_exact_final_event(self):
        gate = self.gate
        decision = self.hash(b"decision")
        anchor = self.identity["sourceAnchor"]
        outcome = "passed:nominal_plus_4_faults"
        faults = [(k, [v]) for k, v in gate.WALK_FAULTS.items()]
        self.assertEqual(len(faults), 4)
        log = gate.walk_fault_log(faults, decision)
        event = gate.walk_event("g010-07-decision-verify", "decision_emission_and_fault_matrix",
                                anchor, outcome, outcome, 1, log, gate.walk_scope()["reproCmd"])
        gate.verify_walk_publication(event, anchor, log, decision)
        for invalid in (faults[:3], faults[::-1], faults[:1] * 4, [(k, ["other"]) for k, _ in faults]):
            with self.subTest(faults=invalid), self.assertRaises(ValueError):
                gate.walk_fault_log(invalid, decision)
        for replacement in (log[:-1], log + b"extra\n", gate.walk_fault_log(faults, self.hash(b"other"))):
            with self.subTest(log=replacement), self.assertRaisesRegex(ValueError, "fault log"):
                gate.verify_walk_publication(dict(event, artifact_hash=self.hash(replacement)),
                                             anchor, replacement, decision)
        for drift in (dict(phase="other"), dict(duration_ms=True), dict(duration_ms=-1),
                      dict(repro_cmd="other"), dict(failure_identity="expired"),
                      dict(resource_vector=dict(event["resource_vector"], log_bytes=1)),
                      dict(artifact_hash=self.hash(b"other")), dict(expected_outcome="other")):
            with self.subTest(changed=drift), self.assertRaises(ValueError):
                gate.verify_walk_publication(dict(event, **drift), anchor, log, decision)
        writer = (ROOT / "scripts/e2e/gate_010_deterministic_walking_skeleton.sh").read_text()
        record = writer.index("record_walk_event(events_jsonl, final)")
        check = writer.index("verify_walk(root, decision, source,")
        self.assertLess(record, check)
        self.assertLess(check, writer.index("atomic_write_bytes(decision_path,"))

    def test_routing_requires_all_original_selections(self):
        # Only the runner that completed the six Rust suites may claim success.
        self.assertNotIn("status", self.gate.routing_scope())
        self.assertRegex(self.route(), "^sha256:[0-9a-f]{64}$")

    def test_reordered_routing_with_new_aggregate(self):
        with self.assertRaises(ValueError):
            self.route(reverse=True)

    def test_short_routing_with_new_aggregate(self):
        with self.assertRaises(ValueError):
            self.route(truncated=True)

    def test_missing_route_log(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            self.route(lost="fss-core")

    def test_nested_summary_cannot_replace_the_proofs_seen_at_stage_two(self):
        # The outer summary and both current children may agree even when a
        # replay was replaced after the work package admitted its inputs.
        self.run.mkdir(parents=True)
        path = self.run / "wpq010-02-retained-proofs.json"
        children = {
            name: {"path": f"{name}/summary_{self.stamp}.json", "sha256": self.hash(name.encode()),
                   "eventsSha256": self.hash(b"events"), "bundleSha256": self.hash(b"bundle"),
                   "compiledRustTestsPassed": 2, "compiledRustSuitesPassed": 1}
            for name in ("doc-003", "test-replay-001")
        }
        doc, replay = children.values()
        original = dict(head=self.identity["sourceAnchor"], cargoLockDigest=self.identity["cargoLockDigest"],
                        closedChildCount=13, prereqProofs=children,
                        doc003SummaryPath=doc["path"], doc003BundleSha256=doc["bundleSha256"],
                        testReplay001SummaryPath=replay["path"], testReplay001BundleSha256=replay["bundleSha256"])
        path.write_text(json.dumps(original))
        self.gate.verify_wp_inputs(self.root, self.run, self.identity, children, 13)
        for field, changed in (("path", "other"), ("sha256", self.hash(b"another")),
                               ("eventsSha256", self.hash(b"more")), ("compiledRustSuitesPassed", True)):
            alternate = dict(children)
            alternate["test-replay-001"] = dict(replay, **{field: changed})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "WPQ-010 inputs"):
                self.gate.verify_wp_inputs(self.root, self.run, self.identity, alternate, 13)
        with self.assertRaisesRegex(ValueError, "WPQ-010 inputs"):
            self.gate.verify_wp_inputs(self.root, self.run, self.identity, children, 14)
        with self.assertRaisesRegex(ValueError, "missing"):
            self.gate.verify_wp_inputs(self.root, self.shared, self.identity, children, 13)

    def test_python_constitution_proof_requires_actual_tests(self):
        for damaged in (b"", b"OK\n", b"Ran 0 tests in 0.1s\n\nOK\n", self.py_log + b"FAILED\n",
                        b"FAILED\n" + self.py_log, self.py_log * 2):
            with self.subTest(log=damaged), self.assertRaises(ValueError):
                self.gate.verify_python_tests(damaged)
        self.gate.verify_python_tests(b"test_one ... ok\n\n" + self.py_log)

    def test_register_all_source_fields_before_emission(self):
        current = {**self.identity, "constitutionDigest": self.constitution}
        original = {"generations": current, "closedBlockingDependencies": 2, "blockingDependencyIds": ["a", "b"],
                    "prereqProofs": {"wpq-010": {"compiledRustSuitesPassed": 1}}}
        self.run.mkdir(parents=True)
        path = self.run / "g010-02-prereqs.json"
        path.write_text(json.dumps({**current, **{k: v for k, v in original.items() if k != "generations"}}))
        self.gate.verify_walk_inputs(self.root, self.run, original)
        for field, value in (("generations", {**current, "manifestRoot": self.hash(b"changed")}),
                             ("prereqProofs", {"wpq-010": {"compiledRustSuitesPassed": True}}),
                             ("blockingDependencyIds", ["a", "c"]), ("closedBlockingDependencies", 3)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "GATE-010 inputs"):
                self.gate.verify_walk_inputs(self.root, self.run, dict(original, **{field: value}))

    def test_gate_010_claims_cannot_be_widened_by_a_new_digest(self):
        decision = self.gate.walk_scope()
        self.assertEqual(decision["verdict"], "passed_narrow_with_exclusions")
        self.assertEqual(len(decision["negativeEvidenceAndExclusions"]), 5)
        self.assertIn("any direct or transitive GATE-010 prerequisite reopens", decision["expiryTriggers"])
        self.assertIn("release readiness remain outside", decision["publicClaimConsequences"])
        self.gate.verify_walk_scope(decision)
        for drift in (dict(scope="qualified"), dict(negativeEvidenceAndExclusions=[]), dict(expiryTriggers=[]),
                      dict(negativeEvidenceAndExclusions=decision["negativeEvidenceAndExclusions"][:-1]),
                      dict(expiryTriggers=decision["expiryTriggers"][:-1]),
                      dict(verdict="qualified"), dict(beadId="wrong"), dict(title="Final release"),
                      dict(negativeEvidenceAndExclusions=["No remaining exclusions."]),
                      dict(residualRisks=["None."]),
                      dict(expiryTriggers=["Never."]),
                      dict(publicClaimConsequences="Ready for release."),
                      dict(safeNextAction="Publish now."),
                      dict(reproCmd="true"),
                      dict(enumeratedClaimCells=[*self.gate.WALK_CLAIMS, "gpu_inference_qualified"])):
            with self.subTest(drift=drift), self.assertRaisesRegex(ValueError, "scope"):
                self.gate.verify_walk_scope({**decision, **drift})


if __name__ == "__main__":
    unittest.main()
