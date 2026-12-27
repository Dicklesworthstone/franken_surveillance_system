#!/usr/bin/env python3
"""Verify that all implemented QL-* lanes under scripts/lanes/ are wired into scripts/qualify.sh
and that scripts/qualify.sh preserves fail-closed CLI validation and retained lane bundles."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
QUALIFY_SH = REPO_ROOT / "scripts" / "qualify.sh"

WIRED_LANES: tuple[tuple[str, str, str, str], ...] = (
    ("custody", "scripts/lanes/custody.sh", "FSS_CUSTODY_BUNDLE_DIR", "QL-RELEASE-001"),
    ("security", "scripts/lanes/security.sh", "FSS_SECURITY_BUNDLE_DIR", "QL-PRIVACY-001"),
    ("perf", "scripts/lanes/perf.sh", "FSS_PERF_BUNDLE_DIR", "QL-RUST-001"),
    ("reference", "scripts/lanes/reference.sh", "FSS_REFERENCE_BUNDLE_DIR", "QL-LAB-001"),
    ("native", "scripts/lanes/native.sh", "FSS_NATIVE_BUNDLE_DIR", "QL-RELEASE-001"),
    ("linux-native", "scripts/lanes/linux_native.sh", "FSS_LINUX_NATIVE_BUNDLE_DIR", "QL-LINUX-001"),
    ("macos-native", "scripts/lanes/macos_native.sh", "FSS_MACOS_NATIVE_BUNDLE_DIR", "QL-MACOS-001"),
    ("windows-native", "scripts/lanes/windows_native.sh", "FSS_WINDOWS_NATIVE_BUNDLE_DIR", "QL-WINDOWS-001"),
)


def read_bundle_object(path: Path) -> dict:
    """The producer and supervisor must both supply unambiguous evidence."""
    original_path = sys.path.copy()
    try:
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        from json_instance_validate import JsonInstanceValidationError, parse_strict_json
    finally:
        sys.path[:] = original_path

    if not path.is_file() or path.is_symlink():
        raise AssertionError(f"missing regular evidence file: {path.name}")
    try:
        value = parse_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, JsonInstanceValidationError):
        raise AssertionError(f"invalid evidence file: {path.name}") from None
    if not isinstance(value, dict):
        raise AssertionError(f"expected an object in {path.name}")
    return value


def run_bundle_command(
    argv: list[str], env: dict[str, str], timeout: int,
) -> subprocess.CompletedProcess[str]:
    """Keep the deadline on the full POSIX producer tree, including Cargo."""
    if os.name != "posix":
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout)

    supervisor = REPO_ROOT / "scripts/e2e/supervised_child.py"
    with tempfile.TemporaryDirectory(prefix="qualify-wire-supervision-") as td:
        # Only the outer watchdog includes time to terminate and reap the
        # producer. Keep this sidecar separate from both bundle and parent.
        proc = subprocess.run(
            [sys.executable, str(supervisor), *argv],
            env={**env, "FSS_E2E_DEADLINE_S": str(timeout), "FSS_E2E_LOG_DIR": td},
            capture_output=True, text=True, timeout=timeout + 10,
        )
        report = read_bundle_object(Path(td) / "runner_supervision.json")
        if report["schema"] != "fss.e2e_runner_supervision.v1" or report["deadline_s"] != timeout:
            raise AssertionError(f"wrong supervision contract: {report}")
        if report["deadline_exceeded"]:
            raise subprocess.TimeoutExpired(argv, timeout, proc.stdout, proc.stderr)
        if report["group_reaped"] or report["orphan_pids"]:
            raise AssertionError(f"bundle producer left surviving children: {report}")
        if report["child_exit"] != proc.returncode:
            raise AssertionError(f"inconsistent bundle supervision: {report}")
        return proc


class TestQualifyLaneWiring(unittest.TestCase):
    def test_native_claims_reject_simulation_and_target_overrides(self) -> None:
        for lane in ("linux-native", "macos-native", "windows-native", "native", "release"):
            for override in (
                {"FSS_NATIVE_EXECUTION_MODE": "harness_self_test"},
                {"FSS_NATIVE_EXECUTE_CARGO": "0"},
                {"FSS_TARGET_TRIPLE": "aarch64-apple-darwin", "CARGO_BUILD_TARGET": "x86_64-unknown-linux-gnu"},
            ):
                with self.subTest(lane=lane, override=override), tempfile.TemporaryDirectory() as td:
                    process = subprocess.run(
                        ["bash", str(QUALIFY_SH), "--lane", lane, "--receipt-dir", td],
                        env={**os.environ, **override}, capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(process.returncode, 4, process.stderr[-300:])
                    self.assertIn(f"{lane} requires", process.stderr)
                    self.assertFalse((Path(td) / "qualification-receipt.json").exists())

    def test_graph_proof_uses_one_complete_test_stream(self) -> None:
        original_path = sys.path.copy()
        try:
            runner = runpy.run_path(str(REPO_ROOT / "scripts/e2e/graph_absence.py"))
            from json_instance_validate import JsonInstanceValidationError
        finally:
            sys.path[:] = original_path

        rows = runner["scenario_rows"]
        first = 'test graph ... REBUILD {"seed":0}\n'
        second = 'REBUILD {"seed":1}\n'
        noise = 'warning: REBUILD {"seed":9}\n'
        expected = [{"seed": 0}, {"seed": 1}]
        self.assertEqual(rows(first + second, noise, "REBUILD "), expected)
        self.assertEqual(rows("", noise + first + second, "REBUILD "), expected)
        self.assertEqual(rows(noise, "", "REBUILD "), [])
        for other in (first, second):
            with self.assertRaisesRegex(ValueError, "ambiguous graph proof"):
                rows(first, other, "REBUILD ")
        with self.assertRaises(JsonInstanceValidationError):
            rows("", first + 'REBUILD {"seed":1,"seed":2}', "REBUILD ")

    def test_receipt_hashes_drained_logs_and_propagates_capture_failures(self) -> None:
        # Exercise the production helpers without launching a full qualification. Delay
        # both readers so a short-lived step finishes before either opens its log.
        source = QUALIFY_SH.read_text(encoding="utf-8")
        helpers = source[source.index("append_record() {"):source.index("pinned_toolchain() {")]
        probe = r"""
set -euo pipefail
RECEIPT_DIR=$1
records=$1/commands.jsonl
SEAL_MODE=unavailable
SCRUB_FLAGS=()
tee() {
    sleep 0.2
    command tee "$@" || return $?
    return "$writer_rc"
}
emit() {
    printf 'out\n'
    printf 'err\n' >&2
    return "$command_rc"
}
command_rc=$2
writer_rc=$3
shift 3
run probe "$@"
"""
        for command, status, writer, expected in [
            (["emit"], 0, 0, 0),
            (["emit"], 17, 0, 17),
            (["emit"], 0, 23, 23),
            (["emit"], 17, 23, 17),
            (["bash", "-c", "echo out; echo err >&2"], 0, 0, 0),
        ]:
            with self.subTest(command=command, status=status, writer=writer), tempfile.TemporaryDirectory() as td:
                process = subprocess.run(
                    ["bash", "-s", "--", td, str(status), str(writer), *command],
                    input=(helpers + probe).encode(),
                    capture_output=True, check=False, timeout=10,
                )
                self.assertEqual(process.returncode, expected, process.stderr)
                log = (Path(td) / "probe.log").read_bytes()
                self.assertEqual(sorted(log.splitlines()), [b"err", b"out"])
                self.assertIn(b"out\n", process.stdout)
                self.assertIn(b"err\n", process.stderr)
                record = json.loads((Path(td) / "commands.jsonl").read_bytes())
                self.assertEqual(record["status"], "failed" if expected else "passed")
                self.assertEqual(record["outputDigest"], "sha256:" + hashlib.sha256(log).hexdigest())

    def test_closed_capacity_step_records_the_real_program_and_selected_path(self) -> None:
        # Run the actual qualifier from another directory. Zero is a typed
        # input failure, independent of the host's free space or sbh install.
        for use_flag in (False, True):
            with self.subTest(use_flag=use_flag), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                selected = root / "selected target"
                rejected = root / "inherited output"
                arg = os.path.relpath(selected, REPO_ROOT)
                receipt = root / "receipt"
                env = {
                    **os.environ,
                    "FSS_CAPACITY_NEED_BYTES": "0",
                    "FSS_CAPACITY_PATH": str(rejected),
                    "FSS_QUALIFY_TARGET_DIR": str(rejected) if use_flag else arg,
                    "CARGO_TARGET_DIR": str(rejected),
                    "CARGO_BUILD_TARGET_DIR": str(rejected),
                    "CARGO_BUILD_BUILD_DIR": str(rejected),
                }
                process = subprocess.run(
                    ["bash", str(QUALIFY_SH), "docs", "--receipt-dir", str(receipt),
                     *(["--target-dir", arg] if use_flag else [])],
                    cwd=root, env=env, capture_output=True, text=True, timeout=60,
                )
                self.assertNotEqual(process.returncode, 0)
                self.assertFalse(rejected.exists())
                records = [json.loads(line) for line in (receipt / "commands.jsonl").read_text().splitlines()]
                self.assertEqual([row["id"] for row in records], ["netseal", "capacity-preflight"])
                row = records[-1]
                self.assertEqual(row["status"], "failed")
                self.assertEqual(row["argv"], [
                    "python3", str(REPO_ROOT / "scripts" / "capacity_check.py"),
                    "--qualification", "0", str(selected),
                ])
                log = (receipt / "capacity-preflight.log").read_bytes()
                self.assertEqual(json.loads(log)["state"], "error")
                self.assertEqual(row["outputDigest"], "sha256:" + hashlib.sha256(log).hexdigest())

    def test_sealed_steps_are_programs(self) -> None:
        source = QUALIFY_SH.read_text(encoding="utf-8")
        self.assertIn("run semantic-plane-doctests python3 - docs/enforcement/", source)
        self.assertIn('run capacity-preflight python3 "$ROOT/scripts/capacity_check.py"', source)

    def test_rust_compiler_binding_uses_a_recorded_content_check(self) -> None:
        source = QUALIFY_SH.read_text(encoding="utf-8")
        lane = source.split("bind_rust_source() {", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("--skip-content-hash", source)
        self.assertIn('run rust-source-binding python3 "$ROOT/scripts/tree_admission_check.py"', lane)
        self.assertIn('--require-clean --emit-env', lane)
        self.assertIn('done < "$RECEIPT_DIR/rust-source-binding.log"', lane)
        rust = source.split("rust_lane() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(rust.index("bind_rust_source rust"), rust.index("run metadata"))
        claim = source.split("claim_lane() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(claim.index("bind_rust_source claim"), claim.index('run "$LANE"'))
        self.assertIn("unset FSS_BUILD_GIT_COMMIT FSS_BUILD_GIT_TREE", lane)

    def test_shell_syntax_qualify_and_wired_lanes(self) -> None:
        scripts = [str(QUALIFY_SH), *(str(REPO_ROOT / rel) for _, rel, _, _ in WIRED_LANES)]
        scripts.extend(str(REPO_ROOT / "scripts" / "lanes" / f"{lane}.sh") for lane in ("agent", "threat", "privacy", "media", "model", "geometry", "archive"))
        # bash -n parses only the first filename. Further words are positional arguments.
        for script in scripts:
            with self.subTest(script=script):
                p = subprocess.run(["bash", "-n", script], capture_output=True, text=True, check=False)
                self.assertEqual(p.returncode, 0, p.stderr + p.stdout)

    def test_agent_and_threat_require_full_receipt_replay(self) -> None:
        # The individual lane suites execute the verifier against both genuine static
        # receipts and tampered logs. Check the parent requests the strict profile.
        text = QUALIFY_SH.read_text(encoding="utf-8").split("claim_lane() {", 1)[1]
        branch = text.split("\n}", 1)[0].partition("agent|threat|privacy|media|model|geometry|archive)")[2].partition(";;")[0]
        self.assertIn('local lane_dir="$RECEIPT_DIR/lane-receipt-${script_stem}"', branch)
        self.assertEqual([line.strip() for line in branch.splitlines() if line.strip().startswith("run ")], [
            'run "$LANE" "$script" --receipt-dir "$lane_dir"',
            'run "$LANE-verify" "$script" --verify-receipt "$lane_dir/${script_stem}-receipt.json"',
        ])
        self.assertNotIn("--allow-static-only", branch)

    def test_help_advertises_all_wired_lanes_and_unknown_lane_fails_closed(self) -> None:
        p_help = subprocess.run(["bash", str(QUALIFY_SH), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(p_help.returncode, 0, p_help.stderr)
        combined = p_help.stdout + p_help.stderr
        for lane, rel, _, _ in WIRED_LANES:
            self.assertIn(lane, combined, f"qualify.sh --help missing lane {lane}")
            self.assertTrue((REPO_ROOT / rel).is_file(), f"missing lane script {rel}")

        p_bad = subprocess.run(["bash", str(QUALIFY_SH), "--lane", "nonexistent-lane-xyz"], capture_output=True, text=True, check=False)
        self.assertEqual(p_bad.returncode, 4, p_bad.stderr)
        p_bad_pos = subprocess.run(["bash", str(QUALIFY_SH), "nonexistent-lane-xyz"], capture_output=True, text=True, check=False)
        self.assertEqual(p_bad_pos.returncode, 4, p_bad_pos.stderr)

    def test_claim_lane_maps_hyphens_to_underscores_and_exports_bundle_env(self) -> None:
        import sys
        import tomllib
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import qualification_receipt  # noqa: E402

        lq = tomllib.loads((REPO_ROOT / "architecture" / "local_qualification.toml").read_text(encoding="utf-8"))
        declared_lanes = {row["id"] for row in lq.get("lane", []) if isinstance(row, dict) and "id" in row}
        self.assertTrue(
            set(qualification_receipt.LANE_IDS.values()).issubset(declared_lanes),
            f"undeclared lanes in LANE_IDS: {sorted(set(qualification_receipt.LANE_IDS.values()) - declared_lanes)}",
        )

        text = QUALIFY_SH.read_text(encoding="utf-8")
        self.assertIn('script_stem="${LANE//-/_}"', text)
        self.assertIn('env_var="FSS_${script_stem^^}_BUNDLE_DIR"', text)
        for lane, rel, env_var, expected_ql_id in WIRED_LANES:
            self.assertIn(lane, text)
            self.assertEqual(qualification_receipt.LANE_IDS.get(lane), expected_ql_id)
            lane_text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(env_var, lane_text, f"{rel} must honor {env_var} exported by qualify.sh")

    def test_bundle_evidence_requires_one_unambiguous_object(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qualify-wire-evidence-") as td:
            with self.assertRaises(AssertionError):
                read_bundle_object(Path(td) / "missing")
            for index, data in enumerate((
                b'{"ok":false,"ok":true}', b'{"exit":"', b'{"ok":NaN}', b'[]', b'\xff',
            )):
                with self.subTest(index=index):
                    path = Path(td) / f"bad-{index}.json"
                    path.write_bytes(data)
                    with self.assertRaises(AssertionError):
                        read_bundle_object(path)

    @unittest.skipUnless(os.name == "posix", "POSIX process groups")
    def test_bundle_supervision_distinguishes_timeout_leak_and_nonzero_exit(self) -> None:
        # A nested sleeper inherits both pipes. Simply killing bash leaves
        # the pipes open and the child running past the deadline.
        with tempfile.TemporaryDirectory(prefix="qualify-wire-parent-") as td:
            parent = Path(td) / "runner_supervision.json"
            parent.write_bytes(b'{"owner":"parent"}')
            env = {**os.environ, "FSS_E2E_LOG_DIR": td, "FSS_E2E_DEADLINE_S": "120"}
            with self.assertRaises(subprocess.TimeoutExpired) as hit:
                run_bundle_command(["bash", "-c", "(echo child; sleep 30) & wait"], env, 1)
            self.assertEqual(hit.exception.stdout, "child\n")
            with self.assertRaisesRegex(AssertionError, "surviving"):
                run_bundle_command(["bash", "-c", "sleep 30 & exit 0"], env, 5)
            proc = run_bundle_command(["bash", "-c", "echo refused >&2; exit 17"], env, 5)
            self.assertEqual((proc.returncode, proc.stderr), (17, "refused\n"))
            # A real exit 124 alone cannot establish deadline expiry.
            proc = run_bundle_command(["bash", "-c", "exit 124"], env, 5)
            self.assertEqual(proc.returncode, 124)
            self.assertEqual(parent.read_bytes(), b'{"owner":"parent"}')

    def check_retained_receipt(self, receipt: dict, lane: str, seed: int) -> None:
        self.assertEqual(receipt["schema"], f"fss.ql_{lane}_001_receipt.v1")
        self.assertEqual(receipt["laneId"], f"QL-{lane.upper()}-001")
        self.assertEqual(receipt["seed"], seed)
        self.assertIs(receipt["ok"], True)
        self.assertEqual(receipt["verdict"], "passed")
        self.assertEqual(receipt["state"], "passed")
        if os.environ.get("FSS_LANE_EXECUTE_CARGO", "").lower() not in ("1", "true", "yes"):
            return
        expected_args = {
            "custody": ["check", "--locked", "--offline", "-p", "fss-publication"],
            "reference": ["test", "--locked", "--offline", "-p", "fss-core", "--lib", "--", "belief"],
        }[lane]
        result = receipt["cargoVerification"]
        self.assertIs(result["ok"], True)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["exitCode"], 0)
        self.assertEqual(result["command"][1:], expected_args)
        for key in ("stdoutDigest", "stderrDigest"):
            self.assertRegex(result[key], r"^sha256:[0-9a-f]{64}$")
        print(json.dumps({
            "lane": receipt["laneId"], "cargo": expected_args, "exit": result["exitCode"],
            "durationMs": result["durationMs"], "stdout": result["stdoutDigest"],
            "stderr": result["stderrDigest"],
        }, sort_keys=True), flush=True)

    def test_retained_bundle_execution_for_linux_compatible_lanes(self) -> None:
        # Execute custody and reference lanes directly with retained bundle dirs to prove
        # the exact env-var handoff contract used by qualify.sh claim_lane() works end-to-end.
        for lane, rel, env_var in (
            ("custody", "scripts/lanes/custody.sh", "FSS_CUSTODY_BUNDLE_DIR"),
            ("reference", "scripts/lanes/reference.sh", "FSS_REFERENCE_BUNDLE_DIR"),
        ):
            with self.subTest(lane=lane):
                with tempfile.TemporaryDirectory(prefix=f"qualify-wire-{lane}-") as td:
                    env = {**os.environ, env_var: td}
                    p = run_bundle_command(["bash", str(REPO_ROOT / rel)], env, 90)
                    self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                    receipts = list(Path(td).glob("ql_*_receipt.json"))
                    self.assertEqual(len(receipts), 1, f"expected retained receipt in {td}, got {list(Path(td).iterdir())}")
                    seed = int(env.get(f"FSS_{lane.upper()}_SEED") or "20260831")
                    receipt = read_bundle_object(receipts[0])
                    self.check_retained_receipt(receipt, lane, seed)
                    self.check_cargo_witness(receipt, lane, Path(td))

    def check_cargo_witness(self, receipt: dict, lane: str, directory: Path) -> None:
        import importlib
        original = sys.path.copy()
        try:
            sys.path.insert(0, str(REPO_ROOT / "scripts"))
            module = importlib.import_module(f"ql_{lane}_lane")
            from rust_qual_exec import LOG_NAME, verify_lane_cargo
        finally:
            sys.path[:] = original
        verified = module.verify_bundle(directory)
        self.assertTrue(verified["ok"], verified)
        log = directory / LOG_NAME
        if not receipt["cargoRequested"]:
            self.assertFalse(log.exists())
            self.assertNotIn("cargoVerification", receipt)
            return
        observed = read_bundle_object(log)
        self.assertEqual(receipt["cargoVerification"], observed)
        self.assertEqual(receipt["cargoLogDigest"], "sha256:" + hashlib.sha256(log.read_bytes()).hexdigest())
        self.assertIs(observed["groupEmpty"], True)
        self.assertNotEqual(observed["groupId"], observed["callerGroup"])
        self.assertEqual(observed["signals"], [])
        self.assertEqual(observed["budgetMs"], 300000)
        if lane == "reference":
            self.assertGreater(observed["testsPassed"], 0)
        # Recompute both log references. The standalone reader must still
        # reject an internally consistent account of a surviving worker.
        changed = dict(observed, groupEmpty=False)
        line = (json.dumps(changed, sort_keys=True, separators=(",", ":")) + "\n").encode()
        digest = "sha256:" + hashlib.sha256(line).hexdigest()
        events = directory / receipt["eventsLog"]["relativePath"]
        log.write_bytes(line)
        events.write_bytes(events.read_bytes().replace(receipt["cargoLogDigest"].encode(), digest.encode()))
        updated = dict(receipt, cargoVerification=changed, cargoLogDigest=digest)
        findings = []
        verify_lane_cargo(directory, updated, module.CARGO_ARGS, findings)
        self.assertTrue(findings)

    def test_safe_bundle_path_and_ql_lane_traversal_refusal(self) -> None:
        import json
        import sys
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import ql_custody_lane  # noqa: E402
        import qualification_receipt  # noqa: E402

        with tempfile.TemporaryDirectory(prefix="qualify-safe-path-") as td:
            bdir = Path(td) / "bundle"
            bdir.mkdir()
            outside = Path(td) / "secret.txt"
            outside.write_text("top-secret", encoding="utf-8")
            inside = bdir / "ok.json"
            inside.write_text("{}", encoding="utf-8")
            esc_link = bdir / "escape_link.json"
            esc_link.symlink_to(outside)

            self.assertEqual(qualification_receipt.safe_bundle_path(bdir, "ok.json"), inside.resolve())
            for bad in ("", None, 42, "/etc/hosts", "../secret.txt", "a/../../secret.txt", "sub\\file", "escape_link.json"):
                self.assertIsNone(qualification_receipt.safe_bundle_path(bdir, bad), f"expected None for {bad!r}")

            # Plant a re-signed custody receipt with path traversal in eventsLog.relativePath.
            proc = run_bundle_command([
                sys.executable, str(REPO_ROOT / "scripts/ql_custody_lane.py"), "run",
                "--repo-root", str(REPO_ROOT), "--bundle-dir", str(bdir), "--seed", "20260831",
            ], dict(os.environ), 300)
            self.assertEqual(proc.returncode, 0, proc.stderr[-600:])
            rpath = bdir / "ql_custody_001_receipt.json"
            doc = read_bundle_object(rpath)
            self.check_retained_receipt(doc, "custody", 20260831)
            doc["eventsLog"]["relativePath"] = "../../etc/hosts"
            body = {k: v for k, v in doc.items() if k != "bundleDigest"}
            doc["bundleDigest"] = ql_custody_lane.sha256_bytes(ql_custody_lane.canonical_json_bytes(body))
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            ver = ql_custody_lane.verify_bundle(bdir)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("out-of-bundle" in f for f in ver["findings"]), ver["findings"])


def aggregate_scale(directory: Path, fast: bool, producer_exit: int | None = None) -> subprocess.CompletedProcess[str]:
    """Run only the real lane reader. No timed workload is simulated by this command."""
    lane = (REPO_ROOT / "scripts/lanes/scale_benchmark.sh").read_text(encoding="utf-8")
    reader, end, _ = lane.partition("<<'PYEOF'\n")[2].partition("\nPYEOF")
    if not end:
        raise AssertionError("scale lane reader absent")
    return subprocess.run(
        [sys.executable, "-B", "-", str(directory), str(int(fast)), "scale", "storage", "migration",
         *([] if producer_exit is None else [str(producer_exit)])],
        input=reader, text=True, cwd=REPO_ROOT, capture_output=True, timeout=15,
    )


class TestScaleEvidence(unittest.TestCase):
    """RC-T127. Small parser fixtures carry no benchmark or performance authority."""

    @staticmethod
    def diagnostic(ns):
        ordered = sorted(ns)
        return dict(samples_ns=ns, total_ns=sum(ns), mean_us=round(sum(ns) / len(ns) / 1000, 2),
                    p50_ns=ordered[len(ns) // 2 - 1], p95_ns=ordered[(95 * len(ns) + 99) // 100 - 1],
                    p99_ns=ordered[(99 * len(ns) + 99) // 100 - 1])

    @staticmethod
    def inputs(fast=False, *, git=False):
        def sha(text):
            return "sha256:" + hashlib.sha256(text.encode()).hexdigest()

        report = dict(
            schema="fss.tree_admission_check.v1", source_kind="git_checkout" if git else "archive_snapshot",
            git_commit_sha="a"*40 if git else None, git_tree_sha256="b"*40 if git else None,
            manifest_root_sha256=sha("fixture"), manifest_entry_count=1, binary_provenance_sha256=None,
            clean_tree=True, disposition="qualified_clean", error_ids=[], errors=[],
            staged_change_count=0, unstaged_change_count=0, untracked_file_count=0,
            staged_changes=[], unstaged_changes=[], untracked_files=[], unreadable_paths=[],
            git_porcelain=[], missing_indexed_paths=[], manifest_missing=[], manifest_mismatched=[],
            root_junk_files=[], symlink_escapes=[],
        )
        admission = sha(json.dumps(report, sort_keys=True, separators=(",", ":")))

        def bind(rows, producer):
            for row in rows:
                row.update(run_id="run.test1234", producer_digest=sha(producer), admission_digest=admission)

        def attempts(rows, *, migration):
            events = []
            for i, row in enumerate(rows[:-1]):
                phase = row.get("stage") or row["category"]
                j = i % 10
                delay = row.get("delay_us", 0)
                if migration:
                    acks = ["KILL_NOW:" + phase]
                    source = row["source_digest"]
                    prefix = row["recovered_files"]
                else:
                    source = sha(f"fss.storage_cut_input.v1:{phase}:{j}:{delay}")
                    prefix = row["recovered_count"]
                    def payload(index):
                        seed = f"{phase}:{j:03d}:{index:08d}".encode()
                        data = (seed * (2048 // len(seed) + 1))[:2048]
                        return "sha256:" + hashlib.sha256(bytes(
                            (v + ((n*31) ^ index)) % 256 for n, v in enumerate(data)
                        )).hexdigest()
                    if phase == phases[0]:
                        acks = [f"ACK_OBJ:{k}:{payload(k)}" for k in range(8)]
                    elif phase == phases[1]:
                        acks = [f"ACK_ROOT:{k}:sigkill-cut-{j:02}:root:{k:06}:{payload(k)}" for k in range(8)]
                    elif phase == phases[3]:
                        acks = [f"ACK_HELD:{k}:{payload(k)}" for k in (1, 5, 9)] + ["ACK_COMPACT:1:2:1:1"]
                    else:
                        verb = "ACK_SEQ" if phase == phases[2] else "ACK_TRIPLE"
                        d = sha(f"test fixture {i}")
                        acks = [f"{verb}:{k}:{d}:{d}" for k in range(1, 9)]
                history = [
                    dict(event="scheduled", delay_us=delay, source=source),
                    dict(event="interrupted", signal=9, ready=True, acks=acks),
                ]
                recovered = dict(event="recovered", prefix=prefix)
                if migration:
                    history.append(recovered)
                else:
                    dirs = ["objects", "objects/index", "objects/packs", "objects/roots"]
                    if phase == phases[2]:
                        dirs = ["checkpoints", "epochs"]
                        stage = "checkpoints/.seq-00000000000000000007.fssc.tmp"
                        dest = "checkpoints/quarantine/.seq-00000000000000000007.fssc.tmp.interrupted"
                    elif phase == phases[4]:
                        dirs = (["ledger", "ledger/checkpoints", "ledger/epochs", "packs"]
                                + ["packs/" + name for name in dirs] + ["projections", "projections/mvcc"])
                        stage = "projections/mvcc/.mvcc.snap.tmp"
                        dest = "projections/mvcc/quarantine/.mvcc.snap.tmp.interrupted-0001"
                    else:
                        stage = "objects/index/pack-index.fssi.tmp"
                        dest = None
                    original = dict(path=stage, bytes=4, digest=sha("file"))
                    before = dict(event="before_open", directories=dirs, files=11, stages=[original])
                    after = dict(directories=dirs, files=10, stages=[])
                    if dest:
                        after.update(directories=sorted([*dirs, dest.rsplit("/", 1)[0]]), files=11,
                                     stages=[dict(original, path=dest)])
                    history.extend([before, dict(event="after_open", **after), recovered,
                                    dict(event="after_verification", **after)])
                history.append(dict(event="verified", result=sha(json.dumps(row))))
                for elapsed, event in enumerate(history):
                    events.append(dict(schema="fss.scale_cut_attempt.v1", cut_index=i+1,
                                       phase=phase, elapsed_us=elapsed*20000,
                                       admission_digest=admission,
                                       producer_digest=row["producer_digest"], run_id=row["run_id"], **event))
            return "".join(json.dumps(r) + "\n" for r in events)

        phases = (
            "pack_append_rotation", "post_pack_pre_root_publish", "ledger_epoch_checkpoint",
            "pack_compaction_unlink", "mvcc_wal_snapshot",
        )
        storage = []
        for phase in phases:
            ledger = phase == "ledger_epoch_checkpoint"
            for _ in range(10):
                storage.append(dict(
                    schema="fss.sigkill_campaign.v2", record_type="cut", cut_index=len(storage) + 1,
                    category=phase, killed_by_sigkill=True, status="pass", failure_disposition=None,
                    pre_kill_acks=3 if phase == phases[3] else 8, recovered_count=9,
                    delay_us=12000, elapsed_ms=20,
                    truncated_tail_bytes=None if ledger else 0, data_loss_count=0,
                    partial_roots_count=0, orphan_files_after_recovery=0,
                    scrubber_clean=None if ledger else True, scrubbed_objects=None if ledger else 3,
                    projection_equivalent=True if phase == "mvcc_wal_snapshot" else None,
                    completed_compactions=1 if phase == "pack_compaction_unlink" else None,
                ))
        storage.append(dict(
            schema="fss.sigkill_campaign.v2", record_type="summary", total_cuts=50,
            categories=5, cuts_per_category=10, data_loss_total=0, partial_roots_total=0,
            orphans_total=0, all_scrubber_clean=True, all_projection_equivalent=True,
        ))
        oracle = json.loads((REPO_ROOT / "tests/fixtures/scale/migration_brief_control.v1.json").read_bytes())
        receipt = oracle["receipt"]
        migration = [dict(
            schema="fss.migration_scale.v1", record_type="sigkill_cut", cut_index=i, stage=stage,
            source_digest=oracle["source_digest"], recovered_files=i,
            killed_by_sigkill=True, sentinel_present=True, source_v1_untouched=True,
            error_id="ERR-DEPLOYMENT-MIGRATE-INCOMPLETE-001",
        ) for i, stage in enumerate((
            "reserve_destination", "stream_ledger", "pack_objects", "publish_virtual_roots",
            "materialize_projections", "copy_effects_and_agent",
        ), 1)]
        orientations = []
        def full(version, ns):
            return dict(samples=30, total_ns=30 * ns, p50_ns=ns, p95_ns=ns, p99_ns=ns,
                        mean_us=ns / 1_000, fingerprint=oracle[version]["fingerprint"])
        for i in range(60):
            first = i % 4 in (0, 3)
            version = "v1" if first else "v2"
            orientations.append(dict(
                schema="fss.migration_orient_sample.v1", format=version, iteration=i // 2 + 1,
                position=i % 2 + 1, operation="read_deployment+orient_deployment+decision_fingerprint",
                view="AVIEW-002", principal="principal:scale-migration-operator", budget_tokens=None,
                sequence=68, receipt_digest=receipt["receipt_digest"],
                state_root=receipt["source_v1_anchor" if first else "dest_v2_anchor"]["state_root"],
                history_root=receipt["source_v1_ledger_root" if first else "dest_v2_history_root"],
                events=24, files_read=63 if first else 65, bytes_read=112336 if first else 113552,
                elapsed_ns=100_000 if first else 20_000, **oracle[version],
            ))
        bind(orientations, "migration")
        samples = "".join(json.dumps(r) + "\n" for r in orientations)
        migration.append(dict(
            schema="fss.migration_scale.v2", record_type="speedup_summary",
            source_digest=oracle["source_digest"], receipt=receipt, samples_digest=sha(samples),
            v2_cold_work="cold_open_and_orient_summary_counters",
            v2_mvcc_work="warm_orient_summary_counters", speedup_v2_full_vs_v1=5,
            fresh_migration_standing="unknown", fresh_migration_fingerprint=oracle["fresh_migration_fingerprint"],
            timed_standing="verified_empty", standing_digest=oracle["standing_digest"],
            v1_attention="unreferenced_objects", v2_attention=None,
            sigkill_cuts_passed=6, equivalence_verified=True, migration_wall_ms=360.0,
            batches_migrated=68, objects_migrated=203, roots_migrated=6,
            events_migrated=24, holds_migrated=4, masks_migrated=8, tombstones_migrated=16,
            v1_full_orient=full("v1", 100_000), v2_full_orient=full("v2", 20_000),
            v1_decoupled_orient=TestScaleEvidence.diagnostic([50_000] * 30),
            v2_cold_open_orient=TestScaleEvidence.diagnostic([20_000] * 30),
            v2_mvcc_orient=TestScaleEvidence.diagnostic([1000] * 200),
            speedup_v2_mvcc_vs_v1=100, speedup_v2_cold_vs_v1=5, speedup_decoupled_vs_v1=2,
        ))
        targets = [1000, 10000, 25000, 50000, 100000] if fast else [1000, 10000, 100000, 500000, 1000000]
        def latency():
            return dict(samples=200, p50_us=5, p95_us=8, p99_us=9, max_us=10)
        def cold(value):
            return dict(samples=5, p50_us=value, p95_us=value, p99_us=value, max_us=value)
        hot = [5000] * 100 + [8000] * 90 + [9000] * 8 + [10000] * 2
        series = [dict(
            schema="fss.scale_timeseries.v2", commits=n, waves=n // 5000 + 1,
            orient_work="snapshot_latest_orient_summary_counters",
            orient=latency(), query=latency(), orient_ns=hot, query_ns=hot,
            cold_open_mvcc=cold(7), cold_open_merkle=cold(5), cold_open_total=cold(12),
            total_roots_published=(n // 5000 + 1) * (500 if fast else 520),
            total_events_created=n // (100 if fast else 200),
        ) for n in targets]
        restarts = ""
        for row in series:
            n = row["commits"]
            head = dict(sequence=row["waves"], epoch_id=(row["waves"] - 1) // 25, epoch_offset=n,
                        checkpoint_bytes=n * 2, snapshot_bytes=n * 3, authority_root=sha(f"ledger-{n}"),
                        history_root=sha(f"history-{n}"), head_batch=sha(f"batch-{n}"),
                        state_digest=sha(f"state-{n}"))
            batch = [dict(schema="fss.scale_restart.v1", commits=n, ordinal=i+1,
                          head=head, recovery="loaded_current", tail_batches=0, wal_frames=0,
                          catch_up=0, quarantines=0, merkle_ns=5000, mvcc_ns=7000, total_ns=12010)
                     for i in range(5)]
            bind(batch, "scale")
            block = "".join(json.dumps(s) + "\n" for s in batch)
            row["restarts"] = dict(head=head, samples_digest=sha(block))
            restarts += block
        scale = dict(
            schema="fss.scale_million_report.v2", mode="fast" if fast else "full", cameras=100,
            total_commits=targets[-1], total_waves=series[-1]["waves"], commits_per_wave=5000,
            total_roots_published=series[-1]["total_roots_published"],
            total_events_created=series[-1]["total_events_created"], real_time_factor_10hz_per_cam=0.2,
            peak_rss_mib=100.0, full_scrub_verdict="clean", full_scrub_passes=1,
            milestones=series, final_milestone=series[-1],
            slo_gates=dict.fromkeys((
                "orient_p99_lt_10ms", "query_p99_lt_5ms", "cold_open_mvcc_lt_15ms",
                "cold_open_merkle_lt_15ms", "realtime_factor_lt_0_3x", "peak_rss_lt_512_mib",
                "roots_target_met", "events_target_met",
            ), True),
        )
        bind(storage, "storage")
        bind(migration, "migration")
        bind([scale, *series], "scale")
        return {
            "source_before.json": json.dumps(dict(report, elapsed_us=31)),
            "source_after.json": json.dumps(dict(report, elapsed_us=75)),
            "scale_million_report.json": json.dumps(scale),
            "scale_restarts.jsonl": restarts,
            "scale_timeseries.jsonl": "".join(json.dumps(r) + "\n" for r in series),
            "sigkill_campaign.jsonl": "".join(json.dumps(r) + "\n" for r in storage),
            "sigkill_campaign_attempts.jsonl": attempts(storage, migration=False),
            "migration_speedup.jsonl": "".join(json.dumps(r) + "\n" for r in migration),
            "migration_speedup_attempts.jsonl": attempts(migration, migration=True),
            "migration_orient.jsonl": samples,
        }

    def run_reader(self, inputs, *, fast=False, success=False, producer_exit=None, failed_gates=None):
        with tempfile.TemporaryDirectory(prefix="scale evidence ") as td:
            root = Path(td) / "run.test1234"
            root.mkdir()
            for name, payload in inputs.items():
                (root / name).write_bytes(payload.encode())
            proc = aggregate_scale(root, fast, producer_exit)
            report = root / "scale_benchmark_report.json"
            if success:
                self.assertEqual(proc.returncode, 0, proc.stderr)
                result = json.loads(report.read_bytes())
                self.assertEqual(result["status"], "PASS")
                self.assertEqual(result["schema"], "fss.scale_benchmark_report.v3")
                self.assertEqual(result["admission_digest"],
                                 json.loads(inputs["scale_million_report.json"])["admission_digest"])
                self.assertEqual(result["input_sha256"], {
                    name: hashlib.sha256(payload.encode()).hexdigest() for name, payload in inputs.items()
                })
                self.assertEqual(result["sigkill_campaign"]["total_sigkill_cuts"], 56)
                self.assertEqual(result["sigkill_campaign"]["applicable_pack_scrubs"], 40)
                self.assertEqual(result["sigkill_campaign"]["measured_storage_cuts"], 50)
                self.assertEqual(result["sigkill_campaign"]["stages_before_open"], 50)
                self.assertEqual(result["sigkill_campaign"]["stages_preserved"], 20)
                self.assertEqual(result["sigkill_campaign"]["pack_stages_cleared"], 30)
                self.assertTrue(result["slo_gates"]["full_brief_migration_speedup_gte_5x"])
                self.assertTrue(result["slo_gates"]["full_brief_v2_p99_lt_10ms"])
                self.assertEqual(result["producer_exit"], producer_exit)
                return
            self.assertNotEqual(proc.returncode, 0, "unjustified PASS")
            self.assertIn("[QL-SCALE-001]", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            if failed_gates is None:
                self.assertFalse(report.exists(), "malformed inputs cannot publish a timing report")
            else:
                result = json.loads(report.read_bytes())
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["producer_exit"], producer_exit)
                self.assertEqual({k for k, v in result["slo_gates"].items() if not v}, failed_gates)

    def test_every_worker_must_match_both_complete_source_observations(self):
        archive = self.inputs()
        git = self.inputs(git=True)
        self.run_reader(git, success=True, producer_exit=0)
        for key in archive:
            with self.subTest(key=key):
                self.run_reader({**archive, key: git[key]})
        for key in ("source_before.json", "source_after.json"):
            self.run_reader({k: v for k, v in archive.items() if k != key})
        for changes in (dict(clean_tree=1), dict(errors=["unreadable"]), dict(manifest_entry_count=False),
                        dict(disposition="diagnostic_only"), dict(git_commit_sha="a"*40),
                        dict(unreadable_paths=["file"]), dict(manifest_root_sha256="sha256:"+"a"*64)):
            with self.subTest(changes=changes):
                observation = json.dumps({**json.loads(archive["source_before.json"]), **changes})
                self.run_reader({**archive, "source_before.json": observation, "source_after.json": observation})
        # Even a complete, internally consistent old run cannot be relabelled
        # with a different, equally clean tree by replacing both reports.
        self.run_reader({**archive, "source_before.json": git["source_before.json"],
                         "source_after.json": git["source_after.json"]})

    def test_complete_data_cannot_hide_a_failed_cargo_step(self):
        inputs = self.inputs()
        self.run_reader(inputs, producer_exit=0, success=True)
        self.run_reader(inputs, producer_exit=101, failed_gates={"all_producers_exited_successfully"})

    def test_both_readers_require_full_orientation_primary_evidence(self):
        inputs = self.inputs()
        leaf = "migration_orient.jsonl"
        summary = "migration_speedup.jsonl"
        self.run_reader({k: v for k, v in inputs.items() if k != leaf})
        for key, change in (
            ("operation", "snapshot_latest+orient_summary"), ("elapsed_ns", 40_000),
            ("format", "v1"), ("request_digest", "sha256:" + "3" * 64),
            ("fingerprint", "sha256:" + "4" * 64), ("receipt_digest", "sha256:" + "5" * 64),
            ("sequence", 67), ("view", "AVIEW-001"), ("position", True),
            ("files_read", 0), ("bytes_read", 1), ("events", 0), ("iteration", 2),
            ("budget_tokens", 0), ("principal", "principal:other"),
            ("producer_digest", "sha256:" + "6" * 64),
        ):
            with self.subTest(field=key):
                data = [json.loads(r) for r in inputs[leaf].splitlines()]
                data[1][key] = change
                payload = "".join(json.dumps(r) + "\n" for r in data)
                lines = inputs[summary].splitlines(keepends=True)
                terminal = json.loads(lines[-1])
                # Rebind the whole sample file to force semantic validation.
                terminal["samples_digest"] = "sha256:" + hashlib.sha256(payload.encode()).hexdigest()
                lines[-1] = json.dumps(terminal) + "\n"
                self.run_reader({**inputs, leaf: payload, summary: "".join(lines)})

    def test_even_resealed_common_substitutions_fail(self):
        inputs = self.inputs()
        leaf = "migration_orient.jsonl"
        summary = "migration_speedup.jsonl"
        for change in ("common", "missing", "duplicate", "receipt", "ratio", "mislabeled", "legacy"):
            with self.subTest(change=change):
                data = [json.loads(r) for r in inputs[leaf].splitlines()]
                lines = inputs[summary].splitlines(keepends=True)
                terminal = json.loads(lines[-1])
                if change == "common":
                    forged = "sha256:" + "f" * 64
                    for row in data:
                        if row["format"] == "v2":
                            row["fingerprint"] = forged
                    terminal["v2_full_orient"]["fingerprint"] = forged
                elif change == "receipt":
                    terminal["receipt"]["source_v1_anchor"]["privacy_epoch"] += 1
                elif change == "missing":
                    data.pop()
                elif change == "duplicate":
                    data[-1] = data[0]
                elif change == "ratio":
                    terminal["speedup_v2_full_vs_v1"] *= 2
                elif change == "legacy":
                    terminal["schema"] = "fss.migration_scale.v1"
                else:
                    terminal["v2_mvcc_work"] = "full_orientation"
                payload = "".join(json.dumps(r) + "\n" for r in data)
                terminal["samples_digest"] = "sha256:" + hashlib.sha256(payload.encode()).hexdigest()
                lines[-1] = json.dumps(terminal) + "\n"
                self.run_reader({**inputs, leaf: payload, summary: "".join(lines)})

    def test_full_request_gates_use_unrounded_totals_and_nearest_rank(self):
        inputs = self.inputs()
        for slowest in (20_001, 10_000_000):
            with self.subTest(slowest=slowest):
                data = [json.loads(r) for r in inputs["migration_orient.jsonl"].splitlines()]
                data[1]["elapsed_ns"] = slowest
                payload = "".join(json.dumps(r) + "\n" for r in data)
                lines = inputs["migration_speedup.jsonl"].splitlines(keepends=True)
                terminal = json.loads(lines[-1])
                total = 20_000 * 29 + slowest
                terminal["samples_digest"] = "sha256:" + hashlib.sha256(payload.encode()).hexdigest()
                terminal["speedup_v2_full_vs_v1"] = round(3_000_000 / total, 6)
                terminal["v2_full_orient"].update(total_ns=total, p99_ns=slowest, mean_us=round(total/30_000, 2))
                lines[-1] = json.dumps(terminal) + "\n"
                failed = {"full_brief_migration_speedup_gte_5x"}
                if slowest == 10_000_000:
                    failed.add("full_brief_v2_p99_lt_10ms")
                self.run_reader({**inputs, "migration_orient.jsonl": payload,
                                 "migration_speedup.jsonl": "".join(lines)}, failed_gates=failed)

    def test_complete_producer_rosters(self):
        for fast in (False, True):
            with self.subTest(fast=fast):
                self.run_reader(self.inputs(fast), fast=fast, success=True)

    @staticmethod
    def replace_restarts(base, rows, update=None):
        lines = [json.dumps(row) + "\n" for row in rows]
        report = json.loads(base["scale_million_report.json"])
        series = report["milestones"]
        for i, milestone in enumerate(series):
            block = "".join(lines[i*5:i*5+5])
            milestone["restarts"]["samples_digest"] = "sha256:" + hashlib.sha256(block.encode()).hexdigest()
        if update:
            update(series[-1], report["slo_gates"])
        report["final_milestone"] = series[-1]
        return {**base, "scale_restarts.jsonl": "".join(lines),
                "scale_million_report.json": json.dumps(report),
                "scale_timeseries.jsonl": "".join(json.dumps(m) + "\n" for m in series)}

    def test_all_restart_observations_are_required_even_if_resealed(self):
        base = self.inputs()
        name = "scale_restarts.jsonl"
        self.run_reader({k: v for k, v in base.items() if k != name})
        original = [json.loads(s) for s in base[name].splitlines()]
        for altered in (original[1:], original + original[:1], original[:4] + original[3:4] + original[5:],
                        original[:10] + original[15:20] + original[10:15] + original[20:]):
            self.run_reader(self.replace_restarts(base, altered))
        for key, value in (
            ("merkle_ns", 0), ("mvcc_ns", True), ("total_ns", 11999),
            ("recovery", "rebuilt"), ("tail_batches", 1), ("wal_frames", 1),
            ("catch_up", 1), ("quarantines", 1), ("producer_digest", "sha256:" + "c"*64),
            ("ordinal", 1.0), ("run_id", "run.reused12"),
        ):
            with self.subTest(key=key):
                rows = [{**original[0], key: value}, *original[1:]]
                self.run_reader(self.replace_restarts(base, rows))
        for key in original[0]["head"]:
            with self.subTest(key=key):
                head = original[0]["head"]
                changed = "sha256:" + "a" * 64 if isinstance(head[key], str) else head[key] + 1
                data = [{**row, "head": {**head, key: changed}} for row in original[:5]]
                self.run_reader(self.replace_restarts(base, data + original[5:]))

    def test_fifth_restart_never_disappears_from_p95(self):
        base = self.inputs()
        for field in ("merkle", "mvcc"):
            for fifth in (14_999_999, 15_000_000, 15_000_001):
                with self.subTest(field=field, fifth=fifth):
                    rows = [json.loads(s) for s in base["scale_restarts.jsonl"].splitlines()]
                    changed, other = ("merkle_ns", "mvcc_ns") if field == "merkle" else ("mvcc_ns", "merkle_ns")
                    total = rows[-1][other] + fifth + 1
                    rows[-1].update({changed: fifth, "total_ns": total})
                    gate = f"cold_open_{field}_lt_15ms"

                    def update(last, gates):
                        for name, elapsed in ((field, fifth), ("total", total)):
                            us = elapsed // 1000
                            last["cold_open_" + name].update(p95_us=us, p99_us=us, max_us=us)
                        gates[gate] = fifth < 15_000_000

                    data = self.replace_restarts(base, rows, update)
                    if fifth < 15_000_000:
                        self.run_reader(data, success=True)
                    else:
                        self.run_reader(data, failed_gates={gate})

                    def conceal(last, gates):
                        update(last, gates)
                        last[f"cold_open_{field}"].update(p95_us=7, p99_us=7)
                        gates[gate] = True

                    self.run_reader(self.replace_restarts(base, rows, conceal))

    def test_real_progress_must_precede_the_reopen_and_match_the_terminal_row(self):
        base = self.inputs()
        storage = "sigkill_campaign_attempts.jsonl"
        migration = "migration_speedup_attempts.jsonl"
        for name, index, key, value in (
            (storage, 0, "run_id", "run.test8888"),
            (storage, 0, "producer_digest", "sha256:" + "a" * 64),
            (storage, 0, "delay_us", 11999),
            (storage, 1, "signal", None),
            (storage, 1, "ready", False),
            (storage, 1, "acks", []),
            (storage, 4, "prefix", True),
            (storage, 2, "elapsed_us", 5),
            (storage, 6, "result", "sha256:" + "f" * 64),
            (storage, 7*30+1, "acks", ["ACK_COMPACT:1:0:0:0"]),
            (migration, 1, "acks", ["KILL_NOW:other"]),
            (migration, 1, "event", "failed"),
            (migration, 2, "prefix", 0),
            (migration, 3, "cut_index", 2),
        ):
            with self.subTest(name=name, index=index, key=key):
                rows = base[name].splitlines(keepends=True)
                row = json.loads(rows[index])
                row[key] = value
                rows[index] = json.dumps(row) + "\n"
                self.run_reader({**base, name: "".join(rows)})
        for name in (storage, migration):
            self.run_reader({k: v for k, v in base.items() if k != name})
            self.run_reader({**base, name: base[name].split("\n", 1)[1]})

    def test_inventory_cannot_omit_a_namespace_or_lose_staged_bytes(self):
        base = self.inputs()
        name = "sigkill_campaign_attempts.jsonl"
        lines = base[name].splitlines(keepends=True)
        ledger, mixed = 7*20, 7*40
        pack = json.loads(lines[2])["stages"][0]
        retained = json.loads(lines[ledger+3])["stages"][0]
        snapshot = json.loads(lines[mixed+5])["stages"][0]
        for offset, key, value in (
            (2, "directories", ["objects/packs"]),
            (2, "files", True), (2, "files", 0), (2, "files", 65_536),
            (2, "stages", [pack, pack]),
            (2, "stages", [dict(pack, path="objects/index/unowned.tmp")]),
            (2, "stages", [dict(pack, digest="sha256:" + "a"*63)]),
            (2, "stages", [dict(pack, bytes=0)]),
            (2, "stages", [dict(pack, bytes=512*1024*1024+1)]),
            (2, "stages", [dict(pack, bytes=4.0)]),
            (3, "stages", [pack]), (5, "stages", [pack]),
            (ledger+2, "event", "unmeasured"),
            (ledger+2, "stages", []), (ledger+3, "stages", []),
            (ledger+5, "stages", [dict(retained, bytes=3)]),
            (ledger+3, "stages", [dict(retained, digest="sha256:" + "a"*64)]),
            (mixed+2, "directories", ["ledger", "packs", "projections"]),
            (mixed+5, "stages", [dict(snapshot, path=snapshot["path"] + ".other")]),
        ):
            with self.subTest(offset=offset, key=key, value=value):
                changed = list(lines)
                changed[offset] = json.dumps({**json.loads(lines[offset]), key: value}) + "\n"
                self.run_reader({**base, name: "".join(changed)})

    def test_ledger_needs_an_actual_zero_even_with_a_recomputed_result_digest(self):
        base = self.inputs()
        cuts = "sigkill_campaign.jsonl"
        log = "sigkill_campaign_attempts.jsonl"
        for missing in (None, False, 0.0):
            rows = base[cuts].splitlines()
            events = base[log].splitlines()
            rows[20] = json.dumps(dict(json.loads(rows[20]), orphan_files_after_recovery=missing))
            value = "sha256:" + hashlib.sha256(rows[20].encode()).hexdigest()
            events[7*20+6] = json.dumps(dict(json.loads(events[7*20+6]), result=value))
            self.run_reader({**base, cuts: "\n".join(rows)+"\n", log: "\n".join(events)+"\n"})

    def test_timing_requirements_apply_even_to_self_consistent_ratios(self):
        base = self.inputs()
        name = "migration_speedup.jsonl"
        for ns in ([25_000] * 200, [20_000] * 199 + [20_001], [1000] * 197 + [10_000_000] * 3):
            rows = base[name].splitlines(keepends=True)
            row = json.loads(rows[-1])
            row.update(v2_mvcc_orient=self.diagnostic(ns),
                       speedup_v2_mvcc_vs_v1=round(100_000 * 200 / sum(ns), 2))
            failed = {"warm_counter_speedup_gte_5x"}
            if ns[-1] == 10_000_000:
                failed.add("warm_counter_p99_lt_10ms")
            rows[-1] = json.dumps(row) + "\n"
            self.run_reader({**base, name: "".join(rows)}, failed_gates=failed)

    def test_diagnostics_cannot_drop_or_truncate_submicrosecond_samples(self):
        base = self.inputs()
        name = "migration_speedup.jsonl"
        for field in ("v2_mvcc_orient", "v2_cold_open_orient", "v1_decoupled_orient"):
            rows = base[name].splitlines(keepends=True)
            row = json.loads(rows[-1])
            row[field]["samples_ns"].pop()
            rows[-1] = json.dumps(row) + "\n"
            self.run_reader({**base, name: "".join(rows)})
        rows = base[name].splitlines(keepends=True)
        row = json.loads(rows[-1])
        row.update(v2_mvcc_orient=self.diagnostic([203] * 200),
                   speedup_v2_mvcc_vs_v1=round(100_000 / 203, 2))
        rows[-1] = json.dumps(row) + "\n"
        self.run_reader({**base, name: "".join(rows)}, success=True)
        row["v2_mvcc_orient"]["p99_ns"] = 0
        rows[-1] = json.dumps(row) + "\n"
        self.run_reader({**base, name: "".join(rows)})

    def test_unearned_scrub_and_fifty_five_cuts_are_not_a_campaign(self):
        evidence = self.inputs()
        name = "sigkill_campaign.jsonl"
        rows = evidence[name].replace('"scrubber_clean": null', '"scrubber_clean": true')
        evidence[name] = rows.split("\n", 1)[1]
        self.run_reader(evidence)

    def test_each_producer_has_one_terminal_summary_and_one_row_per_cut(self):
        base = self.inputs()
        for name in ("sigkill_campaign.jsonl", "migration_speedup.jsonl"):
            raw = base[name].splitlines(keepends=True)
            for case, rows in (
                ("repeat cut", [raw[1], *raw[1:]]),
                ("swap cuts", [raw[1], raw[0], *raw[2:]]),
                ("extra", [raw[0], *raw]),
                ("missing", raw[1:]),
                ("no summary", raw[:-1]),
                ("duplicate summary", [*raw, raw[-1]]),
                ("early summary", [raw[-1], *raw[:-1]]),
            ):
                with self.subTest(input=name, case=case):
                    self.run_reader({**base, name: "".join(rows)})

    def test_typed_cut_evidence_and_summary_must_agree(self):
        base = self.inputs()
        storage = "sigkill_campaign.jsonl"
        migration = "migration_speedup.jsonl"
        for name, pos, key, changed in (
            (storage, 0, "cut_index", True),
            (storage, 0, "pre_kill_acks", 0),
            (storage, 0, "pre_kill_acks", 2.5),
            (storage, 0, "elapsed_ms", -1),
            (storage, 0, "killed_by_sigkill", "false"),
            (storage, 0, "status", "failed"),
            (storage, 0, "failure_disposition", "reopen refused"),
            (storage, 0, "scrubber_clean", None),
            (storage, 0, "scrubbed_objects", 0),
            (storage, 0, "completed_compactions", 1),
            (storage, 20, "scrubber_clean", True),
            (storage, 20, "schema", "fss.sigkill_campaign.v1"),
            (storage, 20, "projection_equivalent", True),
            (storage, 20, "recovered_count", 2),
            (storage, 30, "category", "pack_append_rotation"),
            (storage, 30, "completed_compactions", 0),
            (storage, 30, "orphan_files_after_recovery", False),
            (storage, 40, "projection_equivalent", False),
            (storage, 40, "data_loss_count", 1),
            (storage, -1, "total_cuts", 49),
            (storage, -1, "partial_roots_total", 1),
            (migration, 1, "stage", "reserve_destination"),
            (migration, 2, "error_id", "another refusal"),
            (migration, 3, "source_v1_untouched", 1),
            (migration, -1, "sigkill_cuts_passed", 5),
            (migration, -1, "equivalence_verified", "true"),
            (migration, -1, "speedup_v2_cold_vs_v1", 20),
        ):
            with self.subTest(name=name, index=pos, field=key, value=changed):
                lines = base[name].splitlines(keepends=True)
                row = json.loads(lines[pos])
                self.assertNotEqual((type(row[key]), row[key]), (type(changed), changed))
                row[key] = changed
                lines[pos] = json.dumps(row) + "\n"
                self.run_reader({**base, name: "".join(lines)})
        duplicate = base[storage].replace('"status":', '"status":"failed","status":', 1)
        self.run_reader({**base, storage: duplicate})

    def test_service_gates_cannot_be_omitted_or_override_the_milestones(self):
        base = self.inputs()
        name = "scale_million_report.json"
        self.run_reader(base, fast=True)
        self.run_reader({k: v for k, v in base.items() if k != "scale_timeseries.jsonl"})
        for field, value in (
            ("slo_gates", {}), ("cameras", 99), ("total_commits", 100000),
            ("full_scrub_verdict", "partial"), ("real_time_factor_10hz_per_cam", 0.30),
            ("peak_rss_mib", 512),
        ):
            with self.subTest(field=field):
                report = json.loads(base[name])
                report[field] = value
                self.run_reader({**base, name: json.dumps(report)})
        report = json.loads(base[name])
        report["final_milestone"]["orient"]["p99_us"] = 10000
        report["final_milestone"]["orient"]["max_us"] = 10000
        self.run_reader({**base, name: json.dumps(report)})
        report["milestones"][-1] = report["final_milestone"]
        base["scale_timeseries.jsonl"] = "".join(json.dumps(r) + "\n" for r in report["milestones"])
        self.run_reader({**base, name: json.dumps(report)})
        report["slo_gates"]["orient_p99_lt_10ms"] = False
        self.run_reader({**base, name: json.dumps(report)})
        report["final_milestone"]["orient_ns"][-3:] = [10_000_000] * 3
        base["scale_timeseries.jsonl"] = "".join(json.dumps(r) + "\n" for r in report["milestones"])
        self.run_reader({**base, name: json.dumps(report)}, failed_gates={"orient_p99_lt_10ms"})

    def test_scale_invocations_keep_separate_inputs_under_the_selected_bundle(self):
        source = (REPO_ROOT / "scripts/lanes/scale_benchmark.sh").read_text(encoding="utf-8")
        setup = source[source.index("scale_root="):source.index("export FSS_SCALE_LOG_DIR")]
        with tempfile.TemporaryDirectory(prefix="scale roots ") as td:
            root = Path(td)
            retained = root / "retained"
            ignored = root / "other"
            runs = []
            for _ in range(2):
                proc = subprocess.run(
                    ["bash", "-seu"], text=True, capture_output=True, check=True, timeout=10,
                    input=setup + 'printf "%s" "$FSS_SCALE_LOG_DIR"\n',
                    env={**os.environ, "FSS_SCALE_BENCHMARK_BUNDLE_DIR": str(retained),
                         "FSS_SCALE_LOG_DIR": str(ignored)},
                )
                run = Path(proc.stdout)
                self.assertEqual(run.parent, retained)
                self.assertEqual(list(run.iterdir()), [])
                (run / "sigkill_campaign.jsonl").write_bytes(b"prior")
                runs.append(run)
            self.assertNotEqual(*runs)
            self.assertFalse(ignored.exists())
            self.assertEqual((runs[0] / "sigkill_campaign.jsonl").read_bytes(), b"prior")


if __name__ == "__main__":
    unittest.main()
