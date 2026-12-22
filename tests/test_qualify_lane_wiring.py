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
                    ["bash", "-c", helpers + probe, "test", td, str(status), str(writer), *command],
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
        lane = source.split("rust_lane() {", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("--skip-content-hash", source)
        self.assertIn('run rust-source-binding python3 "$ROOT/scripts/tree_admission_check.py"', lane)
        self.assertIn('--require-clean --emit-env', lane)
        self.assertIn('done < "$RECEIPT_DIR/rust-source-binding.log"', lane)
        self.assertLess(lane.index("run rust-source-binding"), lane.index("run metadata"))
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

    def test_retained_bundle_execution_for_linux_compatible_lanes(self) -> None:
        # Execute custody and reference lanes directly with retained bundle dirs to prove
        # the exact env-var handoff contract used by qualify.sh claim_lane() works end-to-end.
        for lane, rel, env_var in (
            ("custody", "scripts/lanes/custody.sh", "FSS_CUSTODY_BUNDLE_DIR"),
            ("reference", "scripts/lanes/reference.sh", "FSS_REFERENCE_BUNDLE_DIR"),
        ):
            with self.subTest(lane=lane):
                with tempfile.TemporaryDirectory(prefix=f"qualify-wire-{lane}-") as td:
                    env = dict(**__import__("os").environ, **{env_var: td})
                    p = subprocess.run(["bash", str(REPO_ROOT / rel)], env=env, capture_output=True, text=True, check=False, timeout=90)
                    self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                    receipts = list(Path(td).glob("ql_*_receipt.json"))
                    self.assertEqual(len(receipts), 1, f"expected retained receipt in {td}, got {list(Path(td).iterdir())}")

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
            res = ql_custody_lane.run_custody_lane(REPO_ROOT, bdir, seed=20260831)
            self.assertTrue(res["ok"], res.get("findings"))
            rpath = bdir / "ql_custody_001_receipt.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["eventsLog"]["relativePath"] = "../../etc/hosts"
            body = {k: v for k, v in doc.items() if k != "bundleDigest"}
            doc["bundleDigest"] = ql_custody_lane.sha256_bytes(ql_custody_lane.canonical_json_bytes(body))
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            ver = ql_custody_lane.verify_bundle(bdir)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("out-of-bundle" in f for f in ver["findings"]), ver["findings"])


if __name__ == "__main__":
    unittest.main()
