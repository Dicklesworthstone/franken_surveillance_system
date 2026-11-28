#!/usr/bin/env python3
"""Tests for scripts/e2e/cap_ingest_annexb.sh with stubbed rch."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/e2e/cap_ingest_annexb.sh"

ANNEXB_ROSTER = (
    "manifest_clean_h264",
    "synthetic_standard",
    "synthetic_multi_slice",
    "padding_and_leading_zeros",
    "no_aud_grouping",
    "empty_and_no_start_code",
    "zero_length_and_truncated",
    "forbidden_zero_bit",
    "leading_garbage_limits",
    "emulation_prevention",
    "slice_header_syntax",
    "undecodable_flag",
    "unsupported_extensions",
    "limits_boundaries",
    "cooperative_cancellation",
    "mutant_kill_table",
    "mutation_gauntlet_10k",
    "loop_and_mid_push_limits",
    "validation_ceiling_bypass",
)


def cap(payload: dict) -> str:
    return "'" + json.dumps(payload, separators=(",", ":")) + "'"


def pass_lines(steps: tuple[str, ...]) -> str:
    return "\n".join(
        "    echo CAPLOG "
        + cap({"step": s, "verdict": "pass", "exit": 0, "duration_ms": 1, "expected": {}, "observed": {}})
        for s in steps
    )


def skip_lines(steps: tuple[str, ...]) -> str:
    return "\n".join(
        "    echo CAPLOG "
        + cap(
            {
                "step": s,
                "verdict": "skip",
                "exit": 0,
                "duration_ms": 1,
                "expected": {"m": 1},
                "observed": {"r": "skip"},
            }
        )
        for s in steps
    )


class TestE2eCapIngestAnnexB(unittest.TestCase):
    def setUp(self) -> None:
        target_tmp = ROOT / "target/tmp"
        target_tmp.mkdir(parents=True, exist_ok=True)
        self.tmp_dir = tempfile.TemporaryDirectory(dir=str(target_tmp))
        self.tmp_path = Path(self.tmp_dir.name)
        self.bin_dir = self.tmp_path / "bin"
        self.bin_dir.mkdir()
        self.log_dir = self.tmp_path / "logs"
        self.log_dir.mkdir()
        self.calls_file = self.tmp_path / "stub_calls.txt"

        first = ANNEXB_ROSTER[0]
        last = ANNEXB_ROSTER[-1]
        all_pass = pass_lines(ANNEXB_ROSTER)
        rest_pass = pass_lines(ANNEXB_ROSTER[1:])
        init_pass = pass_lines(ANNEXB_ROSTER[:-1])
        all_skip = skip_lines(ANNEXB_ROSTER)
        cap_first = cap({"step": first, "verdict": "pass", "exit": 0, "duration_ms": 1, "expected": {}, "observed": {}})
        cap_last_skip = cap(
            {
                "step": last,
                "verdict": "skip",
                "exit": 0,
                "duration_ms": 1,
                "expected": {"m": 1},
                "observed": {"r": "skip"},
            }
        )
        cap_mismatch = cap(
            {
                "step": first,
                "verdict": "pass",
                "exit": 0,
                "duration_ms": 1,
                "expected": {"val": 1},
                "observed": {"val": 2},
            }
        )
        cap_fail = cap({"step": first, "verdict": "fail"})
        cap_bad = "'" + f'{{"step":"{first}", broken json' + "'"
        cap_noverdict = cap({"step": first})
        cap_nostep = cap({"verdict": "pass"})

        stub_rch = self.bin_dir / "rch"
        stub_content = f"""#!/usr/bin/env bash
echo "$@" >> "{self.calls_file}"
case "${{STUB_MODE:-pass}}" in
  pass)
    printf "\\033[32mrunning {len(ANNEXB_ROSTER)} tests\\033[0m\\n"
{all_pass}
    printf "test result: ok. {len(ANNEXB_ROSTER)} passed\\n"
    exit 0
    ;;
  pass_with_skip)
    printf "\\033[32mrunning {len(ANNEXB_ROSTER)} tests\\033[0m\\n"
{init_pass}
    echo CAPLOG {cap_last_skip}
    printf "test result: ok. {len(ANNEXB_ROSTER)} passed\\n"
    exit 0
    ;;
  all_skip)
    printf "\\033[32mrunning {len(ANNEXB_ROSTER)} tests\\033[0m\\n"
{all_skip}
    printf "test result: ok. {len(ANNEXB_ROSTER)} passed\\n"
    exit 0
    ;;
  nocaplog)
    echo "test result: ok. 0 passed"
    exit 0
    ;;
  failverdict)
    echo CAPLOG {cap_fail}
{rest_pass}
    exit 0
    ;;
  noverdict)
    echo CAPLOG {cap_noverdict}
{rest_pass}
    exit 0
    ;;
  nostep)
    echo CAPLOG {cap_nostep}
{all_pass}
    exit 0
    ;;
  duplicate_step)
    echo CAPLOG {cap_first}
    echo CAPLOG {cap_first}
{rest_pass}
    exit 0
    ;;
  badjson)
    echo CAPLOG {cap_bad}
{all_pass}
    exit 0
    ;;
  missing_from_roster)
    printf "\\033[32mrunning {len(ANNEXB_ROSTER) - 1} tests\\033[0m\\n"
{init_pass}
    printf "test result: ok. {len(ANNEXB_ROSTER) - 1} passed\\n"
    exit 0
    ;;
  mismatched_pass)
    printf "\\033[32mrunning {len(ANNEXB_ROSTER)} tests\\033[0m\\n"
    echo CAPLOG {cap_mismatch}
{rest_pass}
    printf "test result: ok. {len(ANNEXB_ROSTER)} passed\\n"
    exit 0
    ;;
  e101)
{all_pass}
    exit 101
    ;;
  e103)
    exit 103
    ;;
esac
"""
        stub_rch.write_text(stub_content, encoding="utf-8")
        stub_rch.chmod(stub_rch.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def run_harness(
        self,
        args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env["FSS_E2E_LOG_DIR"] = str(self.log_dir)
        env["RCH_REQUIRE_REMOTE"] = "1"
        if extra_env:
            env.update(extra_env)

        cmd = [str(SCRIPT)]
        if args:
            cmd.extend(args)

        return subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def read_latest_log_records(self) -> list[dict]:
        log_files = sorted(self.log_dir.glob("ingest_annexb/run_*.log"))
        self.assertTrue(log_files, "No run logs found in log dir")
        latest = log_files[-1]
        records = []
        with open(latest, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    def test_pass_summary_and_locked_offline(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0, f"Expected exit 0, got {proc.returncode}: {proc.stderr}")

        records = self.read_latest_log_records()
        self.assertEqual(len(records), len(ANNEXB_ROSTER) + 2)
        self.assertEqual(records[0]["step"], "env")
        self.assertEqual(records[1]["step"], ANNEXB_ROSTER[0])
        self.assertEqual(records[1]["verdict"], "pass")
        self.assertEqual(records[-2]["step"], ANNEXB_ROSTER[-1])
        self.assertEqual(records[-2]["verdict"], "pass")

        summary = records[-1]
        self.assertEqual(summary["step"], "summary")
        self.assertEqual(summary["verdict"], "pass")
        self.assertEqual(summary["steps"], len(ANNEXB_ROSTER))
        self.assertEqual(summary["failures"], [])
        self.assertEqual(summary["skipped"], [])

        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("--locked", calls)
        self.assertIn("--offline", calls)

    def test_pass_with_skip(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "pass_with_skip"})
        self.assertEqual(proc.returncode, 0, f"Expected exit 0: {proc.stderr}")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "pass")
        self.assertEqual(summary["steps"], len(ANNEXB_ROSTER))
        self.assertEqual(summary["failures"], [])
        self.assertEqual([item["step"] for item in summary["skipped"]], [ANNEXB_ROSTER[-1]])
        self.assertEqual(json.loads(summary["skipped"][0]["reason"]), {"r": "skip"})

    def test_only_filter_args(self) -> None:
        proc = self.run_harness(args=["--only", "step_custom"], extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0, f"Expected exit 0: {proc.stderr}")

        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("step_custom", calls)

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["repro"], "scripts/e2e/cap_ingest_annexb.sh --only step_custom")

    def test_only_equals_syntax(self) -> None:
        proc = self.run_harness(args=["--only=step_custom_eq"], extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0, f"Expected exit 0: {proc.stderr}")

        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("step_custom_eq", calls)

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["repro"], "scripts/e2e/cap_ingest_annexb.sh --only step_custom_eq")

    def test_badjson_fails_and_populates_failures(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "badjson"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 on malformed JSON")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn("malformed_caplog", summary["failures"])

    def test_failverdict_populates_failures(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "failverdict"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 on failed step")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn(ANNEXB_ROSTER[0], summary["failures"])

    def test_missing_verdict_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "noverdict"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 on missing verdict key")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn(f"{ANNEXB_ROSTER[0]}:missing_verdict", summary["failures"])

    def test_missing_step_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "nostep"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 on missing step key")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn("missing_step", summary["failures"])

    def test_all_steps_skipped_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "all_skip"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 when all steps are skipped")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn("all_steps_skipped", summary["run_failures"])

    def test_duplicate_step_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "duplicate_step"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 on duplicate step names")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn(f"{ANNEXB_ROSTER[0]}:duplicate_step", summary["failures"])

    def test_missing_from_roster_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "missing_from_roster", "FSS_EXPECTED_ROSTER": ""})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 on step missing from roster")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn(f"{ANNEXB_ROSTER[-1]}:missing_from_roster", summary["failures"])

    def test_expected_observed_mismatch_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "mismatched_pass"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 on expected != observed mismatch")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn(f"{ANNEXB_ROSTER[0]}:expected_observed_mismatch", summary["failures"])

    def test_nocaplog_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "nocaplog"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 when 0 CAPLOG records emitted")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn("no_caplog_emitted", summary["run_failures"])

    def test_cargo_exit_nonzero_fails(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "e101"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 when cargo fails")

        records = self.read_latest_log_records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn("cargo_test_failed", summary["run_failures"])

    def test_e103_retries(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "e103"})
        self.assertEqual(proc.returncode, 1, "Expected exit 1 when rch retries exhaust")

        calls = [c for c in self.calls_file.read_text(encoding="utf-8").splitlines() if c.strip()]
        self.assertEqual(len(calls), 4, f"Expected 4 attempts (1 initial + 3 retries), got {len(calls)}")

    def test_env_dynamic_dirty_and_bins(self) -> None:
        custom_bin_dir = self.tmp_path / "custom_bins"
        custom_bin_dir.mkdir()
        dummy_bin = custom_bin_dir / "fss-dummy"
        dummy_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        dummy_bin.chmod(dummy_bin.stat().st_mode | stat.S_IXUSR)

        proc = self.run_harness(extra_env={"STUB_MODE": "pass", "FSS_BIN_DIR": str(custom_bin_dir)})
        self.assertEqual(proc.returncode, 0)

        records = self.read_latest_log_records()
        env_rec = records[0]
        self.assertIsInstance(env_rec["dirty"], bool)
        self.assertEqual([item["name"] for item in env_rec["bins"]], ["fss-dummy"])

    def test_per_step_ts(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0)

        records = self.read_latest_log_records()
        iso_pattern = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        for rec in records[1:-1]:
            self.assertIn("ts", rec)
            self.assertTrue(iso_pattern.match(rec["ts"]), f"Invalid ts format: {rec.get('ts')}")


if __name__ == "__main__":
    unittest.main()
