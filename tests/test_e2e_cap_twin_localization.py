#!/usr/bin/env python3
"""Tests for scripts/e2e/cap_twin_localization.sh (fss-2h5zq.68 / fss-2h5zq.69).

Covers:
- Exactly one summary per run, validate_log.py compliance, and pass verdict across
  committed twin fixtures + stubbed rch CAPLOG ingestion.
- Fail-closed behavior on tampered brown_luma_q100.jpg, tampered brown_luma_96x96.gray,
  failing CAPLOG verdict, and missing CAPLOG.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/e2e/cap_twin_localization.sh"
SCRATCH_BASE = ROOT / "target" / "test-e2e-cap-twin-localization"

sys.path.insert(0, str(ROOT / "scripts" / "e2e"))
from validate_log import validate_file  # noqa: E402


TWIN_ROSTER = (
    "twin_raw_brown_luma_q100",
    "twin_raw_brown_luma_qfix",
    "twin_pinhole_rotated_q100",
    "twin_refusal_custody_and_basis_tamper",
    "twin_refusal_exposure_grid_domain_calibration",
    "twin_refusal_budget_and_cancel",
    "twin_archive_roundtrip_and_determinism",
)


def cap(payload: dict) -> str:
    return "'" + json.dumps(payload, separators=(",", ":")) + "'"


def cap_lines(steps: tuple[str, ...]) -> str:
    return "\n".join(
        "    echo CAPLOG "
        + cap(
            {
                "step": step,
                "verdict": "pass",
                "exit": 0,
                "duration_ms": 1,
                "expected": {"ok": True},
                "observed": {"ok": True},
            }
        )
        for step in steps
    )


class TestE2eCapTwinLocalization(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        self.tmp_dir = tempfile.TemporaryDirectory(dir=SCRATCH_BASE, prefix="run-")
        self.tmp_path = Path(self.tmp_dir.name)
        self.bin_dir = self.tmp_path / "bin"
        self.bin_dir.mkdir()
        self.log_dir = self.tmp_path / "logs"
        self.log_dir.mkdir()
        self.calls_file = self.tmp_path / "stub_calls.txt"

        cap_pass = cap_lines(TWIN_ROSTER)
        cap_partial = cap_lines(TWIN_ROSTER[:-1])
        cap_fail = cap(
            {
                "step": "twin_raw_brown_luma_q100",
                "verdict": "fail",
                "exit": 1,
                "duration_ms": 1,
                "expected": {"pose_within_tol": True},
                "observed": {"pose_within_tol": False},
            }
        )
        stub_rch = self.bin_dir / "rch"
        stub_rch.write_text(
            f"""#!/usr/bin/env bash
echo "$@" >> "{self.calls_file}"
case "${{STUB_MODE:-pass}}" in
  pass)
{cap_pass}
    printf "test result: ok. 35 passed\\n"
    exit 0
    ;;
  partialroster)
{cap_partial}
    printf "test result: ok. 34 passed\\n"
    exit 0
    ;;
  failverdict)
    echo CAPLOG {cap_fail}
    exit 0
    ;;
  nocaplog)
    printf "test result: ok. 35 passed\\n"
    exit 0
    ;;
esac
""",
            encoding="utf-8",
        )
        stub_rch.chmod(stub_rch.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def run_script(self, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env["FSS_E2E_LOG_DIR"] = str(self.log_dir)
        env["RCH_REQUIRE_REMOTE"] = "1"
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(SCRIPT)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )

    def read_latest_log(self) -> list[dict]:
        suite_dir = self.log_dir / "cap_twin_localization"
        self.assertTrue(suite_dir.is_dir(), f"Suite log directory {suite_dir} missing")
        log_files = sorted(suite_dir.glob("run_*.log"))
        self.assertTrue(log_files, "No log files found")
        log_path = log_files[-1]
        validate_file(log_path)
        return [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def test_pass_path_and_cargo_args(self) -> None:
        proc = self.run_script({"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        records = self.read_latest_log()
        summaries = [r for r in records if r.get("step") == "summary"]
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "pass")
        self.assertEqual(summaries[0]["failures"], [])
        self.assertEqual(summaries[0]["run_failures"], [])

        fix_exit = next(r for r in records if r.get("step") == "twin_fixture_verify_exit")
        self.assertEqual(fix_exit["verdict"], "pass")
        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("--locked", calls)
        self.assertIn("--offline", calls)
        self.assertIn("recorded_twin_localization_contract", calls)

    def test_tampered_jpeg_fixture_fails_closed(self) -> None:
        for fixture_name in ("brown_luma_q100.jpg", "brown_luma_qfix.jpg"):
            with self.subTest(fixture=fixture_name):
                media_copy = self.tmp_path / f"jpeg_copy_{fixture_name}"
                shutil.copytree(ROOT / "tests/fixtures/media/jpeg", media_copy)
                target = media_copy / fixture_name
                data = bytearray(target.read_bytes())
                data[25] ^= 0xFF
                target.write_bytes(bytes(data))
                proc = self.run_script({"STUB_MODE": "pass", "FSS_E2E_TWIN_MEDIA_DIR": str(media_copy)})
                self.assertNotEqual(proc.returncode, 0, f"tampered {fixture_name} must fail closed")
                records = self.read_latest_log()
                summary = next(r for r in records if r.get("step") == "summary")
                self.assertEqual(summary["verdict"], "fail")
                self.assertIn("twin_fixture_verify_exit", summary["failures"])

    def test_tampered_raw_gray_fixture_fails_closed(self) -> None:
        gray_copy = self.tmp_path / "brown_luma_96x96.gray"
        data = bytearray((ROOT / "crates/fss-twin/tests/fixtures/brown_luma_96x96.gray").read_bytes())
        data[10] ^= 0xFF
        gray_copy.write_bytes(bytes(data))
        proc = self.run_script({"STUB_MODE": "pass", "FSS_E2E_TWIN_GRAY_PATH": str(gray_copy)})
        self.assertNotEqual(proc.returncode, 0, "tampered brown_luma_96x96.gray must fail closed")
        records = self.read_latest_log()
        summary = next(r for r in records if r.get("step") == "summary")
        self.assertEqual(summary["verdict"], "fail")
        self.assertIn("twin_fixture_verify_exit", summary["failures"])

    def test_failverdict_and_missing_caplog_fail_closed(self) -> None:
        proc_fail = self.run_script({"STUB_MODE": "failverdict"})
        self.assertNotEqual(proc_fail.returncode, 0)
        recs_fail = self.read_latest_log()
        self.assertEqual(next(r for r in recs_fail if r.get("step") == "summary")["verdict"], "fail")

        proc_no = self.run_script({"STUB_MODE": "nocaplog"})
        self.assertNotEqual(proc_no.returncode, 0)
        recs_no = self.read_latest_log()
        s_no = next(r for r in recs_no if r.get("step") == "summary")
        self.assertEqual(s_no["verdict"], "fail")
        self.assertIn("no_caplog_emitted", s_no["run_failures"])

        proc_partial = self.run_script({"STUB_MODE": "partialroster"})
        self.assertNotEqual(proc_partial.returncode, 0, "partial roster must fail closed")
        recs_partial = self.read_latest_log()
        s_partial = next(r for r in recs_partial if r.get("step") == "summary")
        self.assertEqual(s_partial["verdict"], "fail")
        self.assertIn(f"{TWIN_ROSTER[-1]}:missing_from_roster", s_partial["failures"])


if __name__ == "__main__":
    unittest.main()
