#!/usr/bin/env python3
"""Tests for scripts/e2e/cap_fixtures_h264.sh with stubbed rch [fss-9gj41].

Covers: exactly one summary per run, the validator passing on the committed
fixtures, and fail-closed cases — a tampered fixture, a red cargo step, and a
missing CAPLOG from the cargo step. The standalone fallback is gone: lib.sh is
required.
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
SCRIPT = ROOT / "scripts/e2e/cap_fixtures_h264.sh"
SCRATCH_BASE = ROOT / "target" / "test-e2e-cap-fixtures-h264"

sys.path.insert(0, str(ROOT / "scripts" / "e2e"))
from validate_log import validate_file  # noqa: E402

FIXTURE_STEPS = [
    "clean_264",
    "clean_rtp",
    "loss_rtp",
    "reorder_rtp",
    "duplicate_rtp",
    "ssrc_reset_rtp",
    "truncated_last_record_rtp",
    "large_gap_rtp",
]

H264_ROSTER = (
    "media_fixture_h264_regeneration_identity",
    "media_fixture_h264_manifest_integrity",
    "fixture_wire_clean_rtp",
    "fixture_wire_loss_rtp",
    "fixture_wire_reorder_rtp",
    "fixture_wire_duplicate_rtp",
    "fixture_wire_ssrc_reset_rtp",
    "fixture_wire_truncated_last_record_rtp",
    "fixture_wire_large_gap_rtp",
    "media_fixture_h264_fua_contiguity_and_markers",
    "media_fixture_h264_non_default_params_nal_equivalence",
    "media_fixture_h264_tamper_detection",
    "media_fixture_h264_named_manifest_row",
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
                "expected": {},
                "observed": {},
            }
        )
        for step in steps
    )


class TestE2eCapFixturesH264(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        self.tmp_dir = tempfile.TemporaryDirectory(dir=SCRATCH_BASE, prefix="run-")
        self.tmp_path = Path(self.tmp_dir.name)
        self.bin_dir = self.tmp_path / "bin"
        self.bin_dir.mkdir()
        self.log_dir = self.tmp_path / "logs"
        self.log_dir.mkdir()

        full_pass = cap_lines(H264_ROSTER)
        partial_pass = cap_lines(H264_ROSTER[:-1])
        cap_fail = cap(
            {
                "step": "media_fixture_h264_regeneration_identity",
                "verdict": "fail",
                "exit": 1,
                "duration_ms": 1,
                "expected": {},
                "observed": {},
            }
        )
        self.calls_file = self.tmp_path / "stub_calls.txt"
        stub_rch = self.bin_dir / "rch"
        stub_rch.write_text(
            f"""#!/usr/bin/env bash
echo "$@" >> "{self.calls_file}"
case "${{STUB_MODE:-pass}}" in
  pass)
{full_pass}
    printf "test result: ok. 7 passed\\n"
    exit 0
    ;;
  partialroster)
{partial_pass}
    printf "test result: ok. 6 passed\\n"
    exit 0
    ;;
  failverdict)
    echo CAPLOG {cap_fail}
    exit 0
    ;;
  nocaplog)
    printf "test result: ok. 7 passed\\n"
    exit 0
    ;;
esac
""",
            encoding="utf-8",
        )
        stub_rch.chmod(stub_rch.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _copy_media_fixtures(self, name: str = "media_copy") -> Path:
        dst = self.tmp_path / name
        shutil.copytree(ROOT / "tests/fixtures/media/h264", dst / "h264")
        shutil.copytree(ROOT / "tests/fixtures/media/rtp", dst / "rtp")
        return dst

    def run_harness(
        self, args: list[str] | None = None, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env["FSS_E2E_LOG_DIR"] = str(self.log_dir)
        env["RCH_REQUIRE_REMOTE"] = "1"
        if extra_env:
            env.update(extra_env)
        cmd = ["bash", str(SCRIPT)]
        if args:
            cmd.extend(args)
        return subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=180)

    def read_latest_log_records(self) -> list[dict]:
        suite_dir = self.log_dir / "cap_fixtures_h264"
        self.assertTrue(suite_dir.is_dir(), f"Suite log directory {suite_dir} missing")
        log_files = sorted(suite_dir.glob("run_*.log"))
        self.assertTrue(log_files, "No log files found")
        validate_file(log_files[-1])
        records = []
        with open(log_files[-1], "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    def summaries(self, records: list[dict]) -> list[dict]:
        return [r for r in records if r.get("step") == "summary"]

    def test_validator_passes_on_committed_fixtures(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        records = self.read_latest_log_records()
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1, "exactly one summary")
        summary = summaries[0]
        self.assertEqual(summary["verdict"], "pass")
        self.assertEqual(summary["failures"], [])
        self.assertEqual(summary["run_failures"], [])
        # All eight fixture steps ran and passed (ffprobe steps may skip).
        step_names = [r["step"] for r in records if r.get("step") in FIXTURE_STEPS]
        self.assertEqual(step_names, FIXTURE_STEPS)
        for name in FIXTURE_STEPS:
            record = next(r for r in records if r.get("step") == f"{name}_exit")
            self.assertEqual(record["verdict"], "pass", name)
        # The cargo step went through the stubbed fleet with the locked/offline pins.
        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("--locked", calls)
        self.assertIn("--offline", calls)

    def test_tampered_fixture_fails_closed(self) -> None:
        media_copy = self._copy_media_fixtures("tamper_h264")
        fixture = media_copy / "h264/clean.264"
        tampered = bytearray(fixture.read_bytes())
        tampered[10] ^= 0xFF
        fixture.write_bytes(bytes(tampered))
        proc = self.run_harness(
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)}
        )
        self.assertNotEqual(proc.returncode, 0, "tampered fixture must fail the run")
        records = self.read_latest_log_records()
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "fail")
        self.assertIn("clean_264_exit", summaries[0]["failures"])

    def test_non_object_and_corrupt_manifest_fail_closed_cleanly(self) -> None:
        for label, payload, expected_msg in (
            ("non_object", "[]\n", "expected object"),
            ("corrupt_json", "{not-json\n", "failed to parse manifest"),
            (
                "path_traversal",
                '{"schema":"fss.media_fixture.manifest.v1","fixtures":[{"name":"../rtp/clean.rtp"}]}\n',
                "unsafe fixture name",
            ),
            (
                "nul_byte",
                '{"schema":"fss.media_fixture.manifest.v1","fixtures":[{"name":"clean.264\\u0000"}]}\n',
                "unsafe fixture name",
            ),
            (
                "duplicate_name",
                '{"schema":"fss.media_fixture.manifest.v1","fixtures":[{"name":"clean.264"},{"name":"clean.264"}]}\n',
                "duplicate fixture name",
            ),
        ):
            media_copy = self._copy_media_fixtures(f"bad_manifest_{label}")
            (media_copy / "h264/fixture_manifest.json").write_text(payload, encoding="utf-8")
            proc = self.run_harness(
                args=["--only", "clean_264"],
                extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)},
            )
            self.assertNotEqual(proc.returncode, 0, f"{label} manifest must fail closed")
            records = self.read_latest_log_records()
            summaries = self.summaries(records)
            self.assertEqual(len(summaries), 1)
            self.assertEqual(summaries[0]["verdict"], "fail")
            combined_stderr = " ".join(r.get("stderr_excerpt", "") for r in records)
            self.assertIn(expected_msg, combined_stderr)
            self.assertNotIn("Traceback", combined_stderr)

        # Symlinked fixture and byte_len mismatch must both fail closed without traceback.
        sym_media = self._copy_media_fixtures("bad_manifest_symlink")
        outside = self.tmp_path / "outside_h264.264"
        clean_path = sym_media / "h264/clean.264"
        shutil.copy2(clean_path, outside)
        clean_path.unlink()
        clean_path.symlink_to(outside)
        proc_sym = self.run_harness(
            args=["--only", "clean_264"],
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(sym_media)},
        )
        self.assertNotEqual(proc_sym.returncode, 0, "symlinked fixture must fail closed")
        recs_sym = self.read_latest_log_records()
        self.assertEqual(self.summaries(recs_sym)[0]["verdict"], "fail")
        self.assertIn("absent or symlinked", " ".join(r.get("stderr_excerpt", "") for r in recs_sym))

        len_media = self._copy_media_fixtures("bad_manifest_bytelen")
        man_path = len_media / "h264/fixture_manifest.json"
        man = json.loads(man_path.read_text(encoding="utf-8"))
        man["fixtures"][0]["byte_len"] = man["fixtures"][0]["byte_len"] + 1
        man_path.write_text(json.dumps(man), encoding="utf-8")
        proc_len = self.run_harness(
            args=["--only", "clean_264"],
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(len_media)},
        )
        self.assertNotEqual(proc_len.returncode, 0, "byte_len mismatch must fail closed")
        recs_len = self.read_latest_log_records()
        self.assertEqual(self.summaries(recs_len)[0]["verdict"], "fail")
        self.assertIn("byte_len mismatch", " ".join(r.get("stderr_excerpt", "") for r in recs_len))

    def test_red_cargo_step_fails_closed(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "failverdict"})
        self.assertNotEqual(proc.returncode, 0)
        records = self.read_latest_log_records()
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "fail")
        self.assertTrue(any("media_fixture_h264_" in f for f in summaries[0]["failures"]))

    def test_partial_roster_fails_closed(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "partialroster", "FSS_EXPECTED_ROSTER": ""})
        self.assertNotEqual(proc.returncode, 0, "partial CAPLOG roster must fail closed")
        records = self.read_latest_log_records()
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "fail")
        self.assertIn(f"{H264_ROSTER[-1]}:missing_from_roster", summaries[0]["failures"])

    def test_missing_caplog_fails_closed(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "nocaplog"})
        self.assertNotEqual(proc.returncode, 0)
        records = self.read_latest_log_records()
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "fail")
        self.assertIn("no_caplog_emitted", summaries[0]["run_failures"])


if __name__ == "__main__":
    unittest.main()
