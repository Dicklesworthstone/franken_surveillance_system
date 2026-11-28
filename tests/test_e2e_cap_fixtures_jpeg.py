#!/usr/bin/env python3
"""Tests for scripts/e2e/cap_fixtures_jpeg.sh (fss-2h5zq.6) and cap_decode_jpeg.sh (fss-2h5zq.40).

Covers:
- Exactly one summary per run, validate_log.py compliance, and pass verdict across all 13 JPEG
  + 5 MJPEG committed fixtures.
- Lab oracle step runs when djpeg/ffmpeg is available and logs explicit e2e_skip (never pass)
  when absent.
- Fail-closed behavior on tampered JPEG fixture, tampered MJPEG fixture, red cargo step, and
  missing CAPLOG.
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
SCRIPT_FIXTURES = ROOT / "scripts/e2e/cap_fixtures_jpeg.sh"
SCRIPT_DECODE = ROOT / "scripts/e2e/cap_decode_jpeg.sh"
SCRATCH_BASE = ROOT / "target" / "test-e2e-cap-fixtures-jpeg"

sys.path.insert(0, str(ROOT / "scripts" / "e2e"))
from validate_log import validate_file  # noqa: E402


FIXTURES_ROSTER = (
    "caplog_jpeg_gray_16x16_flat",
    "caplog_jpeg_gray_16x16_gradient",
    "caplog_jpeg_gray_33x17_checkerboard",
    "caplog_jpeg_brown_luma_q100",
    "caplog_jpeg_brown_luma_qfix",
    "caplog_jpeg_rgb_16x16_flat_444",
    "caplog_jpeg_rgb_16x16_gradient_420",
    "caplog_jpeg_rgb_33x17_checkerboard_420",
    "caplog_jpeg_rgb_64x48_colorbars_420",
    "caplog_jpeg_rgb_64x48_colorbars_444",
    "caplog_jpeg_rgb_64x48_colorbars_422",
    "caplog_jpeg_rgb_64x48_restart_ri5",
    "caplog_jpeg_rgb_64x48_app_com_ffd9",
    "caplog_jpeg_manifest",
    "caplog_mjpeg_mjpeg_clean_3frames",
    "caplog_mjpeg_mjpeg_truncated_last",
    "caplog_mjpeg_mjpeg_garbage_between_frames",
    "caplog_mjpeg_mjpeg_zero_length",
    "caplog_mjpeg_mjpeg_dimension_change",
    "caplog_mjpeg_manifest",
)

DECODE_ROSTER = (
    "decode_gray_16x16_flat",
    "decode_gray_16x16_gradient",
    "decode_gray_33x17_checkerboard",
    "decode_brown_luma_q100",
    "decode_brown_luma_qfix",
    "decode_rgb_16x16_flat_444",
    "decode_rgb_16x16_gradient_420",
    "decode_rgb_33x17_checkerboard_420",
    "decode_rgb_64x48_colorbars_420",
    "decode_rgb_64x48_colorbars_444",
    "decode_rgb_64x48_colorbars_422",
    "decode_rgb_64x48_restart_ri5",
    "decode_rgb_64x48_app_com_ffd9",
    "decode_idct_basis_reference",
    "decode_rgb_33x17_luma",
    "decode_neg_invalid_header",
    "decode_neg_limits",
    "decode_neg_unsupported_processes",
    "decode_neg_truncation_128",
    "decode_neg_fuzz_10k",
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


class TestE2eCapFixturesAndDecodeJpeg(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        self.tmp_dir = tempfile.TemporaryDirectory(dir=SCRATCH_BASE, prefix="run-")
        self.tmp_path = Path(self.tmp_dir.name)
        self.bin_dir = self.tmp_path / "bin"
        self.bin_dir.mkdir()
        self.log_dir = self.tmp_path / "logs"
        self.log_dir.mkdir()
        self.calls_file = self.tmp_path / "stub_calls.txt"

        fixtures_pass = cap_lines(FIXTURES_ROSTER)
        fixtures_partial = cap_lines(FIXTURES_ROSTER[:-1])
        decode_pass = cap_lines(DECODE_ROSTER)
        decode_partial = cap_lines(DECODE_ROSTER[:-1])
        cap_fail = cap(
            {
                "step": "caplog_jpeg_brown_luma_q100",
                "verdict": "fail",
                "exit": 1,
                "duration_ms": 1,
                "expected": {"bytes_match": True},
                "observed": {"bytes_match": False},
            }
        )
        stub_rch = self.bin_dir / "rch"
        stub_rch.write_text(
            f"""#!/usr/bin/env bash
echo "$@" >> "{self.calls_file}"
case "${{STUB_MODE:-pass}}" in
  pass)
    if [[ "$*" == *"decode_jpeg_contract"* ]]; then
{decode_pass}
    else
{fixtures_pass}
    fi
    printf "test result: ok. 20 passed\\n"
    exit 0
    ;;
  partialroster)
    if [[ "$*" == *"decode_jpeg_contract"* ]]; then
{decode_partial}
    else
{fixtures_partial}
    fi
    printf "test result: ok. 19 passed\\n"
    exit 0
    ;;
  failverdict)
    echo CAPLOG {cap_fail}
    exit 0
    ;;
  nocaplog)
    printf "test result: ok. 15 passed\\n"
    exit 0
    ;;
esac
""",
            encoding="utf-8",
        )
        stub_rch.chmod(stub_rch.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def run_script(
        self,
        script: Path,
        args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        path_override: str | None = None,
    ) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PATH"] = path_override if path_override is not None else f"{self.bin_dir}:{env.get('PATH', '')}"
        env["FSS_E2E_LOG_DIR"] = str(self.log_dir)
        env["RCH_REQUIRE_REMOTE"] = "1"
        if extra_env:
            env.update(extra_env)
        cmd = ["bash", str(script)]
        if args:
            cmd.extend(args)
        return subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=180)

    def read_latest_log(self, suite_name: str) -> tuple[Path, list[dict]]:
        suite_dir = self.log_dir / suite_name
        self.assertTrue(suite_dir.is_dir(), f"Suite log directory {suite_dir} missing")
        log_files = sorted(suite_dir.glob("run_*.log"))
        self.assertTrue(log_files, "No log files found")
        log_path = log_files[-1]
        validate_file(log_path)
        records = []
        with open(log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return log_path, records

    def summaries(self, records: list[dict]) -> list[dict]:
        return [r for r in records if r.get("step") == "summary"]

    def test_committed_jpeg_and_mjpeg_fixtures_pass(self) -> None:
        proc = self.run_script(SCRIPT_FIXTURES, extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, records = self.read_latest_log("cap_fixtures_jpeg")
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1, "exactly one summary")
        summary = summaries[0]
        self.assertEqual(summary["verdict"], "pass")
        self.assertEqual(summary["failures"], [])
        self.assertEqual(summary["run_failures"], [])

        jpeg_exit = next(r for r in records if r.get("step") == "jpeg_manifest_verify_exit")
        mjpeg_exit = next(r for r in records if r.get("step") == "mjpeg_manifest_verify_exit")
        self.assertEqual(jpeg_exit["verdict"], "pass")
        self.assertEqual(mjpeg_exit["verdict"], "pass")

        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("--locked", calls)
        self.assertIn("--offline", calls)
        self.assertIn("media_fixture_jpeg_contract", calls)

    def test_missing_lab_oracle_logs_skip_never_pass(self) -> None:
        # Symlink all system utilities except djpeg/ffmpeg so lib.sh has full POSIX tooling
        # while the lab oracle is demonstrably absent from PATH.
        no_oracle_bin = self.tmp_path / "no_oracle_bin"
        no_oracle_bin.mkdir()
        os.symlink(self.bin_dir / "rch", no_oracle_bin / "rch")
        for directory in ("/usr/bin", "/bin"):
            if not os.path.isdir(directory):
                continue
            for entry in os.listdir(directory):
                if entry in ("djpeg", "ffmpeg", "rch"):
                    continue
                target = Path(no_oracle_bin) / entry
                if not target.exists():
                    src = os.path.join(directory, entry)
                    if os.path.isfile(src) and os.access(src, os.X_OK):
                        os.symlink(src, target)

        proc = self.run_script(
            SCRIPT_FIXTURES,
            extra_env={"STUB_MODE": "pass"},
            path_override=str(no_oracle_bin),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, records = self.read_latest_log("cap_fixtures_jpeg")
        oracle_recs = [r for r in records if r.get("step") == "lab_oracle_decode"]
        self.assertEqual(len(oracle_recs), 1)
        self.assertEqual(oracle_recs[0]["verdict"], "skip")

    def _copy_media_fixtures(self, name: str = "media_copy") -> Path:
        dst = self.tmp_path / name
        shutil.copytree(ROOT / "tests/fixtures/media/jpeg", dst / "jpeg")
        shutil.copytree(ROOT / "tests/fixtures/media/mjpeg", dst / "mjpeg")
        return dst

    def test_tampered_jpeg_fixture_fails_closed(self) -> None:
        media_copy = self._copy_media_fixtures()
        fixture = media_copy / "jpeg/brown_luma_q100.jpg"
        tampered = bytearray(fixture.read_bytes())
        tampered[20] ^= 0xFF
        fixture.write_bytes(bytes(tampered))
        proc = self.run_script(
            SCRIPT_FIXTURES,
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)},
        )
        self.assertNotEqual(proc.returncode, 0, "tampered JPEG must fail closed")
        _, records = self.read_latest_log("cap_fixtures_jpeg")
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "fail")
        self.assertIn("jpeg_manifest_verify_exit", summaries[0]["failures"])

    def test_tampered_mjpeg_fixture_fails_closed(self) -> None:
        media_copy = self._copy_media_fixtures()
        fixture = media_copy / "mjpeg/mjpeg_clean_3frames.mjpeg"
        tampered = bytearray(fixture.read_bytes())
        tampered[40] ^= 0xFF
        fixture.write_bytes(bytes(tampered))
        proc = self.run_script(
            SCRIPT_FIXTURES,
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)},
        )
        self.assertNotEqual(proc.returncode, 0, "tampered MJPEG must fail closed")
        _, records = self.read_latest_log("cap_fixtures_jpeg")
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "fail")
        self.assertIn("mjpeg_manifest_verify_exit", summaries[0]["failures"])

    def test_red_cargo_and_missing_caplog_fail_closed_for_both_scripts(self) -> None:
        for script, suite in ((SCRIPT_FIXTURES, "cap_fixtures_jpeg"), (SCRIPT_DECODE, "cap_decode_jpeg")):
            proc_fail = self.run_script(script, extra_env={"STUB_MODE": "failverdict"})
            self.assertNotEqual(proc_fail.returncode, 0, f"{suite} failverdict must fail")
            _, recs_fail = self.read_latest_log(suite)
            s_fail = self.summaries(recs_fail)
            self.assertEqual(len(s_fail), 1)
            self.assertEqual(s_fail[0]["verdict"], "fail")

            proc_no = self.run_script(script, extra_env={"STUB_MODE": "nocaplog"})
            self.assertNotEqual(proc_no.returncode, 0, f"{suite} nocaplog must fail")
            _, recs_no = self.read_latest_log(suite)
            s_no = self.summaries(recs_no)
            self.assertEqual(len(s_no), 1)
            self.assertEqual(s_no[0]["verdict"], "fail")
            self.assertIn("no_caplog_emitted", s_no[0]["run_failures"])

            proc_partial = self.run_script(script, extra_env={"STUB_MODE": "partialroster", "FSS_EXPECTED_ROSTER": ""})
            self.assertNotEqual(proc_partial.returncode, 0, f"{suite} partial roster must fail closed")
            _, recs_partial = self.read_latest_log(suite)
            s_partial = self.summaries(recs_partial)
            self.assertEqual(len(s_partial), 1)
            self.assertEqual(s_partial[0]["verdict"], "fail")
            expected_missing = (
                f"{FIXTURES_ROSTER[-1]}:missing_from_roster"
                if suite == "cap_fixtures_jpeg"
                else f"{DECODE_ROSTER[-1]}:missing_from_roster"
            )
            self.assertIn(expected_missing, s_partial[0]["failures"])

    def test_djpeg_oracle_pass_and_low_psnr_fail_closed(self) -> None:
        stub_djpeg = self.bin_dir / "djpeg"
        brown_path = ROOT / "crates/fss-twin/tests/fixtures/brown_luma_96x96.gray"
        manifest_path = ROOT / "tests/fixtures/media/jpeg/fixture_manifest.json"
        stub_djpeg.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
name = os.path.basename(sys.argv[-1])
man = json.load(open({str(manifest_path)!r}, "r", encoding="utf-8"))
entry = next(e for e in man["fixtures"] if e["name"] == name)
w, h, ch = int(entry["width"]), int(entry["height"]), int(entry["channels"])
magic = b"P5" if ch == 1 else b"P6"
header = f"{{magic.decode()}}\\n{{w}} {{h}}\\n255\\n".encode("ascii")
if name in ("brown_luma_q100.jpg", "brown_luma_qfix.jpg"):
    if os.environ.get("DJPEG_BAD_PSNR") == "1":
        pixels = bytes(w * h)
    else:
        pixels = open({str(brown_path)!r}, "rb").read()
else:
    pixels = bytes([128] * (w * h * ch))
sys.stdout.buffer.write(header + pixels)
""",
            encoding="utf-8",
        )
        stub_djpeg.chmod(stub_djpeg.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        proc_ok = self.run_script(SCRIPT_FIXTURES, extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        _, recs_ok = self.read_latest_log("cap_fixtures_jpeg")
        oracle_rec = next(r for r in recs_ok if r.get("step") == "lab_oracle_decode")
        self.assertIn('"oracle": "djpeg"', oracle_rec.get("stdout_excerpt", ""))
        self.assertEqual(self.summaries(recs_ok)[0]["verdict"], "pass")

        proc_bad = self.run_script(
            SCRIPT_FIXTURES,
            extra_env={"STUB_MODE": "pass", "DJPEG_BAD_PSNR": "1"},
        )
        self.assertNotEqual(proc_bad.returncode, 0, "low PSNR from djpeg must fail closed")
        _, recs_bad = self.read_latest_log("cap_fixtures_jpeg")
        s_bad = self.summaries(recs_bad)[0]
        self.assertEqual(s_bad["verdict"], "fail")
        self.assertIn("lab_oracle_decode_exit", s_bad["failures"])

    def test_cap_decode_jpeg_pass_and_djpeg_skip_or_oracle(self) -> None:
        # Without djpeg in PATH: logs explicit skip for lab_oracle_djpeg (never pass).
        no_djpeg_bin = self.tmp_path / "no_djpeg_bin"
        no_djpeg_bin.mkdir()
        os.symlink(self.bin_dir / "rch", no_djpeg_bin / "rch")
        for directory in ("/usr/bin", "/bin"):
            if not os.path.isdir(directory):
                continue
            for entry in os.listdir(directory):
                if entry in ("djpeg", "rch"):
                    continue
                target = Path(no_djpeg_bin) / entry
                if not target.exists():
                    src = os.path.join(directory, entry)
                    if os.path.isfile(src) and os.access(src, os.X_OK):
                        os.symlink(src, target)

        proc = self.run_script(
            SCRIPT_DECODE,
            extra_env={"STUB_MODE": "pass"},
            path_override=str(no_djpeg_bin),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, records = self.read_latest_log("cap_decode_jpeg")
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "pass")
        oracle_recs = [r for r in records if r.get("step") == "lab_oracle_djpeg"]
        self.assertEqual(len(oracle_recs), 1)
        self.assertEqual(oracle_recs[0]["verdict"], "skip")
        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("decode_jpeg_contract", calls)

        # With stub djpeg in PATH: lab_oracle_djpeg passes on clean fixtures and fails closed on low PSNR.
        stub_djpeg = self.bin_dir / "djpeg"
        brown_path = ROOT / "crates/fss-twin/tests/fixtures/brown_luma_96x96.gray"
        manifest_path = ROOT / "tests/fixtures/media/jpeg/fixture_manifest.json"
        stub_djpeg.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
name = os.path.basename(sys.argv[-1])
man = json.load(open({str(manifest_path)!r}, "r", encoding="utf-8"))
entry = next(e for e in man["fixtures"] if e["name"] == name)
w, h, ch = int(entry["width"]), int(entry["height"]), int(entry["channels"])
magic = b"P5" if ch == 1 else b"P6"
if name in ("brown_luma_q100.jpg", "brown_luma_qfix.jpg"):
    if os.environ.get("DJPEG_BAD_PSNR") == "1":
        pixels = bytes(w * h)
    else:
        pixels = open({str(brown_path)!r}, "rb").read()
else:
    pixels = bytes([64] * (w * h * ch))
sys.stdout.buffer.write(f"{{magic.decode()}}\\n{{w}} {{h}}\\n255\\n".encode("ascii") + pixels)
""",
            encoding="utf-8",
        )
        stub_djpeg.chmod(stub_djpeg.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        proc_ok = self.run_script(SCRIPT_DECODE, extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        _, recs_ok = self.read_latest_log("cap_decode_jpeg")
        oracle_ok = next(r for r in recs_ok if r.get("step") == "lab_oracle_djpeg_exit")
        self.assertEqual(oracle_ok["verdict"], "pass")

        proc_bad_psnr = self.run_script(
            SCRIPT_DECODE,
            extra_env={"STUB_MODE": "pass", "DJPEG_BAD_PSNR": "1"},
        )
        self.assertNotEqual(proc_bad_psnr.returncode, 0, "low PSNR in cap_decode_jpeg djpeg must fail closed")
        _, recs_bad_psnr = self.read_latest_log("cap_decode_jpeg")
        self.assertEqual(self.summaries(recs_bad_psnr)[0]["verdict"], "fail")

        # Tampered manifest psnr_threshold=false must fail closed in cap_fixtures_jpeg --only lab_oracle_decode.
        media_copy = self._copy_media_fixtures()
        man_copy = media_copy / "jpeg/fixture_manifest.json"
        man_obj = json.loads(man_copy.read_text(encoding="utf-8"))
        for entry in man_obj["fixtures"]:
            if entry["name"] == "brown_luma_q100.jpg":
                entry["psnr_threshold"] = False
        man_copy.write_text(json.dumps(man_obj), encoding="utf-8")
        proc_bool = self.run_script(
            SCRIPT_FIXTURES,
            args=["--only", "lab_oracle_decode"],
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)},
        )
        self.assertNotEqual(proc_bool.returncode, 0, "bool psnr_threshold must fail closed")
        _, recs_bool = self.read_latest_log("cap_fixtures_jpeg")
        self.assertEqual(self.summaries(recs_bool)[0]["verdict"], "fail")

        # Missing manifest must fail closed cleanly with explicit error (no unhandled traceback).
        empty_media = self.tmp_path / "empty_media"
        (empty_media / "jpeg").mkdir(parents=True)
        (empty_media / "mjpeg").mkdir(parents=True)
        for script_path, suite_name in (
            (SCRIPT_FIXTURES, "cap_fixtures_jpeg"),
            (SCRIPT_DECODE, "cap_decode_jpeg"),
        ):
            proc_miss = self.run_script(
                script_path,
                extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(empty_media)},
            )
            self.assertNotEqual(proc_miss.returncode, 0, f"missing manifest must fail closed in {suite_name}")
            _, recs_miss = self.read_latest_log(suite_name)
            self.assertEqual(self.summaries(recs_miss)[0]["verdict"], "fail")
            combined_stderr = " ".join(r.get("stderr_excerpt", "") for r in recs_miss)
            self.assertIn("missing JPEG fixture manifest", combined_stderr)
            self.assertNotIn("Traceback", combined_stderr)

        # Non-object and syntactically corrupt manifests must fail closed cleanly (no traceback).
        for label, payload, expected_msg in (
            ("non_object", "[]\n", "expected object"),
            ("corrupt_json", "{not-json\n", "invalid JPEG fixture manifest"),
        ):
            bad_media = self._copy_media_fixtures(f"bad_media_{label}")
            (bad_media / "jpeg/fixture_manifest.json").write_text(payload, encoding="utf-8")
            for script_path, suite_name in (
                (SCRIPT_FIXTURES, "cap_fixtures_jpeg"),
                (SCRIPT_DECODE, "cap_decode_jpeg"),
            ):
                proc_bad = self.run_script(
                    script_path,
                    extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(bad_media)},
                )
                self.assertNotEqual(
                    proc_bad.returncode, 0, f"{label} manifest must fail closed in {suite_name}"
                )
                _, recs_bad = self.read_latest_log(suite_name)
                self.assertEqual(self.summaries(recs_bad)[0]["verdict"], "fail")
                combined_stderr = " ".join(r.get("stderr_excerpt", "") for r in recs_bad)
                self.assertIn(expected_msg, combined_stderr)
                self.assertNotIn("Traceback", combined_stderr)

        # Symlinked JPEG fixture and NUL-byte fixture name must fail closed cleanly in both scripts.
        sym_media = self._copy_media_fixtures("bad_media_symlink")
        outside = self.tmp_path / "outside_jpeg.jpg"
        target_jpg = sym_media / "jpeg/brown_luma_q100.jpg"
        shutil.copy2(target_jpg, outside)
        target_jpg.unlink()
        target_jpg.symlink_to(outside)
        for script_path, suite_name in (
            (SCRIPT_FIXTURES, "cap_fixtures_jpeg"),
            (SCRIPT_DECODE, "cap_decode_jpeg"),
        ):
            proc_sym = self.run_script(
                script_path,
                extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(sym_media)},
            )
            self.assertNotEqual(proc_sym.returncode, 0, f"symlinked JPEG must fail closed in {suite_name}")
            _, recs_sym = self.read_latest_log(suite_name)
            self.assertEqual(self.summaries(recs_sym)[0]["verdict"], "fail")
            self.assertIn("missing or symlinked", " ".join(r.get("stderr_excerpt", "") for r in recs_sym))

        nul_media = self._copy_media_fixtures("bad_media_nul")
        man_path = nul_media / "jpeg/fixture_manifest.json"
        man_obj = json.loads(man_path.read_text(encoding="utf-8"))
        man_obj["fixtures"][0]["name"] = "gray_16x16_flat.jpg\x00"
        man_path.write_text(json.dumps(man_obj), encoding="utf-8")
        proc_nul = self.run_script(
            SCRIPT_FIXTURES,
            args=["--only", "jpeg_manifest_verify"],
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(nul_media)},
        )
        self.assertNotEqual(proc_nul.returncode, 0, "NUL-byte fixture name must fail closed")
        _, recs_nul = self.read_latest_log("cap_fixtures_jpeg")
        self.assertEqual(self.summaries(recs_nul)[0]["verdict"], "fail")
        combined_nul = " ".join(r.get("stderr_excerpt", "") for r in recs_nul)
        self.assertIn("invalid or duplicate JPEG fixture name", combined_nul)
        self.assertNotIn("Traceback", combined_nul)


if __name__ == "__main__":
    unittest.main()
