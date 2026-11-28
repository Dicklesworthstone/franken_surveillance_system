#!/usr/bin/env python3
"""Tests for scripts/e2e/cap_fixtures_rtsp.sh (fss-2h5zq.8) with stubbed rch.

Covers:
- Committed 8 RTSP transcripts pass manifest SHA-256, byte_len, record_count,
  zero Authorization header, zero IPv4, and zero IPv6 checks with validate_log.py compliance.
- Fail-closed behavior on tampered transcript bytes, injected Authorization header,
  injected IPv4 literal, injected IPv6 literal (bare and bracketed), corrupt/duplicate/non-object
  manifest JSON (zero Python traceback), fail verdict, partial CAPLOG roster, and missing CAPLOG.
"""
from __future__ import annotations

import hashlib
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
SCRIPT = ROOT / "scripts/e2e/cap_fixtures_rtsp.sh"
SCRATCH_BASE = ROOT / "target" / "test-e2e-cap-fixtures-rtsp"

sys.path.insert(0, str(ROOT / "scripts" / "e2e"))
from validate_log import validate_file  # noqa: E402

RTSP_VARIANTS = (
    "clean",
    "auth_required",
    "interleave_split",
    "bad_content_length",
    "session_timeout_header",
    "rtcp_rsize",
    "sr_absent",
    "get_parameter_keepalive",
)

RTSP_ROSTER = (
    *(f"rtsp_regen_{v}" for v in RTSP_VARIANTS),
    *(f"rtsp_framing_{v}" for v in RTSP_VARIANTS),
    *(f"rtsp_security_{v}" for v in RTSP_VARIANTS),
    "rtsp_security_manifest",
    *(f"rtsp_sdp_{v}" for v in RTSP_VARIANTS if v != "auth_required"),
    *(f"rtsp_media_rtcp_{v}" for v in RTSP_VARIANTS),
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


def build_transcript(records: list[tuple[int, int, bytes]]) -> bytes:
    out = bytearray(b"#!fss-rtsp-transcript v1\n")
    for direction, offset_ms, payload in records:
        out.append(direction)
        out.extend(offset_ms.to_bytes(4, "big"))
        out.extend(len(payload).to_bytes(4, "big"))
        out.extend(payload)
    return bytes(out)


class TestE2eCapFixturesRtsp(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        self.tmp_dir = tempfile.TemporaryDirectory(dir=SCRATCH_BASE, prefix="run-")
        self.tmp_path = Path(self.tmp_dir.name)
        self.bin_dir = self.tmp_path / "bin"
        self.bin_dir.mkdir()
        self.log_dir = self.tmp_path / "logs"
        self.log_dir.mkdir()
        self.calls_file = self.tmp_path / "stub_calls.txt"

        full_pass = cap_lines(RTSP_ROSTER)
        partial_pass = cap_lines(RTSP_ROSTER[:-1])
        cap_fail = cap(
            {
                "step": "rtsp_regen_clean",
                "verdict": "fail",
                "exit": 1,
                "duration_ms": 1,
                "expected": {"ok": True},
                "observed": {"ok": False},
            }
        )
        stub_rch = self.bin_dir / "rch"
        stub_rch.write_text(
            f"""#!/usr/bin/env bash
echo "$@" >> "{self.calls_file}"
case "${{STUB_MODE:-pass}}" in
  pass)
{full_pass}
    printf "test result: ok. 5 passed\\n"
    exit 0
    ;;
  partialroster)
{partial_pass}
    printf "test result: ok. 5 passed\\n"
    exit 0
    ;;
  failverdict)
    echo CAPLOG {cap_fail}
    exit 0
    ;;
  nocaplog)
    printf "test result: ok. 5 passed\\n"
    exit 0
    ;;
esac
""",
            encoding="utf-8",
        )
        stub_rch.chmod(stub_rch.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _copy_media_fixtures(self, name: str) -> Path:
        dst = self.tmp_path / name
        shutil.copytree(ROOT / "tests/fixtures/media/rtsp", dst / "rtsp")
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
        cmd = ["bash", str(SCRIPT), *(args or [])]
        return subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=180)

    def read_latest_log_records(self) -> list[dict]:
        suite_dir = self.log_dir / "cap_fixtures_rtsp"
        self.assertTrue(suite_dir.is_dir(), f"Suite log directory {suite_dir} missing")
        log_files = sorted(suite_dir.glob("run_*.log"))
        self.assertTrue(log_files, "No log files found")
        validate_file(log_files[-1])
        return [
            json.loads(line)
            for line in log_files[-1].read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def summaries(self, records: list[dict]) -> list[dict]:
        return [r for r in records if r.get("step") == "summary"]

    def test_committed_rtsp_fixtures_pass(self) -> None:
        proc = self.run_harness(extra_env={"STUB_MODE": "pass"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        records = self.read_latest_log_records()
        summaries = self.summaries(records)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["verdict"], "pass")
        self.assertEqual(summaries[0]["failures"], [])
        self.assertEqual(summaries[0]["run_failures"], [])

        for variant in RTSP_VARIANTS:
            rec = next(r for r in records if r.get("step") == f"fixture_{variant}")
            self.assertIn('"ipv6_literals": 0', rec.get("stdout_excerpt", ""))
            exit_rec = next(r for r in records if r.get("step") == f"fixture_{variant}_exit")
            self.assertEqual(exit_rec["verdict"], "pass")

        calls = self.calls_file.read_text(encoding="utf-8")
        self.assertIn("--locked", calls)
        self.assertIn("--offline", calls)
        self.assertIn("media_fixture_rtsp_contract", calls)

    def test_tampered_transcript_fails_closed(self) -> None:
        media_copy = self._copy_media_fixtures("tamper_rtsp")
        target = media_copy / "rtsp/clean.transcript"
        buf = bytearray(target.read_bytes())
        buf[-1] ^= 0xFF
        target.write_bytes(bytes(buf))
        proc = self.run_harness(
            args=["--only", "fixture_clean"],
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)},
        )
        self.assertNotEqual(proc.returncode, 0)
        records = self.read_latest_log_records()
        self.assertEqual(self.summaries(records)[0]["verdict"], "fail")
        self.assertIn("fixture_clean_exit", self.summaries(records)[0]["failures"])

    def test_auth_ipv4_and_ipv6_guards_fail_closed(self) -> None:
        cases = [
            (
                "auth_header",
                b"DESCRIBE rtsp://fixture.invalid/s RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n",
                "forbidden credential header found",
            ),
            (
                "ipv4_literal",
                b"DESCRIBE rtsp://192.168.1.10/s RTSP/1.0\r\nCSeq: 1\r\n\r\n",
                "IPv4 literal found",
            ),
            (
                "ipv6_bare",
                b"c=IN IP6 2001:db8::1\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv6_bracketed",
                b"DESCRIBE rtsp://[::1]:8554/s RTSP/1.0\r\nCSeq: 1\r\n\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv6_trailing_dot",
                b"c=IN IP6 2001:db8::1.\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv6_key_triple_colon",
                b"a=host:::1\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv4_trailing_dot",
                b"Server: connected to 192.168.1.10.\r\n",
                "IPv4 literal found",
            ),
            (
                "ipv4_leading_dot",
                b"Server: ..192.168.1.10\r\n",
                "IPv4 literal found",
            ),
            (
                "ipv6_multi_colon_prefix",
                b"a=sdp:host:2001:db8::1\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv6_trailing_colon",
                b"Host: 2001:db8::1:\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv6_eight_group_port",
                b"a=addr:2001:db8:0:0:0:0:0:1:554\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv6_eight_group_port_trailing_colon",
                b"a=addr:2001:db8:0:0:0:0:0:1:554:\r\n",
                "IPv6 literal found",
            ),
            (
                "ipv4_mixed_binary_record",
                b"\xff\xfe\x80\x60DESCRIBE rtsp://192.168.1.10/s RTSP/1.0\r\nCSeq: 1\r\n\r\n",
                "IPv4 literal found",
            ),
            (
                "ipv6_mixed_binary_record",
                b"\xff\xfe\x80\x60c=IN IP6 2001:db8::1\r\n",
                "IPv6 literal found",
            ),
        ]
        for label, payload, expected_err in cases:
            media_copy = self._copy_media_fixtures(f"guard_{label}")
            data = build_transcript([(0, 0, payload)])
            target = media_copy / "rtsp/auth_required.transcript"
            target.write_bytes(data)
            man_path = media_copy / "rtsp/fixture_manifest.json"
            man = json.loads(man_path.read_text(encoding="utf-8"))
            for entry in man["fixtures"]:
                if entry["name"] == "auth_required.transcript":
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                    entry["byte_len"] = len(data)
                    entry["record_count"] = 1
            man_path.write_text(json.dumps(man), encoding="utf-8")

            proc = self.run_harness(
                args=["--only", "fixture_auth_required"],
                extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)},
            )
            self.assertNotEqual(proc.returncode, 0, f"{label} must fail closed")
            records = self.read_latest_log_records()
            self.assertEqual(self.summaries(records)[0]["verdict"], "fail")
            combined_stderr = " ".join(r.get("stderr_excerpt", "") for r in records)
            self.assertIn(expected_err, combined_stderr)
            self.assertNotIn("Traceback", combined_stderr)

        # Benign Rust `::` module paths and 5-segment dotted OIDs must not false-positive.
        benign_media = self._copy_media_fixtures("guard_benign")
        benign_payload = b"User-Agent: fss_reference::media::rtsp OID/1.2.3.4.5 Date: 00:00:00\r\n"
        benign_data = build_transcript([(0, 0, benign_payload)])
        (benign_media / "rtsp/auth_required.transcript").write_bytes(benign_data)
        man_path = benign_media / "rtsp/fixture_manifest.json"
        man = json.loads(man_path.read_text(encoding="utf-8"))
        for entry in man["fixtures"]:
            if entry["name"] == "auth_required.transcript":
                entry["sha256"] = hashlib.sha256(benign_data).hexdigest()
                entry["byte_len"] = len(benign_data)
                entry["record_count"] = 1
        man_path.write_text(json.dumps(man), encoding="utf-8")
        proc_ok = self.run_harness(
            args=["--only", "fixture_auth_required"],
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(benign_media)},
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

    def test_malformed_manifests_fail_closed_without_traceback(self) -> None:
        for label, payload, expected_msg in (
            ("non_object", "[]\n", "expected object"),
            ("corrupt_json", "{not-json\n", "invalid RTSP fixture manifest"),
            ("duplicate_key", '{"schema":"fss.media_fixture.manifest.v1","schema":"x"}\n', "duplicate manifest key"),
            (
                "path_traversal",
                '{"schema":"fss.media_fixture.manifest.v1","fixtures":[{"name":"../h264/clean.264"}]}\n',
                "unsafe fixture name",
            ),
            (
                "nul_byte",
                '{"schema":"fss.media_fixture.manifest.v1","fixtures":[{"name":"clean.transcript\\u0000"}]}\n',
                "unsafe fixture name",
            ),
            (
                "duplicate_name",
                '{"schema":"fss.media_fixture.manifest.v1","fixtures":[{"name":"clean.transcript"},{"name":"clean.transcript"}]}\n',
                "duplicate fixture name",
            ),
        ):
            media_copy = self._copy_media_fixtures(f"manifest_{label}")
            (media_copy / "rtsp/fixture_manifest.json").write_text(payload, encoding="utf-8")
            proc = self.run_harness(
                args=["--only", "fixture_clean"],
                extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(media_copy)},
            )
            self.assertNotEqual(proc.returncode, 0, f"{label} must fail closed")
            records = self.read_latest_log_records()
            self.assertEqual(self.summaries(records)[0]["verdict"], "fail")
            combined_stderr = " ".join(r.get("stderr_excerpt", "") for r in records)
            self.assertIn(expected_msg, combined_stderr)
            self.assertNotIn("Traceback", combined_stderr)

        # Symlinked fixture file must fail closed without following links outside the fixture dir.
        sym_media = self._copy_media_fixtures("manifest_symlink_fixture")
        outside = self.tmp_path / "outside_rtsp.transcript"
        clean_path = sym_media / "rtsp/clean.transcript"
        shutil.copy2(clean_path, outside)
        clean_path.unlink()
        clean_path.symlink_to(outside)
        proc_sym = self.run_harness(
            args=["--only", "fixture_clean"],
            extra_env={"STUB_MODE": "pass", "FSS_E2E_FIXTURE_MEDIA_DIR": str(sym_media)},
        )
        self.assertNotEqual(proc_sym.returncode, 0, "symlinked fixture must fail closed")
        recs_sym = self.read_latest_log_records()
        self.assertEqual(self.summaries(recs_sym)[0]["verdict"], "fail")
        self.assertIn("absent or symlinked", " ".join(r.get("stderr_excerpt", "") for r in recs_sym))

    def test_red_cargo_partial_roster_and_nocaplog_fail_closed(self) -> None:
        proc_fail = self.run_harness(extra_env={"STUB_MODE": "failverdict"})
        self.assertNotEqual(proc_fail.returncode, 0)
        recs_fail = self.read_latest_log_records()
        self.assertEqual(self.summaries(recs_fail)[0]["verdict"], "fail")

        proc_no = self.run_harness(extra_env={"STUB_MODE": "nocaplog"})
        self.assertNotEqual(proc_no.returncode, 0)
        recs_no = self.read_latest_log_records()
        self.assertIn("no_caplog_emitted", self.summaries(recs_no)[0]["run_failures"])

        proc_partial = self.run_harness(extra_env={"STUB_MODE": "partialroster", "FSS_EXPECTED_ROSTER": ""})
        self.assertNotEqual(proc_partial.returncode, 0)
        recs_partial = self.read_latest_log_records()
        self.assertEqual(self.summaries(recs_partial)[0]["verdict"], "fail")
        self.assertIn(f"{RTSP_ROSTER[-1]}:missing_from_roster", self.summaries(recs_partial)[0]["failures"])


if __name__ == "__main__":
    unittest.main()
