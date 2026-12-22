#!/usr/bin/env python3
"""tests/test_capacity_check.py — contract suite for the qualification host
capacity/quarantine preflight (FSS-186, bead fss-x4a.26.6).

The typed state machine is pinned: sufficient / insufficient / unavailable /
error, with stable exit codes (0/1/2/3), one JSON object of evidence, and no
silent upgrade of an unproven capacity claim.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import capacity_check  # noqa: E402


def _run_cli(args: list[str]) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "capacity_check.py"), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return proc.returncode, json.loads(proc.stdout)


class _Completed:
    def __init__(self, returncode: int, stdout: str):
        self.returncode = returncode
        self.stdout = stdout


class TestTypedStates(unittest.TestCase):
    def test_sufficient(self):
        report = {"container_available_bytes": 40 * 1024**3}
        with mock.patch("shutil.which", return_value="/usr/local/bin/sb h".replace(" ", "")), mock.patch(
            "subprocess.run",
            return_value=_Completed(0, json.dumps(report)),
        ):
            result = capacity_check.probe_sbh(10 * 1024**3)
        self.assertEqual(result["state"], "sufficient")
        self.assertEqual(result["availableBytes"], 40 * 1024**3)

    def test_insufficient(self):
        report = {"container_available_bytes": 1024**3}
        with mock.patch("shutil.which", return_value="/bin/sbh"), mock.patch(
            "subprocess.run", return_value=_Completed(1, json.dumps(report))
        ):
            result = capacity_check.probe_sbh(20 * 1024**3)
        self.assertEqual(result["state"], "insufficient")
        self.assertIn("reclaim", result["evidence"])

    def test_missing_sbh_is_unavailable_not_silent(self):
        with mock.patch("shutil.which", return_value=None):
            result = capacity_check.probe_sbh(1024)
        self.assertEqual(result["state"], "unavailable")
        self.assertIn("unproven", result["evidence"])

    def test_success_without_usable_evidence_cannot_admit_a_build(self):
        for raw in ("banner", "{}", '{"free_bytes":-1}', '{"free_bytes":true}',
                    '{"free_bytes":4096,"free_pct":"unknown"}',
                    '{"free_bytes":4096,"exit_code":1}',
                    '{"free_bytes":4096,"exit_code":false}',
                    '{"free_bytes":4096,"command":"other"}',
                    '{"free_bytes":4096}\n{"free_bytes":8192}',
                    '{"free_bytes":4096}\n{broken',
                    '{"free_bytes":4096,"path":"/different"}'):
            with self.subTest(raw=raw), mock.patch("shutil.which", return_value="/bin/sbh"), mock.patch(
                "subprocess.run", return_value=_Completed(0, raw)
            ):
                result = capacity_check.probe_sbh(1024, "/selected")
                self.assertEqual(result["state"], "error")

    def test_reported_pressure_or_low_bytes_cannot_become_sufficient(self):
        for raw in ('{"free_bytes":1}', '{"free_bytes":4096,"free_pct":12,"threshold_pct":14}'):
            with self.subTest(raw=raw), mock.patch("shutil.which", return_value="/bin/sbh"), mock.patch(
                "subprocess.run", return_value=_Completed(0, raw)
            ):
                self.assertEqual(capacity_check.probe_sbh(1024)["state"], "insufficient")

    def test_qualification_preserves_disk_refusal(self):
        with mock.patch("shutil.which", return_value="/bin/sbh"), mock.patch(
            "subprocess.run", return_value=_Completed(1, '{"free_bytes":1}')
        ), mock.patch.object(sys, "argv", ["capacity_check.py", "--qualification", "1024", "/selected"]), mock.patch(
            "builtins.print"
        ) as printed:
            self.assertEqual(capacity_check.main(), 1)
            self.assertEqual(json.loads(printed.call_args.args[0])["state"], "insufficient")

    def test_probe_failure_is_error(self):
        with mock.patch("shutil.which", return_value="/bin/sbh"), mock.patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired("sbh", 30)
        ):
            result = capacity_check.probe_sbh(1024)
        self.assertEqual(result["state"], "error")

    def test_path_is_not_rewritten_to_a_different_directory(self):
        with mock.patch("shutil.which", return_value="/bin/sbh"), mock.patch(
            "subprocess.run", return_value=_Completed(0, '{"free_bytes":4096}')
        ) as invoked:
            result = capacity_check.probe_sbh(1024, "/tmp/work space ")
        self.assertEqual(invoked.call_args.args[0][-1], "/tmp/work space ")
        self.assertEqual(result["path"], "/tmp/work space ")


class TestCliContract(unittest.TestCase):
    def test_cli_emits_one_json_object_with_stable_exit(self):
        rc, payload = _run_cli(["1073741824"])
        self.assertIn(rc, (0, 1, 2, 3))
        self.assertEqual(payload["schema"], "fss.capacity_check.v1")
        self.assertEqual(payload["needBytes"], 1073741824)
        self.assertIn(payload["state"], ("sufficient", "insufficient", "unavailable", "error"))

    def test_cli_default_need(self):
        rc, payload = _run_cli([])
        self.assertIn(rc, (0, 1, 2, 3))
        self.assertEqual(payload["needBytes"], 10 * 1024**3)

    def test_qualification_only_accepts_the_typed_unavailable_state(self):
        # sys.executable is absolute. No sbh is present on this PATH.
        with mock.patch.dict(os.environ, {"PATH": ""}):
            for mode, expected in (([], 2), (["--qualification"], 0)):
                rc, payload = _run_cli([*mode, "4096", "/tmp/target path"])
                self.assertEqual(rc, expected)
                self.assertEqual(payload["state"], "unavailable")
                self.assertEqual(payload["path"], "/tmp/target path")
                self.assertIn("unproven", payload["evidence"])
            rc, payload = _run_cli(["--qualification", "0", "/tmp/target path"])
            self.assertEqual((rc, payload["state"]), (3, "error"))

    def test_cli_rejects_invalid_and_nonpositive_need_as_typed_error(self):
        for bad in ("0", "-5", "not-a-number"):
            with self.subTest(bad=bad):
                rc, payload = _run_cli([bad])
                self.assertEqual(rc, 3)
                self.assertEqual(payload["schema"], "fss.capacity_check.v1")
                self.assertEqual(payload["state"], "error")
                self.assertIn("positive integer", payload["evidence"])


class TestQualifyWiring(unittest.TestCase):
    """The lane must actually run the preflight (not merely exist)."""

    def test_qualify_sh_runs_capacity_preflight(self):
        qualify = (REPO / "scripts" / "qualify.sh").read_text(encoding="utf-8")
        self.assertIn("capacity_check.py", qualify, "qualify.sh must run the capacity preflight")
        self.assertIn("capacity-preflight", qualify, "the step must be a named lane record")

    def test_cargo_must_confirm_final_and_intermediate_output_paths(self):
        with tempfile.TemporaryDirectory(prefix="fss target ") as td:
            base = Path(td).resolve()
            other = str(base / "unchecked")
            for target, build, ok in (
                (str(base), str(base), True),
                (other, str(base), False),
                (str(base), other, False),
            ):
                with self.subTest(target=target, build=build), mock.patch.dict(os.environ, {
                    "CARGO_TARGET_DIR": target, "CARGO_BUILD_BUILD_DIR": build,
                }):
                    rc, result = _run_cli(["--verify-cargo", str(base)])
                    self.assertEqual(rc, 0 if ok else 3, result)
                    self.assertEqual(result["target_directory"], target)
                    self.assertEqual(result["build_directory"], build)
                    self.assertEqual(result["checked_path"], str(base))


if __name__ == "__main__":
    unittest.main()
