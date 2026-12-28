#!/usr/bin/env python3
"""Unit and regression tests for scripts/e2e/supervised_child.py."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SUPERVISED_CHILD = REPO_ROOT / "scripts" / "e2e" / "supervised_child.py"
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import rust_qual_exec as runner  # noqa: E402


class SupervisedChildTests(unittest.TestCase):
    def test_invalid_deadline_values_fail_closed(self) -> None:
        for bad in ("nan", "inf", "-inf", "-1", "bogus"):
            with self.subTest(deadline=bad):
                env = dict(os.environ, FSS_E2E_DEADLINE_S=bad)
                proc = subprocess.run(
                    [sys.executable, str(SUPERVISED_CHILD), "true"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("invalid FSS_E2E_DEADLINE_S", proc.stderr)

    def test_deadline_kill_reaps_child_without_false_orphan_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="supervised-deadline-") as td:
            env = dict(os.environ, FSS_E2E_DEADLINE_S="0.2", FSS_E2E_LOG_DIR=td)
            proc = subprocess.run(
                [sys.executable, str(SUPERVISED_CHILD), "sleep", "5"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 124, proc.stderr)
            sidecar = json.loads((Path(td) / "runner_supervision.json").read_text(encoding="utf-8"))
            self.assertTrue(sidecar["deadline_exceeded"], sidecar)
            self.assertEqual(sidecar["child_exit"], 124, sidecar)
            self.assertFalse(sidecar["group_reaped"], sidecar)
            self.assertEqual(sidecar["orphan_pids"], [], sidecar)

    def test_zero_and_empty_deadline_allow_normal_exit(self) -> None:
        for raw in ("", "0", "0.0"):
            with self.subTest(deadline=raw):
                with tempfile.TemporaryDirectory(prefix="supervised-ok-") as td:
                    env = dict(os.environ, FSS_E2E_DEADLINE_S=raw, FSS_E2E_LOG_DIR=td)
                    proc = subprocess.run(
                        [sys.executable, str(SUPERVISED_CHILD), "true"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    sidecar = json.loads((Path(td) / "runner_supervision.json").read_text(encoding="utf-8"))
                    self.assertFalse(sidecar["deadline_exceeded"], sidecar)
                    self.assertFalse(sidecar["group_reaped"], sidecar)


class CargoOwnerTests(unittest.TestCase):
    def test_missing_cargo_and_failed_diagnostic_write_never_retry(self):
        with tempfile.TemporaryDirectory() as td:
            code = """
import json, os, rust_qual_exec as runner
from pathlib import Path
root = Path.cwd()
def run():
    _, result = runner.run_lane_cargo(root, ["check", "--locked", "--offline"], root,
                                      {}, "", True, "passed", [], lambda *a, **kw: None)
    return result["cargoVerification"]
print(json.dumps(run()))
"""
            env = dict(os.environ, PATH=td, PYTHONPATH=str(REPO_ROOT / "scripts"))
            def check(reason):
                proc = subprocess.run([sys.executable, "-B", "-c", code], env=env, cwd=td,
                                      text=True, capture_output=True, check=True, timeout=5)
                record = json.loads(proc.stdout)
                self.assertEqual(record["reason"], reason)
                self.assertIs(record["ok"], False)
                self.assertNotIn("groupId", record)

            check("missing_cargo")
            path = Path(td) / runner.LOG_NAME
            path.rename(Path(td) / "first.json")
            path.mkdir()
            check("log_failed")

    def launch(self, source, *, deadline=4, root=REPO_ROOT):
        record = {}
        runner._supervise([sys.executable, "-B", "-c", source], root,
                          time.monotonic() + deadline, record)
        return record

    def test_early_launcher_exit_cannot_leave_a_writer_or_count_as_success(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = """
import subprocess, sys
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
"""
            record = self.launch(source, root=root)
            self.assertEqual(record["reason"], "surviving_descendant", record)
            self.assertEqual(record["drainAfter"], "surviving_descendant")
            self.assertEqual(record["childExit"], 0)
            self.assertTrue(record["groupEmpty"])
            self.assertEqual(record["signals"][0], "SIGTERM")
            self.assertNotEqual(record["groupId"], os.getpgrp())
            with self.assertRaises(ProcessLookupError):
                os.killpg(record["groupId"], 0)

    def test_deadline_forces_only_the_owned_group_and_restores_handlers(self):
        handler = signal.getsignal(signal.SIGTERM)
        control = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                                   stdin=subprocess.PIPE)
        try:
            record = self.launch("""
import signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
print('ready', flush=True)
time.sleep(5)
""", deadline=1)
            self.assertEqual(record["stdoutBytes"], 6, record)
            self.assertEqual(record["signals"], ["SIGTERM", "SIGKILL"])
            self.assertEqual(record["reason"], "timeout")
            self.assertTrue(record["groupEmpty"])
            self.assertIsNone(control.poll())
            self.assertEqual(signal.getsignal(signal.SIGTERM), handler)
        finally:
            control.stdin.close()
            control.wait(timeout=5)
        self.assertEqual(control.returncode, 0)

    def test_slow_reaping_preserves_the_timeout_and_waits_for_the_group(self):
        # Reproduce a busy host reaper without relying on its PID 1 or
        # changing the caller's process group. Only the worker joins the
        # supervised group. Its parent stays outside and owns wait().
        reaper = """
import subprocess, sys, time
from pathlib import Path
limit = time.monotonic() + 4
while not Path("ready").exists():
    if time.monotonic() > limit:
        sys.exit(2)
    time.sleep(.01)
group = int(Path("group").read_text())
with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"],
                      stdout=subprocess.PIPE, process_group=group) as worker:
    worker.stdout.read(1)  # EOF on termination, before wait().
    time.sleep(.85)
    print(worker.wait(timeout=3))
"""
        leader = """
import os, time
from pathlib import Path
Path("group").write_text(str(os.getpgrp()))
Path("ready").touch()
time.sleep(5)
"""
        with tempfile.TemporaryDirectory() as td:
            with subprocess.Popen([sys.executable, "-B", "-c", reaper], cwd=td,
                                  stdout=subprocess.PIPE, text=True) as parent:
                record = self.launch(leader, deadline=1.5, root=Path(td))
                with self.assertRaises(ProcessLookupError):
                    os.killpg(record["groupId"], 0)
                output, _ = parent.communicate(timeout=5)
            self.assertEqual(parent.returncode, 0)
            self.assertEqual(int(output), -signal.SIGTERM)
            self.assertEqual(record["drainAfter"], "timeout")
            self.assertEqual(record["reason"], "timeout", record)
            self.assertEqual(record["childExit"], -signal.SIGTERM)
            self.assertTrue(record["groupEmpty"])
            self.assertGreaterEqual(record["drainMs"], 800)

    def test_expired_unavailable_nonzero_and_capped_binary_capture(self):
        expired = self.launch("print('late')", deadline=0)
        self.assertEqual(expired["reason"], "timeout")
        self.assertNotIn("groupId", expired)
        with tempfile.TemporaryDirectory() as td:
            missing = self.launch("pass", root=Path(td) / "missing")
        self.assertEqual(missing["reason"], "launch_failed")
        other = self.launch("import sys; sys.exit(124)")
        self.assertEqual((other["childExit"], other["reason"]), (124, "exited"))
        full = self.launch("import sys; sys.stderr.buffer.write(bytes(17 * 1024 * 1024))")
        self.assertEqual(full["reason"], "output_limit", full)
        self.assertEqual(full["stderrBytes"], runner.MAX_STREAM + 1)
        self.assertTrue(full["groupEmpty"])
        self.assertNotIn("stderrTail", full)

    def test_outer_deadline_cancels_the_inner_job_before_the_supervisor_returns(self):
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ, FSS_E2E_LOG_DIR=td, FSS_E2E_DEADLINE_S="1.5",
                       PYTHONPATH=str(REPO_ROOT / "scripts"))
            code = """
import json, os, sys, time, rust_qual_exec
from pathlib import Path
r = {}
rust_qual_exec._supervise([sys.executable, "-c", "import time; print(1, flush=True); time.sleep(8)"],
                          Path.cwd(), time.monotonic() + 300, r)
(Path(os.environ["FSS_E2E_LOG_DIR"]) / "inner.json").write_text(json.dumps(r))
"""
            proc = subprocess.run([sys.executable, str(SUPERVISED_CHILD), sys.executable, "-B", "-c", code],
                                  env=env, capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, 124, proc.stderr)
            inner = json.loads((Path(td) / "inner.json").read_bytes())
            outer = json.loads((Path(td) / "runner_supervision.json").read_bytes())
            self.assertTrue(outer["deadline_exceeded"])
            self.assertEqual(inner["callerGroup"], outer["child_pid"])
            self.assertEqual(inner["stdoutBytes"], 2)
            self.assertEqual(inner["reason"], "cancelled")
            self.assertEqual(inner["drainAfter"], "cancelled")
            self.assertTrue(inner["groupEmpty"])
            self.assertEqual(inner["signals"], ["SIGTERM"])


if __name__ == "__main__":
    unittest.main()
