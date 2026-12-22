#!/usr/bin/env python3
"""Adversarial & positive controls for scripts/e2e/rc_runner_guard.py and RC-T43..T78 runners.

Proves fail-closed behavior against every runner theater mode:
1. Historical commit ref passed to working-tree runner (`ERR-RC-RUNNER-HISTORICAL-REF-DRIFT`).
2. Bogus ref (`this-is-not-a-revision-42`) or Git-free export (`ERR-RC-RUNNER-INVALID-REF`).
3. Missing, failing, or zero-test first step NEVER masked by a passing second step.
4. Dirty runner or test file vs claimed commit (`ERR-RC-RUNNER-SOURCE-DRIFT`).
5. Clean multi-step runner succeeds and emits commit/tree/runner-bound JSONL receipt.
6. All 14 guarded contract runners reject bogus refs and keep `--list` faithful to executed steps.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "scripts/e2e/rc_runner_guard.py"

GUARDED_RUNNERS = [
    "scripts/e2e/rc_t43_contract.sh",
    "scripts/e2e/rc_t52_contract.sh",
    "scripts/e2e/rc_t55_contract.sh",
    "scripts/e2e/rc_t57_contract.sh",
    "scripts/e2e/rc_t65_contract.sh",
    "scripts/e2e/rc_t66_contract.sh",
    "scripts/e2e/rc_t67_contract.sh",
    "scripts/e2e/rc_t72_contract.sh",
    "scripts/e2e/rc_t73_contract.sh",
    "scripts/e2e/rc_t74_contract.sh",
    "scripts/e2e/rc_t75_contract.sh",
    "scripts/e2e/rc_t76_contract.sh",
    "scripts/e2e/rc_t77_contract.sh",
    "scripts/e2e/rc_t78_contract.sh",
]


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_temp_repo(td: Path) -> tuple[Path, str, str]:
    """Create a 2-commit temp repo where commit1 predates the runner and commit2 adds a 2-step runner."""
    repo = td / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "README.md").write_text("seed\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "seed")
    old_commit = _git(repo, "rev-parse", "HEAD")

    (repo / "scripts/e2e").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    shutil.copy2(GUARD, repo / "scripts/e2e/rc_runner_guard.py")
    (repo / "tests/test_step_one.py").write_text(
        "import unittest\nclass T1(unittest.TestCase):\n    def test_ok(self): self.assertEqual(1, 1)\n",
        encoding="utf-8",
    )
    (repo / "tests/test_step_two.py").write_text(
        "import unittest\nclass T2(unittest.TestCase):\n    def test_ok(self): self.assertEqual(2, 2)\n",
        encoding="utf-8",
    )
    runner = repo / "scripts/e2e/rc_t99_demo.sh"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -Eeuo pipefail\n"
        'REF="${1:-HEAD}"\n'
        'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"\n'
        'OUT_DIR="${DEMO_OUT_DIR:-$ROOT/out}"\n'
        'exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" '
        '--run --repo "$ROOT" --ref "$REF" --runner "scripts/e2e/rc_t99_demo.sh" '
        '--bead-id "RC-T99" --case "demo" --out-dir "$OUT_DIR" '
        '--jsonl-name "attempts.jsonl" --log-name "run.log" '
        '--py-test "tests/test_step_one.py" --py-test "tests/test_step_two.py"\n',
        encoding="utf-8",
    )
    runner.chmod(0o755)
    _git(repo, "add", "scripts/e2e/rc_runner_guard.py", "scripts/e2e/rc_t99_demo.sh",
         "tests/test_step_one.py", "tests/test_step_two.py")
    _git(repo, "commit", "-q", "-m", "add guarded 2-step runner")
    head_commit = _git(repo, "rev-parse", "HEAD")
    return repo, old_commit, head_commit


class TestRcRunnerGuard(unittest.TestCase):
    def test_01_historical_ref_drift_refused_before_tests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-guard-hist-") as td:
            repo, old_commit, _ = _init_temp_repo(Path(td))
            out_dir = Path(td) / "out"
            env = {**os.environ, "DEMO_OUT_DIR": str(out_dir)}
            proc = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), old_commit],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ERR-RC-RUNNER-HISTORICAL-REF-DRIFT", proc.stderr)
            self.assertIn("ERR-RC-RUNNER-SOURCE-DRIFT", proc.stderr)
            self.assertFalse((out_dir / "attempts.jsonl").exists())

    def test_02_bogus_ref_and_git_free_export_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-guard-bogus-") as td:
            repo, _, _ = _init_temp_repo(Path(td))
            out_dir = Path(td) / "out"
            env = {**os.environ, "DEMO_OUT_DIR": str(out_dir)}
            proc = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "this-is-not-a-revision-42"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ERR-RC-RUNNER-INVALID-REF", proc.stderr)

            # Copy without .git (Git-free export) -> MUST also refuse fail-closed.
            export_dir = Path(td) / "git-free-export"
            shutil.copytree(repo, export_dir, ignore=shutil.ignore_patterns(".git"))
            proc2 = subprocess.run(
                ["bash", str(export_dir / "scripts/e2e/rc_t99_demo.sh"), "this-is-not-a-revision-42"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("ERR-RC-RUNNER-INVALID-REF", proc2.stderr)

    def test_03_first_step_missing_failing_or_zero_tests_never_masked_by_second_step(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-guard-steps-") as td:
            repo, _, _ = _init_temp_repo(Path(td))
            out_dir = Path(td) / "out"
            env = {**os.environ, "DEMO_OUT_DIR": str(out_dir)}

            # (a) Missing first test file on disk -> fails closed before running step 2.
            (repo / "tests/test_step_one.py").unlink()
            p_missing = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(p_missing.returncode, 0)
            self.assertIn("ERR-RC-RUNNER-MISSING-FILE", p_missing.stderr)

            # (b) Committed import error in step 1 -> step 2 MUST NOT mask it to pass!
            (repo / "tests/test_step_one.py").write_text(
                "import nonexistent_module_xyz_12345\n", encoding="utf-8"
            )
            _git(repo, "add", "tests/test_step_one.py")
            _git(repo, "commit", "-q", "-m", "break step 1 with import error")
            out_import = Path(td) / "out_import"
            p_import = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env={**os.environ, "DEMO_OUT_DIR": str(out_import)},
                check=False,
            )
            self.assertNotEqual(p_import.returncode, 0)
            lines = (out_import / "attempts.jsonl").read_text(encoding="utf-8").splitlines()
            rec = json.loads(lines[-1])
            self.assertEqual(rec["observed_status"], "fail")
            self.assertEqual(len(rec["steps"]), 1, "must abort immediately after failing step 1")

            # (c) Committed zero-test file in step 1 -> fails closed with ERR-RC-RUNNER-ZERO-TESTS.
            (repo / "tests/test_step_one.py").write_text("# empty test file\n", encoding="utf-8")
            _git(repo, "add", "tests/test_step_one.py")
            _git(repo, "commit", "-q", "-m", "zero tests in step 1")
            out_zero = Path(td) / "out_zero"
            p_zero = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env={**os.environ, "DEMO_OUT_DIR": str(out_zero)},
                check=False,
            )
            self.assertNotEqual(p_zero.returncode, 0)
            lines = (out_zero / "attempts.jsonl").read_text(encoding="utf-8").splitlines()
            rec_zero = json.loads(lines[-1])
            self.assertEqual(rec_zero["observed_status"], "fail")
            self.assertEqual(rec_zero["error_code"], "ERR-RC-RUNNER-ZERO-TESTS")

            # (d) Committed all-skipped suite in step 1 -> fails closed with ERR-RC-RUNNER-ALL-SKIPPED.
            (repo / "tests/test_step_one.py").write_text(
                "import unittest\nclass T1(unittest.TestCase):\n    @unittest.skip('skipped')\n    def test_skip(self): pass\n",
                encoding="utf-8",
            )
            _git(repo, "add", "tests/test_step_one.py")
            _git(repo, "commit", "-q", "-m", "all skipped in step 1")
            out_skip = Path(td) / "out_skip"
            p_skip = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env={**os.environ, "DEMO_OUT_DIR": str(out_skip)},
                check=False,
            )
            self.assertNotEqual(p_skip.returncode, 0)
            rec_skip = json.loads((out_skip / "attempts.jsonl").read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual(rec_skip["observed_status"], "fail")
            self.assertEqual(rec_skip["error_code"], "ERR-RC-RUNNER-ALL-SKIPPED")

    def test_04_dirty_test_vs_head_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-guard-dirty-") as td:
            repo, _, _ = _init_temp_repo(Path(td))
            (repo / "tests/test_step_two.py").write_text(
                "import unittest\nclass T2(unittest.TestCase):\n    def test_ok(self): self.assertEqual(3, 3)\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ERR-RC-RUNNER-SOURCE-DRIFT", proc.stderr)

    def test_05_clean_two_step_runner_passes_and_emits_bound_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-guard-pass-") as td:
            repo, _, head_commit = _init_temp_repo(Path(td))
            out_dir = Path(td) / "out"
            env = {**os.environ, "DEMO_OUT_DIR": str(out_dir)}
            proc = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rec = json.loads((out_dir / "attempts.jsonl").read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual(rec["observed_status"], "pass")
            self.assertEqual(rec["source_digest"], f"git:{head_commit}")
            self.assertEqual(len(rec["steps"]), 2)
            self.assertTrue(all(s["ok"] and s["tests"] == 1 for s in rec["steps"]))

            # Reusing the exact same output directory MUST fail closed with ERR-RC-RUNNER-REUSED-OUTPUT!
            proc_reuse = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(proc_reuse.returncode, 0)
            self.assertIn("ERR-RC-RUNNER-REUSED-OUTPUT", proc_reuse.stderr)

    def test_06_all_14_guarded_runners_reject_bogus_ref_and_rc_t66_list_is_faithful(self) -> None:
        for rel in GUARDED_RUNNERS:
            path = ROOT / rel
            text = path.read_text(encoding="utf-8")
            self.assertIn("rc_runner_guard.py", text, f"{rel} missing rc_runner_guard.py")
            proc = subprocess.run(
                ["bash", str(path), "this-is-not-a-revision-42"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"{rel} accepted bogus ref")
            self.assertIn("ERR-RC-RUNNER-INVALID-REF", proc.stderr, f"{rel}: {proc.stderr}")

        # Verify RC-T66 --list targets all appear as executed steps in rc_t66_contract.sh.
        list_proc = subprocess.run(
            ["bash", str(ROOT / "scripts/e2e/rc_t66_contract.sh"), "--list"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        listed = [ln.strip() for ln in list_proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(
            listed,
            [
                "rc_t66_v2_backup_contract",
                "deployment_backup_contract",
                "deployment_backup_cli",
                "test_rc_t66_native_v2_backup",
            ],
        )
        t66_text = (ROOT / "scripts/e2e/rc_t66_contract.sh").read_text(encoding="utf-8")
        for target in listed:
            self.assertIn(target, t66_text)
            self.assertTrue(
                f":{target}" in t66_text or f"/{target}.py" in t66_text,
                f"rc_t66_contract.sh lists {target} but does not execute it",
            )


if __name__ == "__main__":
    unittest.main()
