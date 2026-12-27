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

import hashlib
import json
import os
import shutil
import socket
import stat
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
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "README.md").write_text("seed\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "seed")
    old_commit = _git(repo, "rev-parse", "HEAD")

    (repo / "scripts/e2e").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    shutil.copy2(GUARD, repo / "scripts/e2e/rc_runner_guard.py")
    shutil.copy2(ROOT / "scripts/manifest_audit.py", repo / "scripts/manifest_audit.py")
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
         "scripts/manifest_audit.py", "tests/test_step_one.py", "tests/test_step_two.py")
    _git(repo, "commit", "-q", "-m", "add guarded 2-step runner")
    head_commit = _git(repo, "rev-parse", "HEAD")
    return repo, old_commit, head_commit


class TestCommissioningResults(unittest.TestCase):
    def test_t32_requires_describe_then_eof_before_setup_for_wrong_geometry(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts/e2e"))
        try:
            from rc_site import pictures, play
        finally:
            sys.path.pop(0)

        url = "rtsp://127.0.0.1/fixture"
        describe = f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
        setup = f"SETUP {url}/trackID=0 RTSP/1.0\r\nCSeq: 2\r\n\r\n".encode()
        for requests, mismatch in [
            (describe, True), (describe, False), (b"", True),
            (describe[:-1], True), (setup, True), (describe + setup, True),
        ]:
            with self.subTest(requests=requests, mismatch=mismatch):
                client, peer = socket.socketpair()
                with client, peer:
                    client.settimeout(1)
                    peer.settimeout(1)
                    client.sendall(requests)
                    client.shutdown(socket.SHUT_WR)
                    if requests == describe and mismatch:
                        self.assertIs(play(peer, url, pictures(True), refuse_setup=True), False)
                        self.assertIn(b"sprop-parameter-sets=", client.recv(4096))
                    else:
                        with self.assertRaises(RuntimeError):
                            play(peer, url, pictures(True), refuse_setup=mismatch)

    def test_t22_browser_keeps_two_receipts_at_one_head_and_replays_both(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts/e2e"))
        try:
            from rc_site import dashboard_observations
        finally:
            sys.path.pop(0)

        root, pending, final, accepted, verified = ["sha256:" + c * 64 for c in "abcde"]
        site = dict(restarted=dict(sequence=11, state_root=root), accepted_receipt=accepted)
        one = f"RC_T121_FRAME pending 11 {root} {pending} {accepted} 1 800 7 200 2 61"
        zero = f"RC_T121_FRAME verified 11 {root} {final} {verified} 0 900 7 200 2 59"
        stream = f"RC_T121_STREAM 11 {pending} {final} 40 41"
        raw = "\n".join((one, zero, stream))
        observed = dashboard_observations(raw, site, verified)
        self.assertEqual(observed["observations"], ["unknown", 1, "unavailable", 0])
        self.assertEqual(observed["frames"]["pending"]["metadata_bytes"], 800)
        self.assertEqual(observed["frames"]["verified"]["projection_attempts"], 2)
        for altered in (
            raw + "\n" + one, raw.replace(stream, ""), raw.replace(one, zero),
            "\n".join((zero, one, stream)), raw.replace(root, pending),
            raw.replace(" 11 ", " 12 ", 1), raw.replace(accepted, verified),
            raw.replace(" 1 800", " 0 800"), raw.replace(" 7 ", " 65535 "),
            raw.replace(" 900 ", " 268435456 "), raw.replace(" 61", " 0"),
            raw.replace(pending, final), raw.replace(stream, stream.replace(final, accepted)),
            raw.replace(" 41", " -1"), raw + " extra", raw + "\nRC_T121_REFUSED pending 5",
        ):
            with self.subTest(altered=altered), self.assertRaises(RuntimeError):
                dashboard_observations(altered, site, verified)

    def test_t22_requires_every_receiver_case_before_captured_output(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts/e2e"))
        try:
            from rc_site import verify_commissioning_results
        finally:
            sys.path.pop(0)

        cases = [
            "authenticated_one_camera_receipt_survives_restart_and_reconciles",
            "receiver_refuses_missing_and_changed_inputs_and_only_reports_bounded_stages",
            "status_never_certifies_a_torn_or_replaced_standing_journal",
        ]

        def transcript(rows, log="", passed=3):
            return (
                f"running {len(rows)} tests\n"
                + "".join(f"test {name} ... ok\n" for name in rows)
                + f"\nsuccesses:\n{log}\n"
                + f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            )

        verify_commissioning_results(transcript(cases), cases)
        verify_commissioning_results(transcript(cases[::-1]), cases)
        for altered in [
            transcript(cases + ["unexpected_case"], passed=4),
            transcript(cases).replace("0 filtered out", "1 filtered out"),
            transcript(cases).replace("0 measured", "2 measured"),
            transcript(cases).replace("0 ignored;", "0 ignored; truncated"),
            transcript(cases, "captured text test result: ok. 8 passed"),
        ]:
            with self.subTest(altered=altered), self.assertRaises(RuntimeError):
                verify_commissioning_results(altered, cases)
        with self.assertRaises(RuntimeError):
            verify_commissioning_results(transcript(cases), cases + [cases[-1]])
        for index, case in enumerate(cases):
            rest = [name for name in cases if name != case]
            with self.subTest(case=case):
                for forged in [
                    transcript(rest, f"test {case} ... ok", 2),
                    transcript(rest + [rest[0]]),
                    transcript(rest + ["other::" + case]),
                    transcript(cases[:index] + [case, case] + cases[index + 1:], passed=4),
                ]:
                    with self.assertRaises(RuntimeError):
                        verify_commissioning_results(forged, cases)
        with self.assertRaises(RuntimeError):
            verify_commissioning_results(transcript(cases, passed=2), cases)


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
            # Retained negative receipt MUST exist and contain ZERO success rows or executed steps!
            self.assertTrue((out_dir / "attempts.jsonl").is_file())
            rows = [json.loads(ln) for ln in (out_dir / "attempts.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["observed_status"], "fail")
            self.assertEqual(rows[0]["steps"], [])
            self.assertFalse(any(r.get("observed_status") == "pass" for r in rows))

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
        with tempfile.TemporaryDirectory(prefix="rc-guard-14-") as td:
            for idx, rel in enumerate(GUARDED_RUNNERS):
                path = ROOT / rel
                text = path.read_text(encoding="utf-8")
                self.assertIn("rc_runner_guard.py", text, f"{rel} missing rc_runner_guard.py")
                # Isolate output directory so negative receipts never pollute qualification-artifacts/.
                bead_num = rel.split("rc_t", 1)[1].split("_", 1)[0]
                out_dir = Path(td) / f"rc_t{bead_num}_{idx}"
                env = {**os.environ, f"FSS_RC_T{bead_num}_LOG_DIR": str(out_dir)}
                proc = subprocess.run(
                    ["bash", str(path), "this-is-not-a-revision-42"],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{rel} accepted bogus ref")
                self.assertIn("ERR-RC-RUNNER-INVALID-REF", proc.stderr, f"{rel}: {proc.stderr}")
                jsonl_files = list(out_dir.glob("*.jsonl"))
                self.assertEqual(len(jsonl_files), 1, f"{rel} must emit a negative receipt")
                rows = [json.loads(ln) for ln in jsonl_files[0].read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["observed_status"], "fail")
                self.assertEqual(rows[0]["error_code"], "ERR-RC-RUNNER-INVALID-REF")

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
                "test_rc_t66_stopped_daemon",
            ],
        )
        t66_text = (ROOT / "scripts/e2e/rc_t66_contract.sh").read_text(encoding="utf-8")
        for target in listed:
            self.assertIn(target, t66_text)
            self.assertTrue(
                f":{target}" in t66_text or f"/{target}.py" in t66_text,
                f"rc_t66_contract.sh lists {target} but does not execute it",
            )

    def _write_fake_bin(self, path: Path, payload: str, exit_code: int = 0) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f"#!/usr/bin/env bash\nprintf '%s\\n' {json.dumps(payload)}\nexit {exit_code}\n",
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return path

    def _manifest_for_repo(self, repo: Path) -> tuple[str, str]:
        paths = set(_git(repo, "ls-files", "-z").split("\0")) - {"", "MANIFEST.sha256", "MANIFEST.delta.sha256"}
        manifest_text = "".join(
            f"{hashlib.sha256((repo / path).read_bytes()).hexdigest()}  {path}\n"
            for path in sorted(paths)
        )
        manifest_root = "sha256:" + hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()
        return manifest_text, manifest_root

    def test_07_clean_archive_binary_manifest_root_must_match_selected_revision(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-guard-archive-") as td:
            td_path = Path(td)
            repo, _, _ = _init_temp_repo(td_path)

            # Revision A with valid MANIFEST.sha256 (root A).
            man_a, root_a = self._manifest_for_repo(repo)
            (repo / "MANIFEST.sha256").write_text(man_a, encoding="utf-8")
            (repo / "MANIFEST.delta.sha256").write_bytes(b"")
            _git(repo, "add", "MANIFEST.sha256", "MANIFEST.delta.sha256")
            _git(repo, "commit", "-q", "-m", "manifest A")

            # Revision B updates README.md + MANIFEST.sha256 (root B != root A).
            (repo / "README.md").write_text("seed-v2\n", encoding="utf-8")
            man_b, root_b = self._manifest_for_repo(repo)
            (repo / "MANIFEST.sha256").write_text(man_b, encoding="utf-8")
            _git(repo, "add", "README.md", "MANIFEST.sha256")
            _git(repo, "commit", "-q", "-m", "manifest B")
            self.assertNotEqual(root_a, root_b)

            prov_a = json.dumps({
                "schema": "fss.doctor.v1",
                "buildProvenance": {
                    "schema": "fss.build_provenance.v1",
                    "source_mode": "archive_snapshot",
                    "binding_status": "clean_archive",
                    "clean_tree": True,
                    "git_commit_sha": None,
                    "git_tree_sha256": None,
                    "manifest_root_sha256": root_a,
                },
            })
            prov_b = json.dumps({
                "schema": "fss.doctor.v1",
                "buildProvenance": {
                    "schema": "fss.build_provenance.v1",
                    "source_mode": "archive_snapshot",
                    "binding_status": "clean_archive",
                    "clean_tree": True,
                    "git_commit_sha": None,
                    "git_tree_sha256": None,
                    "manifest_root_sha256": root_b,
                },
            })
            bin_a = self._write_fake_bin(td_path / "pkg_a/fss", prov_a, exit_code=1)
            bin_b = self._write_fake_bin(td_path / "pkg_b/fss", prov_b, exit_code=1)

            # Stale clean_archive binary from manifest A MUST be REFUSED at revision B!
            out_stale = td_path / "out_stale"
            p_stale = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env={**os.environ, "DEMO_OUT_DIR": str(out_stale), "FSS_BIN": str(bin_a)},
                check=False,
            )
            self.assertNotEqual(p_stale.returncode, 0)
            self.assertIn("ERR-RC-BINARY-MANIFEST-MISMATCH", p_stale.stderr)
            rows = [json.loads(ln) for ln in (out_stale / "attempts.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["observed_status"], "fail")
            self.assertEqual(rows[0]["error_code"], "ERR-RC-BINARY-MANIFEST-MISMATCH")

            # Matching clean_archive binary from manifest B MUST PASS at revision B!
            out_match = td_path / "out_match"
            p_match = subprocess.run(
                ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), "HEAD"],
                capture_output=True,
                text=True,
                env={**os.environ, "DEMO_OUT_DIR": str(out_match), "FSS_BIN": str(bin_b)},
                check=False,
            )
            self.assertEqual(p_match.returncode, 0, p_match.stderr)
            rec_ok = json.loads((out_match / "attempts.jsonl").read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual(rec_ok["observed_status"], "pass")
            self.assertEqual(rec_ok["expected_manifest_root"], root_b)

    def test_08_mcp_provenance_unparsable_probe_and_fallback_path_are_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-guard-mcp-") as td:
            td_path = Path(td)
            repo, _, _ = _init_temp_repo(td_path)
            runner = repo / "scripts/e2e/rc_t99_demo.sh"
            runner.write_text(
                runner.read_text(encoding="utf-8").replace(
                    '--py-test "tests/test_step_one.py"',
                    '--require-bin "FSS_BIN" --require-bin "FSS_MCP_BIN" --py-test "tests/test_step_one.py"',
                ),
                encoding="utf-8",
            )
            man, root = self._manifest_for_repo(repo)
            (repo / "MANIFEST.sha256").write_text(man, encoding="utf-8")
            (repo / "MANIFEST.delta.sha256").write_bytes(b"")
            _git(repo, "add", "MANIFEST.sha256", "MANIFEST.delta.sha256", "scripts/e2e/rc_t99_demo.sh")
            _git(repo, "commit", "-q", "-m", "require FSS_BIN and FSS_MCP_BIN")
            head = _git(repo, "rev-parse", "HEAD")
            tree = _git(repo, "rev-parse", "HEAD^{tree}")

            good_prov = {
                "schema": "fss.build_provenance.v1",
                "source_mode": "git_checkout",
                "binding_status": "clean_git",
                "clean_tree": True,
                "git_commit_sha": head,
                "git_tree_sha256": tree,
                "manifest_root_sha256": root,
            }
            good_fss = self._write_fake_bin(
                td_path / "good/fss",
                json.dumps({"schema": "fss.doctor.v1", "buildProvenance": good_prov}),
                exit_code=1,
            )
            good_mcp = self._write_fake_bin(
                td_path / "good/fss-mcp",
                json.dumps({"schema": "fss.mcp_version.v1", "buildProvenance": good_prov}),
                exit_code=0,
            )
            bad_mcp_unparsable = self._write_fake_bin(td_path / "bad/fss-mcp", "not-json-at-all", exit_code=0)
            unbound_fallback_fss = self._write_fake_bin(
                repo / "target/debug/fss",
                json.dumps({
                    "schema": "fss.doctor.v1",
                    "buildProvenance": {
                        "schema": "fss.build_provenance.v1",
                        "source_mode": "unbound",
                        "binding_status": "unbound_diagnostic_only",
                        "clean_tree": False,
                    },
                }),
                exit_code=1,
            )

            base_env = {k: v for k, v in os.environ.items() if k not in ("FSS_BIN", "FSS_MCP_BIN", "FSS_DAEMON_BIN", "CARGO_TARGET_DIR")}

            # (a) Unparsable FSS_MCP_BIN probe MUST fail closed (never silently validate!).
            out_bad_mcp = td_path / "out_bad_mcp"
            p_bad_mcp = subprocess.run(
                ["bash", str(runner), "HEAD"],
                capture_output=True,
                text=True,
                env={**base_env, "DEMO_OUT_DIR": str(out_bad_mcp), "FSS_BIN": str(good_fss), "FSS_MCP_BIN": str(bad_mcp_unparsable)},
                check=False,
            )
            self.assertNotEqual(p_bad_mcp.returncode, 0)
            self.assertIn("ERR-RC-BINARY-PROVENANCE-UNVERIFIED", p_bad_mcp.stderr)
            rec = json.loads((out_bad_mcp / "attempts.jsonl").read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual(rec["observed_status"], "fail")

            # (b) Automatic path fallback (FSS_BIN unset -> resolves repo/target/debug/fss) MUST refuse unbound binary!
            self.assertTrue(unbound_fallback_fss.is_file())
            out_fallback = td_path / "out_fallback"
            p_fb = subprocess.run(
                ["bash", str(runner), "HEAD"],
                capture_output=True,
                text=True,
                env={**base_env, "DEMO_OUT_DIR": str(out_fallback), "FSS_MCP_BIN": str(good_mcp)},
                check=False,
            )
            self.assertNotEqual(p_fb.returncode, 0)
            self.assertIn("ERR-RC-BINARY-PROVENANCE-UNVERIFIED", p_fb.stderr)

            # (c) Both valid clean_git binaries -> PASS!
            out_ok = td_path / "out_ok"
            p_ok = subprocess.run(
                ["bash", str(runner), "HEAD"],
                capture_output=True,
                text=True,
                env={**base_env, "DEMO_OUT_DIR": str(out_ok), "FSS_BIN": str(good_fss), "FSS_MCP_BIN": str(good_mcp)},
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            rec_ok = json.loads((out_ok / "attempts.jsonl").read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual(rec_ok["observed_status"], "pass")
            self.assertIn("FSS_BIN", rec_ok["binary_provenance"])
            self.assertIn("FSS_MCP_BIN", rec_ok["binary_provenance"])


    def test_09_invalid_or_missing_manifest_prevents_first_bound_stage(self) -> None:
        for kind in ("unbound", "duplicate", "stale", "wrong-type", "dirty-parser"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="rc-guard-layers-") as td:
                directory = Path(td)
                repo, _, head = _init_temp_repo(directory)
                code = "ERR-RC-MANIFEST-CORRUPT"
                manifest, root = self._manifest_for_repo(repo)
                if kind == "unbound":
                    code = "ERR-RC-BINARY-MANIFEST-MISMATCH"
                else:
                    delta = repo / "MANIFEST.delta.sha256"
                    if kind == "duplicate":
                        manifest += manifest.splitlines(keepends=True)[0]
                    if kind == "stale":
                        (repo / "README.md").write_bytes(b"changed since inventory\n")
                    (repo / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
                    if kind == "wrong-type":
                        delta.symlink_to("MANIFEST.sha256")
                    else:
                        delta.write_bytes(b"")
                    _git(repo, "add", "README.md", "MANIFEST.sha256", "MANIFEST.delta.sha256")
                    _git(repo, "commit", "-q", "-m", kind)
                    head = _git(repo, "rev-parse", "HEAD")
                    if kind == "dirty-parser":
                        code = "ERR-RC-RUNNER-SOURCE-DRIFT"
                        with (repo / "scripts/manifest_audit.py").open("ab") as stream:
                            stream.write(b"\n# local change\n")
                # Even a matching Git identity must have a valid committed manifest.
                binary = self._write_fake_bin(directory / "bin/fss", json.dumps({
                    "schema": "fss.doctor.v1",
                    "buildProvenance": {
                        "schema": "fss.build_provenance.v1",
                        "source_mode": "git_checkout", "binding_status": "clean_git", "clean_tree": True,
                        "git_commit_sha": head, "git_tree_sha256": _git(repo, "rev-parse", "HEAD^{tree}"),
                        "manifest_root_sha256": root,
                    },
                }))
                out = directory / "out"
                result = subprocess.run(
                    ["bash", str(repo / "scripts/e2e/rc_t99_demo.sh"), head],
                    capture_output=True, text=True, timeout=15, check=False,
                    env=dict(os.environ, DEMO_OUT_DIR=str(out), FSS_BIN=str(binary),
                             FSS_DAEMON_BIN="", FSS_MCP_BIN=""),
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(code, result.stderr)
                try:
                    receipt = json.loads((out / "attempts.jsonl").read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    self.fail(f"{kind} did not write one valid refusal receipt: {exc}")
                self.assertEqual(receipt["error_code"], code)
                self.assertEqual(receipt["steps"], [])
                self.assertNotIn("binary_provenance", receipt)


if __name__ == "__main__":
    unittest.main()
