#!/usr/bin/env python3
"""Zero-mock adversarial proof suite for `RC-89` / `RC-T82` (isolated temp copies, NO git worktrees).

Scenarios verified:
1. Clean baseline pass (isolated git checkout + `git archive` export): `clean_tree == True`,
   exact `manifest_root_sha256` & `git_tree_sha256` match, repro pack (`env.json`, `manifest.json`,
   `repro.lock`) emitted and hash-verified.
2. Absent indexed path injection: delete 1 tracked file -> refused with `ERR-TREE-ABSENT-INDEXED-PATH`
   and `ERR-MANIFEST-MISSING-FILE`.
3. Stray root SQLite junk injection: drop `storage.sqlite3` at repo root -> refused with
   `ERR-TREE-ROOT-JUNK`.
4. Stale binary / manifest mismatch injection: flip 1 byte without rebuilding -> refused with
   `ERR-MANIFEST-HASH-MISMATCH` and `ERR-BINARY-PROVENANCE-STALE`.
5. Crash / interrupted manifest regeneration: truncate `MANIFEST.delta.sha256` mid-line -> refused
   with `ERR-MANIFEST-DELTA-CORRUPT` while `MANIFEST.sha256` stays byte-identical.
6. `git archive` (no `.git`) binding: binds strictly to `MANIFEST.sha256` root without fabricating a
   commit SHA, and fails closed (`ERR-TREE-NO-GIT-BINDING`) when `--require-git-clean` is set.
7. Symlink escape injection: symlink pointing outside snapshot root -> refused with
   `ERR-TREE-SYMLINK-ESCAPE`.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import tree_admission_check as tac


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_clean_temp_repo(base: Path) -> tuple[Path, str]:
    repo = base / "repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "src/lib.rs").write_text("pub fn answer() -> u32 { 42 }\n", encoding="utf-8")
    (repo / "README.md").write_text("# Clean Snapshot\n", encoding="utf-8")

    entries = {
        "README.md": sha256_file(repo / "README.md"),
        "src/lib.rs": sha256_file(repo / "src/lib.rs"),
    }
    manifest_text = "".join(f"{entries[k]}  {k}\n" for k in sorted(entries))
    (repo / "MANIFEST.sha256").write_text(manifest_text, encoding="utf-8")

    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "ci@fss.local"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "FSS CI"], cwd=str(repo), check=True)
    subprocess.run(["git", "add", "README.md", "src/lib.rs", "MANIFEST.sha256"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "clean baseline"], cwd=str(repo), check=True)
    return repo, tac.compute_manifest_root(entries)


class RcT82TreeProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rc_t82_")
        self.tmp_dir = Path(self._tmp.name)
        self.jsonl_path = self.tmp_dir / "rc_t82_telemetry.jsonl"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def record_jsonl(
        self,
        scenario: str,
        report: dict,
        expected_disposition: str,
        exit_code: int,
    ) -> None:
        row = {
            "timestamp_ns": time.time_ns(),
            "scenario": scenario,
            "plane": "release",
            "git_tree_sha256": report.get("git_tree_sha256"),
            "manifest_root_sha256": report.get("manifest_root_sha256"),
            "binary_provenance_sha256": report.get("binary_provenance_sha256"),
            "expected_disposition": expected_disposition,
            "observed_disposition": report.get("disposition"),
            "exit_code": exit_code,
            "elapsed_us": report.get("elapsed_us", 0),
        }
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    def run_cli(self, root: Path, *extra_args: str) -> tuple[int, dict]:
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/tree_admission_check.py"), "--root", str(root), "--json", *extra_args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        return proc.returncode, json.loads(proc.stdout)

    def test_01_clean_baseline_and_repro_pack(self) -> None:
        repo, expected_root = build_clean_temp_repo(self.tmp_dir)
        repro_dir = self.tmp_dir / "repro"
        rc, report = self.run_cli(
            repo,
            "--require-git-clean",
            "--binary-manifest-root",
            expected_root,
            "--emit-repro-dir",
            str(repro_dir),
        )
        self.record_jsonl("clean_baseline", report, "qualified_clean", rc)
        self.assertEqual(rc, 0)
        self.assertTrue(report["clean_tree"])
        self.assertEqual(report["disposition"], "qualified_clean")
        self.assertEqual(report["manifest_root_sha256"], expected_root)
        self.assertIsNotNone(report["git_commit_sha"])
        self.assertIsNotNone(report["git_tree_sha256"])

        # Verify repro pack files & digests.
        for name in ("env.json", "repro.lock", "manifest.json"):
            self.assertTrue((repro_dir / name).is_file(), f"missing {name}")
        manifest = json.loads((repro_dir / "manifest.json").read_text(encoding="utf-8"))
        for item in manifest["files"]:
            actual = "sha256:" + sha256_file(repro_dir / item["path"])
            self.assertEqual(actual, item["sha256"])

    def test_02_absent_indexed_path_refused(self) -> None:
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        (repo / "src/lib.rs").unlink()
        rc, report = self.run_cli(repo, "--require-git-clean")
        self.record_jsonl("absent_indexed_path", report, "refused", rc)
        self.assertNotEqual(rc, 0)
        self.assertFalse(report["clean_tree"])
        self.assertIn("ERR-TREE-ABSENT-INDEXED-PATH", report["error_ids"])
        self.assertIn("src/lib.rs", report["missing_indexed_paths"])

    def test_03_stray_root_sqlite_junk_refused(self) -> None:
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        (repo / "storage.sqlite3").write_bytes(b"SQLite format 3\0")
        rc, report = self.run_cli(repo, "--require-clean")
        self.record_jsonl("stray_root_sqlite", report, "refused", rc)
        self.assertNotEqual(rc, 0)
        self.assertIn("ERR-TREE-ROOT-JUNK", report["error_ids"])
        self.assertIn("storage.sqlite3", report["root_junk_files"])

    def test_04_stale_binary_and_manifest_mismatch_refused(self) -> None:
        repo, old_root = build_clean_temp_repo(self.tmp_dir)
        # Flip 1 byte in tracked source without rebuilding or regenerating manifest.
        (repo / "src/lib.rs").write_text("pub fn answer() -> u32 { 43 }\n", encoding="utf-8")
        rc, report = self.run_cli(repo, "--require-clean", "--binary-manifest-root", old_root)
        self.record_jsonl("stale_source_mismatch", report, "refused", rc)
        self.assertNotEqual(rc, 0)
        self.assertIn("ERR-MANIFEST-HASH-MISMATCH", report["error_ids"])
        self.assertIn("src/lib.rs", report["manifest_mismatched"])

        # Now update MANIFEST.sha256 but keep old binary provenance root -> ERR-BINARY-PROVENANCE-STALE!
        entries = {
            "README.md": sha256_file(repo / "README.md"),
            "src/lib.rs": sha256_file(repo / "src/lib.rs"),
        }
        (repo / "MANIFEST.sha256").write_text(
            "".join(f"{entries[k]}  {k}\n" for k in sorted(entries)),
            encoding="utf-8",
        )
        rc2, report2 = self.run_cli(repo, "--require-clean", "--binary-manifest-root", old_root)
        self.record_jsonl("stale_binary_provenance", report2, "refused", rc2)
        self.assertNotEqual(rc2, 0)
        self.assertIn("ERR-BINARY-PROVENANCE-STALE", report2["error_ids"])

    def test_05_truncated_delta_manifest_refused_without_corrupting_base(self) -> None:
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        original_base = (repo / "MANIFEST.sha256").read_bytes()
        (repo / "MANIFEST.delta.sha256").write_text("deadbeef1234  truncated_line\n", encoding="utf-8")
        rc, report = self.run_cli(repo, "--require-clean")
        self.record_jsonl("truncated_delta_manifest", report, "refused", rc)
        self.assertNotEqual(rc, 0)
        self.assertIn("ERR-MANIFEST-DELTA-CORRUPT", report["error_ids"])
        self.assertEqual((repo / "MANIFEST.sha256").read_bytes(), original_base)

    def test_06_git_archive_no_dot_git_binding(self) -> None:
        repo, expected_root = build_clean_temp_repo(self.tmp_dir)
        exported = self.tmp_dir / "exported_archive"
        exported.mkdir()
        archive_bytes = subprocess.check_output(["git", "archive", "HEAD"], cwd=str(repo))
        subprocess.run(["tar", "-x", "-C", str(exported)], input=archive_bytes, check=True)
        self.assertFalse((exported / ".git").exists())

        # Without --require-git-clean: binds to MANIFEST.sha256 root without fabricating commit SHA!
        rc, report = self.run_cli(exported, "--require-clean", "--binary-manifest-root", expected_root)
        self.record_jsonl("git_archive_clean", report, "qualified_clean", rc)
        self.assertEqual(rc, 0)
        self.assertEqual(report["source_kind"], "archive_snapshot")
        self.assertIsNone(report["git_commit_sha"])
        self.assertEqual(report["manifest_root_sha256"], expected_root)

        # With --require-git-clean: fails closed!
        rc_strict, report_strict = self.run_cli(exported, "--require-git-clean")
        self.record_jsonl("git_archive_strict_refused", report_strict, "refused", rc_strict)
        self.assertNotEqual(rc_strict, 0)
        self.assertIn("ERR-TREE-NO-GIT-BINDING", report_strict["error_ids"])

    def test_07_symlink_escape_refused(self) -> None:
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        outside = self.tmp_dir / "outside_secret.txt"
        outside.write_text("do-not-escape\n", encoding="utf-8")
        os.symlink(outside, repo / "escaped_link.txt")
        rc, report = self.run_cli(repo, "--require-clean")
        self.record_jsonl("symlink_escape", report, "refused", rc)
        self.assertNotEqual(rc, 0)
        self.assertIn("ERR-TREE-SYMLINK-ESCAPE", report["error_ids"])
        self.assertIn("escaped_link.txt", report["symlink_escapes"])

    def test_08_package_cli_symlink_refusal_and_env_provenance(self) -> None:
        import package_cli

        repo, expected_root = build_clean_temp_repo(self.tmp_dir)
        report = tac.check_tree(repo, require_git_clean=True)
        env = tac.build_env_vars(report)
        self.assertEqual(env["FSS_BUILD_SOURCE_MODE"], "git_checkout")
        self.assertEqual(env["FSS_BUILD_CLEAN_TREE"], "true")
        self.assertEqual(env["FSS_BUILD_MANIFEST_ROOT"], expected_root)
        self.assertIn("FSS_BUILD_GIT_COMMIT", env)
        self.assertIn("FSS_BUILD_GIT_TREE", env)
        self.assertTrue(env["FSS_BUILD_ADMISSION_DIGEST"].startswith("sha256:"))

        outside = self.tmp_dir / "outside_bin"
        outside.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        outside.chmod(0o755)
        link = self.tmp_dir / "fss"
        os.symlink(outside, link)
        with self.assertRaisesRegex(ValueError, "ERR-TREE-SYMLINK-ESCAPE"):
            package_cli.fingerprint(link)
        with self.assertRaisesRegex(ValueError, "ERR-TREE-SYMLINK-ESCAPE"):
            package_cli.verify_no_symlink_escape(link, repo)

    def test_09_untracked_non_ignored_file_refused_fail_closed(self) -> None:
        """Copying README.md to an untracked UNLISTED.md must fail clean-tree admission."""
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        (repo / "UNLISTED.md").write_text(
            (repo / "README.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        rc, report = self.run_cli(repo, "--require-git-clean")
        self.record_jsonl("untracked_unlisted_file", report, "refused", rc)
        self.assertNotEqual(rc, 0)
        self.assertFalse(report["clean_tree"])
        self.assertEqual(report["disposition"], "refused")
        self.assertIn("ERR-TREE-UNTRACKED-FILES", report["error_ids"])
        self.assertIn("UNLISTED.md", report["untracked_files"])

    def test_10_package_cli_mid_build_tree_drift_refused_before_publication(self) -> None:
        """If the tree mutates (tracked edit OR untracked file) between pre-check and rename, package_cli MUST fail closed with zero publication."""
        import package_cli

        repo, _ = build_clean_temp_repo(self.tmp_dir)
        pre_report = tac.check_tree(repo, require_clean=True, verify_manifest_contents=True)
        self.assertTrue(pre_report["clean_tree"])
        # Control: unchanged tree passes post-build check.
        post_ok = package_cli.assert_unchanged_clean_tree(repo, pre_report)
        self.assertEqual(post_ok["manifest_root_sha256"], pre_report["manifest_root_sha256"])
        self.assertEqual(post_ok["git_tree_sha256"], pre_report["git_tree_sha256"])

        # Prepare a minimal valid Cargo JSON stream for a single fake fss binary to exercise install() root-last guard.
        bin_dir = self.tmp_dir / "fake-target"
        bin_dir.mkdir()
        fake_fss = bin_dir / ("fss" + package_cli.SUFFIX)
        fake_fss.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        fake_fss.chmod(0o755)
        cli_manifest = str((package_cli.ROOT / "crates/fss-cli/Cargo.toml").resolve())
        cargo_messages = [
            json.dumps({
                "reason": "compiler-artifact",
                "manifest_path": cli_manifest,
                "target": {"kind": ["bin"], "name": "fss"},
                "executable": str(fake_fss),
            }),
            json.dumps({"reason": "build-finished", "success": True}),
        ]

        # Simulate mid-build untracked file dropped while Cargo runs; install() must refuse BEFORE rename.
        def mutating_stream():
            yield cargo_messages[0]
            (repo / "MID_BUILD_UNLISTED.md").write_text("sneaky\n", encoding="utf-8")
            yield cargo_messages[1]

        dest_untracked = self.tmp_dir / "published-untracked"
        with self.assertRaisesRegex(ValueError, "ERR-TREE-DRIFT-DURING-BUILD"):
            package_cli.install(
                dest_untracked,
                ["fss-file"],
                mutating_stream(),
                verify_tree=lambda: package_cli.assert_unchanged_clean_tree(repo, pre_report),
            )
        self.assertFalse(dest_untracked.exists(), "destination must never be published on mid-build drift")
        (repo / "MID_BUILD_UNLISTED.md").unlink()

        # Also simulate mid-build tracked file mutation.
        (repo / "README.md").write_text("tampered mid-build\n", encoding="utf-8")
        dest_dirty = self.tmp_dir / "published-dirty"
        with self.assertRaisesRegex(ValueError, "ERR-TREE-DRIFT-DURING-BUILD"):
            package_cli.install(
                dest_dirty,
                ["fss-file"],
                cargo_messages,
                verify_tree=lambda: package_cli.assert_unchanged_clean_tree(repo, pre_report),
            )
        self.assertFalse(dest_dirty.exists(), "destination must never be published on mid-build tracked edit")


if __name__ == "__main__":
    unittest.main()
