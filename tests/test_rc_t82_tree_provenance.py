#!/usr/bin/env python3
"""Tree and publication contracts for `RC-89` / `RC-T82` in isolated temporary copies.

Git and archive operations use real files. Executable fixtures let us change one identity
at a time or pause a simulated build. Actual shipped binaries need an independent replay.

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
import manifest_audit
import tree_admission_check as tac
from e2e import rc_runner_guard


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe_payloads(report: dict) -> dict[str, dict]:
    prov = {
        "schema": "fss.build_provenance.v1",
        "source_mode": report["source_kind"],
        "clean_tree": True,
        "binding_status": "clean_git" if report["source_kind"] == "git_checkout" else "clean_archive",
        "git_commit_sha": report["git_commit_sha"],
        "git_tree_sha256": report["git_tree_sha256"],
        "manifest_root_sha256": report["manifest_root_sha256"],
        "admission_receipt_sha256": tac.build_env_vars(report)["FSS_BUILD_ADMISSION_DIGEST"],
    }
    return {
        "fss": {"schema": "fss.capabilities.v1", "buildProvenance": prov},
        "fss-daemon": {"schema": "fss.daemon_version.v1", "buildProvenance": prov},
        "fss-mcp": {"schema": "fss.mcp_version.v1", "buildProvenance": prov},
    }


def make_probe_bin(path: Path, payload: dict) -> None:
    encoded = json.dumps(payload, sort_keys=True)
    path.write_text(f"#!/bin/sh\nprintf '%s\\n' '{encoded}'\n", encoding="utf-8")
    path.chmod(0o755)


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
    (repo / "MANIFEST.delta.sha256").write_bytes(b"")

    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "ci@fss.local"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "FSS CI"], cwd=str(repo), check=True)
    subprocess.run(["git", "add", "README.md", "src/lib.rs", "MANIFEST.sha256", "MANIFEST.delta.sha256"],
                   cwd=str(repo), check=True)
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

    def test_11_git_staged_unstaged_nested_untracked_and_ignored_controls(self) -> None:
        """Verify positive Git, ignored artifact, staged-only, unstaged-only, and nested untracked controls."""
        repo, expected_root = build_clean_temp_repo(self.tmp_dir)
        # Add .gitignore to the clean baseline and update MANIFEST.sha256 cleanly.
        (repo / ".gitignore").write_text("ignored_build.log\nignored_dir/\n", encoding="utf-8")
        entries = {
            ".gitignore": sha256_file(repo / ".gitignore"),
            "README.md": sha256_file(repo / "README.md"),
            "src/lib.rs": sha256_file(repo / "src/lib.rs"),
        }
        (repo / "MANIFEST.sha256").write_text(
            "".join(f"{entries[k]}  {k}\n" for k in sorted(entries)),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", ".gitignore", "MANIFEST.sha256"], cwd=str(repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add gitignore"], cwd=str(repo), check=True)
        before_root = tac.compute_manifest_root(entries)

        # Ignored build artifacts MUST NOT dirty clean-tree admission.
        (repo / "ignored_build.log").write_text("ignored build output\n", encoding="utf-8")
        (repo / "ignored_dir").mkdir()
        (repo / "ignored_dir/artifact.o").write_bytes(b"\x7fELF")
        rc_clean, rep_clean = self.run_cli(repo, "--require-git-clean")
        self.record_jsonl("git_ignored_artifacts_clean", rep_clean, "qualified_clean", rc_clean)
        self.assertEqual(rc_clean, 0)
        self.assertTrue(rep_clean["clean_tree"])
        self.assertEqual(rep_clean["manifest_root_sha256"], before_root)
        self.assertEqual(rep_clean["git_porcelain"], [])

        # Nested ordinary untracked file MUST be refused and explicitly named.
        (repo / "src/nested").mkdir()
        (repo / "src/nested/unlisted.rs").write_text("pub fn rogue() {}\n", encoding="utf-8")
        rc_nested, rep_nested = self.run_cli(repo, "--require-git-clean")
        self.record_jsonl("git_nested_untracked", rep_nested, "refused", rc_nested)
        self.assertNotEqual(rc_nested, 0)
        self.assertIn("ERR-TREE-UNTRACKED-FILES", rep_nested["error_ids"])
        self.assertIn("src/nested/unlisted.rs", rep_nested["untracked_files"])
        self.assertTrue(any("src/nested/unlisted.rs" in line for line in rep_nested["git_porcelain"]))
        (repo / "src/nested/unlisted.rs").unlink()
        (repo / "src/nested").rmdir()

        # Unstaged-only modification MUST be refused and named in unstaged_changes & porcelain.
        orig_readme = (repo / "README.md").read_text(encoding="utf-8")
        (repo / "README.md").write_text("# Unstaged Edit\n", encoding="utf-8")
        rc_unstaged, rep_unstaged = self.run_cli(repo, "--require-git-clean")
        self.record_jsonl("git_unstaged_only", rep_unstaged, "refused", rc_unstaged)
        self.assertNotEqual(rc_unstaged, 0)
        self.assertIn("ERR-TREE-DIRTY", rep_unstaged["error_ids"])
        self.assertIn("README.md", rep_unstaged["unstaged_changes"])
        self.assertEqual(rep_unstaged["staged_changes"], [])
        self.assertTrue(any("README.md" in line for line in rep_unstaged["git_porcelain"]))

        # Staged-only modification MUST be refused and named in staged_changes & porcelain.
        subprocess.run(["git", "add", "README.md"], cwd=str(repo), check=True)
        rc_staged, rep_staged = self.run_cli(repo, "--require-git-clean")
        self.record_jsonl("git_staged_only", rep_staged, "refused", rc_staged)
        self.assertNotEqual(rc_staged, 0)
        self.assertIn("ERR-TREE-DIRTY", rep_staged["error_ids"])
        self.assertIn("README.md", rep_staged["staged_changes"])
        self.assertEqual(rep_staged["unstaged_changes"], [])
        self.assertTrue(any("README.md" in line for line in rep_staged["git_porcelain"]))

        # Restore clean state and confirm identical manifest root.
        subprocess.run(["git", "reset", "-q", "HEAD", "README.md"], cwd=str(repo), check=True)
        (repo / "README.md").write_text(orig_readme, encoding="utf-8")
        rc_after, rep_after = self.run_cli(repo, "--require-git-clean")
        self.assertEqual(rc_after, 0)
        self.assertEqual(rep_after["manifest_root_sha256"], before_root)
        self.assertEqual(rep_after["git_porcelain"], [])

    def test_12_archive_untracked_and_excluded_build_outputs(self) -> None:
        """Archive snapshots (no .git) must reject root/nested unmanifested files while distinguishing excluded build dirs."""
        repo, expected_root = build_clean_temp_repo(self.tmp_dir)
        exported = self.tmp_dir / "exported_archive_untracked"
        exported.mkdir()
        archive_bytes = subprocess.check_output(["git", "archive", "HEAD"], cwd=str(repo))
        subprocess.run(["tar", "-x", "-C", str(exported)], input=archive_bytes, check=True)

        # Excluded build outputs (`target/`, `__pycache__/`, `.rch-target-demo/`) remain cleanly ignored.
        (exported / "target/debug").mkdir(parents=True)
        (exported / "target/debug/fss").write_bytes(b"bin")
        (exported / "src/__pycache__").mkdir(parents=True)
        (exported / "src/__pycache__/mod.pyc").write_bytes(b"pyc")
        (exported / ".rch-target-demo").mkdir()
        (exported / ".rch-target-demo/cache.bin").write_bytes(b"rch")
        rc_ok, rep_ok = self.run_cli(exported, "--require-clean")
        self.record_jsonl("archive_excluded_outputs_clean", rep_ok, "qualified_clean", rc_ok)
        self.assertEqual(rc_ok, 0)
        self.assertTrue(rep_ok["clean_tree"])
        self.assertEqual(rep_ok["manifest_root_sha256"], expected_root)

        # Ordinary root and nested unmanifested files in archive MUST be refused and named!
        (exported / "UNLISTED_ARCHIVE.md").write_text("stray\n", encoding="utf-8")
        (exported / "src/nested_unlisted.rs").write_text("pub fn x() {}\n", encoding="utf-8")
        rc_dirty, rep_dirty = self.run_cli(exported, "--require-clean")
        self.record_jsonl("archive_untracked_refused", rep_dirty, "refused", rc_dirty)
        self.assertNotEqual(rc_dirty, 0)
        self.assertFalse(rep_dirty["clean_tree"])
        self.assertIn("ERR-TREE-UNTRACKED-FILES", rep_dirty["error_ids"])
        self.assertIn("UNLISTED_ARCHIVE.md", rep_dirty["untracked_files"])
        self.assertIn("src/nested_unlisted.rs", rep_dirty["untracked_files"])

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "chmod 000 requires non-root POSIX")
    def test_13_unreadable_input_refused_with_typed_diagnostic(self) -> None:
        """Unreadable manifested inputs must fail closed with typed ERR-TREE-UNREADABLE-INPUT."""
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        target = repo / "src/lib.rs"
        target.chmod(0o000)
        try:
            rc, report = self.run_cli(repo, "--require-clean")
        finally:
            target.chmod(0o644)
        self.record_jsonl("unreadable_input", report, "refused", rc)
        self.assertNotEqual(rc, 0)
        self.assertFalse(report["clean_tree"])
        self.assertIn("ERR-TREE-UNREADABLE-INPUT", report["error_ids"])
        self.assertIn("src/lib.rs", report["unreadable_paths"])

    @unittest.skipUnless(os.name == "posix", "requires executable POSIX probe scripts")
    def test_14_second_process_all_three_binaries_provenance_and_jsonl(self) -> None:
        """Install all 3 binaries via package_cli, then verify them from a separate process with redacted JSONL."""
        import package_cli

        repo, _ = build_clean_temp_repo(self.tmp_dir)
        report = tac.check_tree(repo, require_clean=True, verify_manifest_contents=True)
        payloads = probe_payloads(report)
        prov = payloads["fss"]["buildProvenance"]

        bin_src = self.tmp_dir / "built-bins"
        bin_src.mkdir()
        messages = []
        for name, payload in payloads.items():
            exe = bin_src / name
            make_probe_bin(exe, payload)
            owner = "fss-daemon" if name == "fss-daemon" else "fss-cli"
            messages.append(json.dumps({
                "reason": "compiler-artifact",
                "manifest_path": str((package_cli.ROOT / "crates" / owner / "Cargo.toml").resolve()),
                "target": {"kind": ["bin"], "name": name},
                "executable": str(exe),
            }))
        messages.append(json.dumps({"reason": "build-finished", "success": True}))

        dest = self.tmp_dir / "installed-all-three"
        package_cli.install(
            dest,
            [],
            messages,
            verify_tree=lambda: package_cli.assert_unchanged_clean_tree(repo, report),
        )

        # Spawn an independent second Python process to reopen all 3 binaries and write redacted JSONL.
        audit_jsonl = self.tmp_dir / "three_binary_audit.jsonl"
        report_json = self.tmp_dir / "admission_report.json"
        report_json.write_text(json.dumps(report), encoding="utf-8")
        verifier_code = (
            "import json, sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(ROOT / 'scripts')!r}); "
            "import package_cli; "
            "rep = json.loads(Path(sys.argv[1]).read_text()); "
            "rec = package_cli.verify_installed_binaries(Path(sys.argv[2]), rep, jsonl_path=Path(sys.argv[3])); "
            "print(json.dumps(rec, sort_keys=True))"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", verifier_code, str(report_json), str(dest), str(audit_jsonl)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = [json.loads(line) for line in audit_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "pass")
        self.assertEqual(set(rows[0]["binary_digests"].keys()), {"fss", "fss-daemon", "fss-mcp"})
        self.assertEqual(rows[0]["manifest_root_sha256"], report["manifest_root_sha256"])

        # Now tamper ONLY fss-daemon provenance -> second process MUST refuse with ERR-BINARY-PROVENANCE-STALE!
        stale_prov = {**prov, "manifest_root_sha256": "sha256:" + "0" * 64}
        make_probe_bin(dest / "fss-daemon", {"schema": "fss.daemon_version.v1", "buildProvenance": stale_prov})
        proc_bad = subprocess.run(
            [sys.executable, "-B", "-c", verifier_code, str(report_json), str(dest), str(audit_jsonl)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_bad.returncode, 0)
        self.assertIn("ERR-BINARY-PROVENANCE-STALE", proc_bad.stderr)
        rows2 = [json.loads(line) for line in audit_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows2), 2)
        self.assertEqual(rows2[1]["status"], "refused")
        self.assertEqual(rows2[1]["error_id"], "ERR-BINARY-PROVENANCE-STALE")

    @unittest.skipUnless(os.name == "posix", "requires POSIX executable shell stubs")
    def test_15_package_cli_build_and_stdin_paused_mutation_controls(self) -> None:
        """Exercise real package_cli.py --build and stdin completed-message CLI paths with mid-build mutations."""
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        # Create minimal crate manifests so package_cli --root <repo> validates owners cleanly.
        (repo / "crates/fss-cli").mkdir(parents=True)
        (repo / "crates/fss-daemon").mkdir(parents=True)
        (repo / "crates/fss-cli/Cargo.toml").write_text("[package]\nname='fss-cli'\n", encoding="utf-8")
        (repo / "crates/fss-daemon/Cargo.toml").write_text("[package]\nname='fss-daemon'\n", encoding="utf-8")
        entries = {
            "README.md": sha256_file(repo / "README.md"),
            "src/lib.rs": sha256_file(repo / "src/lib.rs"),
            "crates/fss-cli/Cargo.toml": sha256_file(repo / "crates/fss-cli/Cargo.toml"),
            "crates/fss-daemon/Cargo.toml": sha256_file(repo / "crates/fss-daemon/Cargo.toml"),
        }
        (repo / "MANIFEST.sha256").write_text(
            "".join(f"{entries[k]}  {k}\n" for k in sorted(entries)),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add fixture crate manifests"], cwd=str(repo), check=True)

        fake_target = self.tmp_dir / "fake-cargo-out"
        fake_target.mkdir()
        report = tac.check_tree(repo, require_clean=True, verify_manifest_contents=True)
        self.assertTrue(report["clean_tree"])
        payloads = probe_payloads(report)
        msgs = []
        for name, owner in (("fss", "fss-cli"), ("fss-daemon", "fss-daemon"), ("fss-mcp", "fss-cli")):
            exe = fake_target / name
            make_probe_bin(exe, payloads[name])
            msgs.append(json.dumps({
                "reason": "compiler-artifact",
                "manifest_path": str((repo / "crates" / owner / "Cargo.toml").resolve()),
                "target": {"kind": ["bin"], "name": name},
                "executable": str(exe),
            }))
        msgs.append(json.dumps({"reason": "build-finished", "success": True}))
        msg_file = self.tmp_dir / "cargo_messages.jsonl"
        msg_file.write_text("\n".join(msgs) + "\n", encoding="utf-8")

        # 1) Completed-message stdin installation on clean repo succeeds.
        dest_stdin = self.tmp_dir / "install-stdin-clean"
        with msg_file.open("r", encoding="utf-8") as stdin_fh:
            proc_stdin = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"), "--root", str(repo), "--require-clean", str(dest_stdin)],
                stdin=stdin_fh,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc_stdin.returncode, 0, proc_stdin.stderr)
        self.assertTrue((dest_stdin / "fss").is_file())
        self.assertTrue((dest_stdin / "fss-daemon").is_file())
        self.assertTrue((dest_stdin / "fss-mcp").is_file())

        # 2) Fake cargo wrapper that pauses mid-build and mutates 1 untracked file -> --build --require-clean refuses!
        fake_bin = self.tmp_dir / "fake-bin"
        fake_bin.mkdir()
        cargo_untracked = fake_bin / "cargo"
        cargo_untracked.write_text(
            "#!/bin/sh\n"
            f"printf 'mid-build-untracked\\n' > '{repo / 'PAUSED_UNTRACKED.md'}'\n"
            f"cat '{msg_file}'\n",
            encoding="utf-8",
        )
        cargo_untracked.chmod(0o755)
        dest_build_untracked = self.tmp_dir / "install-build-untracked"
        env_fake = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
        proc_u = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"), "--root", str(repo), "--build", "debug", "--require-clean", str(dest_build_untracked)],
            env=env_fake,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_u.returncode, 0)
        self.assertIn("ERR-TREE-DRIFT-DURING-BUILD", proc_u.stderr)
        self.assertFalse(dest_build_untracked.exists())
        (repo / "PAUSED_UNTRACKED.md").unlink()

        # 3) Fake cargo wrapper that pauses mid-build and mutates 1 tracked file -> --build --require-clean refuses!
        orig_readme = (repo / "README.md").read_text(encoding="utf-8")
        cargo_untracked.write_text(
            "#!/bin/sh\n"
            f"printf '# mutated during build\\n' > '{repo / 'README.md'}'\n"
            f"cat '{msg_file}'\n",
            encoding="utf-8",
        )
        dest_build_tracked = self.tmp_dir / "install-build-tracked"
        proc_t = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"), "--root", str(repo), "--build", "debug", "--require-clean", str(dest_build_tracked)],
            env=env_fake,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_t.returncode, 0)
        self.assertIn("ERR-TREE-DRIFT-DURING-BUILD", proc_t.stderr)
        self.assertFalse(dest_build_tracked.exists())
        (repo / "README.md").write_text(orig_readme, encoding="utf-8")

    @unittest.skipUnless(os.name == "posix", "requires executable POSIX probe fixtures")
    def test_16_strict_publication_requires_the_actual_selected_binaries(self) -> None:
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        report = tac.check_tree(repo, require_clean=True, verify_manifest_contents=True)
        self.assertTrue(report["clean_tree"])
        payloads = probe_payloads(report)
        expected = payloads["fss"]["buildProvenance"]
        stale = dict(expected, admission_receipt_sha256="sha256:" + "0" * 64)
        # A clean tree and a successful Cargo stream are identical on both arms.
        # The disconfirming fact must come from the actual staged executable.
        variants = [
            ([], list(payloads), "fss-daemon"),
            (["--readers"], ["fss", "fss-mcp"], "fss-mcp"),
            (["--alias", "fss-file"], ["fss"], "fss"),
        ]
        for flags, selected, probe in variants:
            for arm in ("match", "stale", "all-stale", "wrong-schema", "omitted"):
                if len(selected) == 1 and arm == "all-stale":
                    continue
                with self.subTest(probe=probe, arm=arm):
                    source = self.tmp_dir / f"programs-{probe}-{arm}"
                    source.mkdir()
                    messages = []
                    for name in selected:
                        payload = payloads[name].copy()
                        if arm == "all-stale" or (arm == "stale" and name == probe):
                            payload["buildProvenance"] = stale
                        if name == probe and arm == "wrong-schema":
                            payload["schema"] = "fss.other_command.v1"
                        if name == probe and arm == "omitted":
                            payload.pop("buildProvenance")
                        exe = source / name
                        make_probe_bin(exe, payload)
                        owner = "fss-daemon" if name == "fss-daemon" else "fss-cli"
                        messages.append(json.dumps({
                            "reason": "compiler-artifact",
                            "manifest_path": str(repo / "crates" / owner / "Cargo.toml"),
                            "target": {"kind": ["bin"], "name": name},
                            "executable": str(exe),
                        }))
                    messages.append(json.dumps({"reason": "build-finished", "success": True}))
                    stream = source / "messages.jsonl"
                    stream.write_text("\n".join(messages) + "\n", encoding="utf-8")
                    cargo = source / "cargo"
                    cargo.write_text('#!/bin/sh\ncat "$TEST_CARGO_OUTPUT"\n', encoding="utf-8")
                    cargo.chmod(0o755)
                    env = dict(os.environ, PATH=f"{source}:{os.environ['PATH']}", TEST_CARGO_OUTPUT=str(stream))
                    for mode in ("stdin", "build"):
                        with self.subTest(mode=mode):
                            dest = self.tmp_dir / f"installed-{probe}-{arm}-{mode}"
                            args = [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"),
                                    "--root", str(repo), "--require-clean", *flags, str(dest)]
                            if mode == "build":
                                args.extend(["--build", "debug"])
                            with stream.open("rb") as fh:
                                run = subprocess.run(args, env=env, stdin=fh, capture_output=True,
                                                     text=True, timeout=30, check=False)
                            if arm == "match":
                                self.assertEqual(run.returncode, 0, run.stderr)
                                for name in selected:
                                    self.assertEqual(sha256_file(dest / name), sha256_file(source / name))
                            else:
                                self.assertFalse(dest.exists(), "unverified package became visible")
                                self.assertEqual(run.returncode, 1, run.stderr)
                                self.assertIn("ERR-BINARY-PROVENANCE-STALE", run.stderr)

                    if arm == "match" and probe == "fss-mcp":
                        # A real process must run against this selected root. Checking
                        # the script's own repository would reject this admitted pair.
                        dest = self.tmp_dir / "compared-readers"
                        compared = subprocess.run(
                            [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"),
                             "--root", str(repo), "--require-clean", "--readers", str(dest),
                             "--build", "debug", "--reader-command", sys.executable, "-B", "-c",
                             "import os; print(os.getcwd()); print(os.environ['FSS_BUILD_ADMISSION_DIGEST'])"],
                            env=env, capture_output=True, text=True, timeout=60, check=False,
                        )
                        self.assertEqual(compared.returncode, 0, compared.stderr)
                        self.assertEqual(compared.stdout.splitlines(),
                                         [str(repo.resolve()), expected["admission_receipt_sha256"]])

    @unittest.skipUnless(os.name == "posix", "requires executable POSIX probe fixtures")
    def test_17_tree_change_during_the_last_identity_read_blocks_publication(self) -> None:
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        report = tac.check_tree(repo, require_clean=True, verify_manifest_contents=True)
        self.assertTrue(report["clean_tree"])
        # The probe returns the correct identity. Only the final source read
        # can detect the new file and prevent publication of a clean package.
        exe = self.tmp_dir / "fss"
        payload = json.dumps(probe_payloads(report)["fss"])
        exe.write_text(
            '#!/bin/sh\nprintf "probe\\n" > "$TEST_PROBE_OBSERVATION"\n'
            f"printf '%s\\n' '{payload}'\n", encoding="utf-8",
        )
        exe.chmod(0o755)
        messages = self.tmp_dir / "observed.jsonl"
        artifact = {
            "reason": "compiler-artifact",
            "manifest_path": str(repo / "crates/fss-cli/Cargo.toml"),
            "target": {"kind": ["bin"], "name": "fss"},
            "executable": str(exe),
        }
        messages.write_text(json.dumps(artifact) + '\n{"reason":"build-finished","success":true}\n',
                            encoding="utf-8")
        observation = repo / "probe-observed.txt"
        dest = self.tmp_dir / "unpublished"
        with messages.open("rb") as fh:
            run = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"), "--require-clean",
                 "--root", str(repo), "--alias", "fss-file", str(dest)],
                env=dict(os.environ, TEST_PROBE_OBSERVATION=str(observation)), stdin=fh,
                capture_output=True, text=True, timeout=30, check=False,
            )
        self.assertEqual(observation.read_text(encoding="utf-8"), "probe\n")
        self.assertFalse(dest.exists())
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("ERR-TREE-DRIFT-DURING-BUILD", run.stderr)


    def test_18_identical_git_and_archive_inputs_have_two_stable_roots(self) -> None:
        repo, _ = build_clean_temp_repo(self.tmp_dir)
        names = ["README.md", "src/lib.rs", "src/échantillon 1.txt"]
        (repo / names[-1]).write_bytes(b"added\n")
        rows = [f"{sha256_file(repo / name)}  {name}\n" for name in names]
        expected_binary = "sha256:" + hashlib.sha256("".join(rows).encode()).hexdigest()
        expected_audit = "sha256:" + hashlib.sha256(b"".join(
            hashlib.sha256((repo / name).read_bytes()).digest() + b"\0" + name.encode() + b"\n"
            for name in names
        )).hexdigest()
        self.assertNotEqual(expected_binary, expected_audit)
        for label, base, delta in [
            ("flat", "".join(reversed(rows)), ""),
            ("layered", "0" * 64 + "  README.md\n" + rows[1], rows[2] + rows[0]),
        ]:
            with self.subTest(label=label):
                (repo / "MANIFEST.sha256").write_text(base, encoding="utf-8")
                (repo / "MANIFEST.delta.sha256").write_text(delta, encoding="utf-8")
                subprocess.run(["git", "add", names[-1], "MANIFEST.sha256", "MANIFEST.delta.sha256"],
                               cwd=repo, timeout=15, check=True)
                subprocess.run(["git", "commit", "-q", "-m", label], cwd=repo, timeout=15, check=True)
                commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True, timeout=15).strip()
                self.assertEqual(rc_runner_guard.compute_committed_manifest_root(repo, commit),
                                 (expected_binary, None))
                snapshot = self.tmp_dir / label
                snapshot.mkdir()
                archive = subprocess.check_output(["git", "archive", commit], cwd=repo, timeout=15)
                subprocess.run(["tar", "-x", "-C", str(snapshot)], input=archive, timeout=15, check=True)
                for tree in (repo, snapshot):
                    rc, report = self.run_cli(tree, "--require-clean")
                    self.assertEqual(rc, 0, report["errors"])
                    self.assertEqual(report["git_commit_sha"], commit if tree == repo else None)
                    self.assertEqual(report["manifest_root_sha256"], expected_binary)
                    old_root = manifest_audit.ROOT
                    manifest_audit.ROOT = tree
                    try:
                        audit = manifest_audit.audit(tree / "MANIFEST.sha256", tree / "MANIFEST.delta.sha256")
                    finally:
                        manifest_audit.ROOT = old_root
                    self.assertEqual(audit["effectiveRoot"], expected_audit)
                    self.assertEqual(audit["changedEntries"], int(label == "layered"))
                    self.assertEqual(audit["addedEntries"], int(label == "layered"))

    def test_19_invalid_layers_never_admit_a_clean_package_or_bound_revision(self) -> None:
        row = hashlib.sha256(b"one\n").hexdigest().encode() + b"  a.txt\n"
        stale = b"0" * 64 + b"  a.txt\n"
        for case, base, delta, error in [
            ("no-base", None, row, "ERR-MANIFEST-MISSING"),
            ("no-delta", row, None, "ERR-MANIFEST-MISSING"),
            ("empty", b"\n", b"", "ERR-MANIFEST-CORRUPT"),
            ("duplicate-base", row + row, b"", "ERR-MANIFEST-CORRUPT"),
            ("duplicate-delta", stale, row + row, "ERR-MANIFEST-DELTA-CORRUPT"),
            ("redundant", row, row, "ERR-MANIFEST-DELTA-CORRUPT"),
            ("delete", row, b"DELETE  absent\n", "ERR-MANIFEST-DELTA-CORRUPT"),
            ("alias", row, row.replace(b"a.txt", b"./a.txt"), "ERR-MANIFEST-DELTA-CORRUPT"),
            ("utf8", row, b"\xff", "ERR-TREE-UNREADABLE-INPUT"),
            ("extra-source", row, b"", "ERR-TREE-UNTRACKED-FILES"),
            ("missing-source", row, row.replace(b"a.txt", b"gone"), "ERR-MANIFEST-MISSING-FILE"),
            ("excluded-source", row, row.replace(b"a.txt", b"target/gen"), "ERR-MANIFEST-DELTA-CORRUPT"),
            ("stale", stale, b"", "ERR-MANIFEST-HASH-MISMATCH"),
        ]:
            with self.subTest(case=case):
                repo = self.tmp_dir / case
                repo.mkdir()
                (repo / "a.txt").write_bytes(b"one\n")
                tracked = ["a.txt"]
                if case == "extra-source":
                    (repo / "b.txt").write_bytes(b"two\n")
                    tracked.append("b.txt")
                if case == "excluded-source":
                    (repo / "target").mkdir()
                    (repo / "target/gen").write_bytes(b"one\n")
                    tracked.append("target/gen")
                for path, layer in (("MANIFEST.sha256", base), ("MANIFEST.delta.sha256", delta)):
                    if layer is not None:
                        (repo / path).write_bytes(layer)
                        tracked.append(path)
                before = {name: (repo / name).read_bytes() for name in tracked}
                old_root = manifest_audit.ROOT
                manifest_audit.ROOT = repo
                try:
                    with self.assertRaises(manifest_audit.ManifestError):
                        manifest_audit.audit(repo / "MANIFEST.sha256", repo / "MANIFEST.delta.sha256")
                finally:
                    manifest_audit.ROOT = old_root
                snapshot = tac.check_tree(repo, require_clean=True)
                self.assertIn(error, snapshot["error_ids"], snapshot)
                self.assertEqual(snapshot["disposition"], "refused")
                subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, timeout=15, check=True)
                subprocess.run(["git", "add", "-f", "--", *tracked], cwd=repo, timeout=15, check=True)
                subprocess.run(["git", "-c", "user.email=tests@fss.local", "-c", "user.name=FSS",
                                "commit", "-q", "-m", case], cwd=repo, timeout=15, check=True)
                report = tac.check_tree(repo, require_git_clean=True)
                git_error = "ERR-MANIFEST-UNCOVERED-SOURCE" if case == "extra-source" else error
                self.assertIn(git_error, report["error_ids"], report)
                self.assertEqual(report["disposition"], "refused")
                self.assertFalse(report["git_porcelain"])
                root, reason = rc_runner_guard.compute_committed_manifest_root(repo, report["git_commit_sha"])
                self.assertIsNone(root)
                self.assertIn("ERR-RC-MANIFEST-CORRUPT", reason or "")
                dest = self.tmp_dir / f"unpublished-{case}"
                run = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"), "--require-clean",
                     "--root", str(repo), "--alias", "fss-file", str(dest)],
                    input="", capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(run.returncode, 1)
                self.assertIn(git_error, run.stderr)
                self.assertFalse(dest.exists())
                self.assertEqual(before, {name: (repo / name).read_bytes() for name in tracked})

    @unittest.skipUnless(os.name == "posix", "uses a POSIX executable identity probe")
    def test_20_redundant_delta_after_private_copy_is_never_published(self) -> None:
        # The late change leaves both the bytes of every source and its nominal
        # digest unchanged. Only re-reading the two layers can see the defect.
        repo, root = build_clean_temp_repo(self.tmp_dir)
        archive = self.tmp_dir / "snapshot"
        archive.mkdir()
        packed = subprocess.check_output(["git", "archive", "HEAD"], cwd=repo, timeout=15)
        subprocess.run(["tar", "-x", "-C", str(archive)], input=packed, timeout=15, check=True)
        report = tac.check_tree(archive, require_clean=True)
        self.assertTrue(report["clean_tree"])
        self.assertEqual(report["manifest_root_sha256"], root)
        payload = json.dumps(probe_payloads(report)["fss"])
        exe = self.tmp_dir / "fss"
        exe.write_text(
            '#!/bin/sh\nhead -n 1 "$LAYER_BASE" >> "$LAYER_DELTA" || exit 10\n'
            f"printf '%s\\n' '{payload}'\n", encoding="utf-8",
        )
        exe.chmod(0o755)
        message = {
            "reason": "compiler-artifact",
            "manifest_path": str(archive / "crates/fss-cli/Cargo.toml"),
            "target": {"kind": ["bin"], "name": "fss"},
            "executable": str(exe),
        }
        dest = self.tmp_dir / "unpublished"
        base = archive / "MANIFEST.sha256"
        delta = archive / "MANIFEST.delta.sha256"
        messages = self.tmp_dir / "completed.jsonl"
        messages.write_text(json.dumps(message) + '\n{"reason":"build-finished","success":true}\n',
                            encoding="utf-8")
        with messages.open("rb") as stream:
            run = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts/package_cli.py"), "--root", str(archive),
                 "--require-clean", "--alias", "fss-file", str(dest)],
                env=dict(os.environ, LAYER_BASE=str(base), LAYER_DELTA=str(delta)), stdin=stream,
                capture_output=True, text=True, timeout=30, check=False,
            )
        self.assertEqual(delta.read_bytes(), base.read_bytes().splitlines(keepends=True)[0], run.stderr)
        self.assertFalse(dest.exists())
        self.assertEqual(run.returncode, 1)
        self.assertIn("ERR-TREE-DRIFT-DURING-BUILD", run.stderr)
        self.assertIn("ERR-MANIFEST-DELTA-CORRUPT", run.stderr)

    def test_21_skipped_content_verification_cannot_mint_build_authority(self) -> None:
        repo, expected = build_clean_temp_repo(self.tmp_dir)
        for options, status, disposition in [
            ([], 0, "diagnostic_only"),
            (["--require-clean"], 1, "refused"),
            (["--require-git-clean", "--binary-manifest-root", expected], 1, "refused"),
        ]:
            with self.subTest(options=options):
                rc, report = self.run_cli(repo, "--skip-content-hash", *options)
                self.assertEqual(rc, status)
                self.assertEqual(report["disposition"], disposition)
                self.assertIn("ERR-MANIFEST-CONTENT-UNVERIFIED", report["error_ids"])
                self.assertFalse(report["clean_tree"])
                self.assertEqual(tac.build_env_vars(report)["FSS_BUILD_CLEAN_TREE"], "false")
        valid = tac.check_tree(repo, require_git_clean=True)
        self.assertTrue(valid["clean_tree"])
        self.assertEqual(valid["manifest_root_sha256"], expected)


if __name__ == "__main__":
    unittest.main()
