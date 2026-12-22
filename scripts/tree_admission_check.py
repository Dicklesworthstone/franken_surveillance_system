#!/usr/bin/env python3
"""Atomic pre-qualification clean-tree, manifest, hygiene, symlink, and binary provenance checker (`RC-89`).

Verifies in one atomic deterministic pass:
1. Git cleanliness (`git diff`, `git diff --cached`, zero absent indexed paths from `git ls-files`),
   or honest `archive_snapshot` binding when `.git` is absent (never fabricating a commit SHA;
   refusing if `--require-git-clean` is set).
2. `MANIFEST.sha256` + `MANIFEST.delta.sha256` integrity, zero truncated/corrupt delta lines,
   and exact file-to-manifest SHA-256 verification.
3. Zero stray root database/temp junk (`*.sqlite3*`, `*.db*`, `*.tmp`).
4. Zero symlinks escaping the snapshot root (`ERR-TREE-SYMLINK-ESCAPE`).
5. Optional compile-time binary provenance match (`ERR-BINARY-PROVENANCE-STALE`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  ([^\r\n]+)$")
DELTA_REMOVE_LINE = re.compile(r"^DELETE  ([^\r\n]+)$")
MANIFEST_FILES = {"MANIFEST.sha256", "MANIFEST.delta.sha256"}
ROOT_JUNK_PREFIXES = ("storage.sqlite3",)
ROOT_JUNK_SUFFIXES = (".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".db", ".db-wal", ".db-shm", ".tmp")
EXCLUDED_WALK_DIRS = {
    ".git",
    ".ee",
    ".beads",
    ".claude",
    ".ntm",
    ".pytest_cache",
    ".ruff_cache",
    ".agent_mail.db",
    "target",
    "dist",
    "secrets",
    "credentials",
    "captures",
    "archive-spool",
    "model-cache",
    "qualification-artifacts",
    "node_modules",
    ".next",
}
EXCLUDED_ARCHIVE_PREFIXES = {
    Path("device-fixtures/private"),
    Path("qualification-artifacts"),
    Path("website/node_modules"),
    Path("website/.next"),
    Path("website/out"),
    Path("website/.wrangler"),
    Path("website/.ruff_cache"),
    Path("website/art/estate/assets"),
    Path("website/art/estate/build"),
}


def is_excluded_archive_path(relative: Path) -> bool:
    """Match scripts/manifest_audit.py + explicitly excluded local build outputs (e.g. .rch-target-*)."""
    if not relative.parts:
        return False
    if relative.as_posix() in MANIFEST_FILES:
        return True
    if relative.name == ".DS_Store" or "__pycache__" in relative.parts or relative.suffix in {".pyc", ".pyo"}:
        return True
    top = relative.parts[0]
    if top in EXCLUDED_WALK_DIRS or top.startswith(".rch-target-"):
        return True
    if len(relative.parts) >= 2 and top == "website" and relative.parts[1].startswith(".next"):
        return True
    return any(relative == prefix or prefix in relative.parents for prefix in EXCLUDED_ARCHIVE_PREFIXES)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_git(root: Path, *args: str) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return 127, "", "git executable not found on PATH"
    return proc.returncode, proc.stdout, proc.stderr


def is_root_junk(name: str) -> bool:
    if name in {".agent_mail.db"}:
        return False
    if any(name.startswith(p) for p in ROOT_JUNK_PREFIXES):
        return True
    if any(name.endswith(s) for s in ROOT_JUNK_SUFFIXES):
        return True
    return False


def scan_root_junk(root: Path) -> list[str]:
    junk: list[str] = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if is_root_junk(entry.name):
            junk.append(entry.name)
    return junk


def scan_symlink_escapes(root: Path) -> tuple[list[str], list[str]]:
    resolved_root = root.resolve()
    escapes: list[str] = []
    unreadable: list[str] = []

    def on_walk_error(exc: OSError) -> None:
        bad = getattr(exc, "filename", None)
        if bad:
            try:
                unreadable.append(Path(bad).relative_to(root).as_posix())
            except ValueError:
                unreadable.append(str(bad))
        else:
            unreadable.append(str(exc))

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=on_walk_error):
        cur = Path(dirpath)
        rel_dir = cur.relative_to(root)
        # Prune excluded heavy/metadata directories
        pruned: list[str] = []
        for d in list(dirnames):
            full_d = cur / d
            if full_d.is_symlink():
                try:
                    target = full_d.resolve(strict=False)
                    target.relative_to(resolved_root)
                except ValueError:
                    escapes.append(full_d.relative_to(root).as_posix())
                continue
            rel_child = Path(d) if rel_dir == Path(".") else rel_dir / d
            if (d in EXCLUDED_WALK_DIRS or d.startswith(".rch-target-")) and rel_dir == Path("."):
                continue
            if d in {"node_modules", ".next", "__pycache__"} or is_excluded_archive_path(rel_child):
                continue
            pruned.append(d)
        dirnames[:] = pruned

        for f in filenames:
            full_f = cur / f
            if full_f.is_symlink():
                try:
                    target = full_f.resolve(strict=False)
                    target.relative_to(resolved_root)
                except ValueError:
                    escapes.append(full_f.relative_to(root).as_posix())
    return sorted(set(escapes)), sorted(set(unreadable))


def scan_archive_untracked(root: Path, entries: dict[str, str]) -> tuple[list[str], list[str]]:
    """In archive snapshots (no `.git`), detect non-excluded files missing from MANIFEST.sha256."""
    untracked: list[str] = []
    unreadable: list[str] = []

    def on_walk_error(exc: OSError) -> None:
        bad = getattr(exc, "filename", None)
        if bad:
            try:
                unreadable.append(Path(bad).relative_to(root).as_posix())
            except ValueError:
                unreadable.append(str(bad))
        else:
            unreadable.append(str(exc))

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=on_walk_error):
        cur = Path(dirpath)
        rel_dir = cur.relative_to(root)
        pruned: list[str] = []
        for d in sorted(dirnames):
            full_d = cur / d
            if full_d.is_symlink():
                continue
            rel_child = Path(d) if rel_dir == Path(".") else rel_dir / d
            if is_excluded_archive_path(rel_child):
                continue
            pruned.append(d)
        dirnames[:] = pruned

        for f in sorted(filenames):
            full_f = cur / f
            rel_file = Path(f) if rel_dir == Path(".") else rel_dir / f
            if is_excluded_archive_path(rel_file):
                continue
            if rel_dir == Path(".") and is_root_junk(f):
                continue
            if full_f.is_symlink():
                continue
            rel_posix = rel_file.as_posix()
            if rel_posix not in entries:
                untracked.append(rel_posix)
    return sorted(set(untracked)), sorted(set(unreadable))


def parse_manifest(root: Path) -> tuple[dict[str, str], list[str], list[str], list[str]]:
    errors: list[str] = []
    error_ids: list[str] = []
    unreadable: list[str] = []
    entries: dict[str, str] = {}
    base_path = root / "MANIFEST.sha256"
    delta_path = root / "MANIFEST.delta.sha256"

    if not base_path.is_file():
        errors.append("missing MANIFEST.sha256")
        error_ids.append("ERR-MANIFEST-MISSING")
        return entries, errors, error_ids, unreadable

    try:
        raw_base = base_path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"unreadable MANIFEST.sha256: {exc}")
        error_ids.append("ERR-TREE-UNREADABLE-INPUT")
        unreadable.append("MANIFEST.sha256")
        return entries, errors, error_ids, unreadable

    for lineno, line in enumerate(raw_base.splitlines(), start=1):
        if not line.strip():
            continue
        m = MANIFEST_LINE.match(line)
        if not m:
            errors.append(f"malformed MANIFEST.sha256 line {lineno}")
            error_ids.append("ERR-MANIFEST-CORRUPT")
            return entries, errors, error_ids, unreadable
        digest, rel = m.group(1), m.group(2)
        entries[rel] = digest

    if delta_path.is_file():
        try:
            raw_delta = delta_path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"unreadable MANIFEST.delta.sha256: {exc}")
            error_ids.append("ERR-TREE-UNREADABLE-INPUT")
            unreadable.append("MANIFEST.delta.sha256")
            return entries, errors, error_ids, unreadable
        for lineno, line in enumerate(raw_delta.splitlines(), start=1):
            if not line.strip():
                continue
            m = MANIFEST_LINE.match(line)
            if m:
                entries[m.group(2)] = m.group(1)
                continue
            rm = DELTA_REMOVE_LINE.match(line)
            if rm:
                entries.pop(rm.group(1), None)
                continue
            errors.append(f"malformed or truncated MANIFEST.delta.sha256 line {lineno}: {line!r}")
            error_ids.append("ERR-MANIFEST-DELTA-CORRUPT")
            return entries, errors, error_ids, unreadable

    return entries, errors, error_ids, unreadable


def compute_manifest_root(entries: dict[str, str]) -> str:
    canonical = "".join(f"{entries[k]}  {k}\n" for k in sorted(entries.keys()))
    return "sha256:" + sha256_bytes(canonical.encode("utf-8"))


def verify_manifest_entries(
    root: Path,
    entries: dict[str, str],
    *,
    verify_contents: bool = True,
) -> tuple[list[str], list[str], list[str]]:
    resolved_root = root.resolve()
    missing: list[str] = []
    mismatched: list[str] = []
    unreadable: list[str] = []
    for rel, expected in sorted(entries.items()):
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            missing.append(rel)
            continue
        path = root / rel_path
        try:
            if not path.is_file() or path.is_symlink():
                missing.append(rel)
                continue
            path.resolve().relative_to(resolved_root)
        except ValueError:
            missing.append(rel)
            continue
        except OSError:
            unreadable.append(rel)
            continue
        if verify_contents:
            try:
                actual = sha256_file(path)
            except OSError:
                unreadable.append(rel)
                continue
            if actual != expected:
                mismatched.append(rel)
    return missing, mismatched, unreadable


def check_tree(
    root: Path,
    *,
    require_clean: bool = False,
    require_git_clean: bool = False,
    verify_manifest_contents: bool = True,
    binary_manifest_root: str | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    errors: list[str] = []
    error_ids: list[str] = []
    unreadable_paths: list[str] = []

    has_git = (root / ".git").exists()
    source_kind = "git_checkout" if has_git else "archive_snapshot"
    git_commit_sha: str | None = None
    git_tree_sha256: str | None = None
    staged_changes: list[str] = []
    unstaged_changes: list[str] = []
    untracked_files: list[str] = []
    missing_indexed_paths: list[str] = []
    git_porcelain: list[str] = []

    if has_git:
        git_failed = False
        rc_head, out_head, err_head = run_git(root, "rev-parse", "HEAD")
        if rc_head == 0:
            git_commit_sha = out_head.strip()
        else:
            git_failed = True
            errors.append(f"git rev-parse HEAD failed (rc={rc_head}): {err_head.strip()}")
        rc_tree, out_tree, err_tree = run_git(root, "rev-parse", "HEAD^{tree}")
        if rc_tree == 0:
            git_tree_sha256 = out_tree.strip()
        else:
            git_failed = True
            errors.append(f"git rev-parse HEAD^{{tree}} failed (rc={rc_tree}): {err_tree.strip()}")

        rc_staged, out_staged, err_staged = run_git(root, "diff", "--cached", "--name-only")
        if rc_staged == 0:
            staged_changes = [x for x in out_staged.splitlines() if x.strip()]
        else:
            git_failed = True
            errors.append(f"git diff --cached failed (rc={rc_staged}): {err_staged.strip()}")

        rc_unstaged, out_unstaged, err_unstaged = run_git(root, "diff", "--name-only")
        if rc_unstaged == 0:
            unstaged_changes = [x for x in out_unstaged.splitlines() if x.strip()]
        else:
            git_failed = True
            errors.append(f"git diff failed (rc={rc_unstaged}): {err_unstaged.strip()}")

        rc_untracked, out_untracked, err_untracked = run_git(
            root, "ls-files", "--others", "--exclude-standard"
        )
        if rc_untracked == 0:
            untracked_files = [x for x in out_untracked.splitlines() if x.strip()]
        else:
            git_failed = True
            errors.append(f"git ls-files --others failed (rc={rc_untracked}): {err_untracked.strip()}")

        rc_porcelain, out_porcelain, err_porcelain = run_git(
            root, "status", "--porcelain=v1", "--untracked-files=all"
        )
        if rc_porcelain == 0:
            git_porcelain = [x for x in out_porcelain.splitlines() if x.strip()]
        else:
            git_failed = True
            errors.append(f"git status --porcelain failed (rc={rc_porcelain}): {err_porcelain.strip()}")

        rc_ls, out_ls, err_ls = run_git(root, "ls-files")
        if rc_ls == 0:
            for rel in out_ls.splitlines():
                if rel and not (root / rel).exists():
                    missing_indexed_paths.append(rel)
        else:
            git_failed = True
            errors.append(f"git ls-files failed (rc={rc_ls}): {err_ls.strip()}")

        if git_failed:
            error_ids.append("ERR-TREE-GIT-FAILED")
        if staged_changes or unstaged_changes:
            dirty_sample = ", ".join((staged_changes + unstaged_changes)[:10])
            errors.append(
                f"dirty git working tree ({len(staged_changes)} staged, {len(unstaged_changes)} unstaged): {dirty_sample}"
            )
            error_ids.append("ERR-TREE-DIRTY")
        if untracked_files:
            errors.append(
                f"{len(untracked_files)} untracked file(s) present: {', '.join(untracked_files[:10])}"
            )
            error_ids.append("ERR-TREE-UNTRACKED-FILES")
        if missing_indexed_paths:
            errors.append(f"{len(missing_indexed_paths)} absent git-indexed path(s)")
            error_ids.append("ERR-TREE-ABSENT-INDEXED-PATH")
    else:
        if require_git_clean:
            errors.append("archive snapshot has no .git directory under --require-git-clean")
            error_ids.append("ERR-TREE-NO-GIT-BINDING")

    try:
        root_junk = scan_root_junk(root)
    except OSError as exc:
        root_junk = []
        unreadable_paths.append(".")
        errors.append(f"unreadable snapshot root: {exc}")
        error_ids.append("ERR-TREE-UNREADABLE-INPUT")
    if root_junk:
        errors.append(f"stray root artifacts present: {', '.join(root_junk)}")
        error_ids.append("ERR-TREE-ROOT-JUNK")

    symlink_escapes, walk_unreadable = scan_symlink_escapes(root)
    unreadable_paths.extend(walk_unreadable)
    if symlink_escapes:
        errors.append(f"symlink escape(s) outside snapshot root: {', '.join(symlink_escapes)}")
        error_ids.append("ERR-TREE-SYMLINK-ESCAPE")

    entries, man_errors, man_error_ids, man_unreadable = parse_manifest(root)
    errors.extend(man_errors)
    error_ids.extend(man_error_ids)
    unreadable_paths.extend(man_unreadable)

    manifest_root_sha256 = compute_manifest_root(entries) if entries and not man_errors else None
    manifest_missing: list[str] = []
    manifest_mismatched: list[str] = []
    if entries and not man_errors:
        manifest_missing, manifest_mismatched, entry_unreadable = verify_manifest_entries(
            root, entries, verify_contents=verify_manifest_contents
        )
        unreadable_paths.extend(entry_unreadable)
        if manifest_missing:
            errors.append(f"{len(manifest_missing)} manifest path(s) missing on disk")
            error_ids.append("ERR-MANIFEST-MISSING-FILE")
        if manifest_mismatched:
            errors.append(f"{len(manifest_mismatched)} manifest path(s) failed SHA-256 verification")
            error_ids.append("ERR-MANIFEST-HASH-MISMATCH")
        if not has_git:
            archive_untracked, archive_unreadable = scan_archive_untracked(root, entries)
            unreadable_paths.extend(archive_unreadable)
            if archive_untracked:
                untracked_files = archive_untracked
                errors.append(
                    f"{len(archive_untracked)} unmanifested archive file(s) present: {', '.join(archive_untracked[:10])}"
                )
                error_ids.append("ERR-TREE-UNTRACKED-FILES")

    unreadable_paths = sorted(set(unreadable_paths))
    if unreadable_paths and "ERR-TREE-UNREADABLE-INPUT" not in error_ids:
        errors.append(
            f"{len(unreadable_paths)} unreadable input path(s): {', '.join(unreadable_paths[:10])}"
        )
        error_ids.append("ERR-TREE-UNREADABLE-INPUT")

    if binary_manifest_root is not None:
        if manifest_root_sha256 is None or binary_manifest_root != manifest_root_sha256:
            errors.append(
                f"binary provenance manifest_root {binary_manifest_root} != tree {manifest_root_sha256}"
            )
            error_ids.append("ERR-BINARY-PROVENANCE-STALE")

    clean_tree = len(errors) == 0
    if clean_tree:
        disposition = "qualified_clean"
    elif require_clean or require_git_clean:
        disposition = "refused"
    else:
        disposition = "diagnostic_only"

    elapsed_us = (time.monotonic_ns() - t0) // 1000
    return {
        "schema": "fss.tree_admission_check.v1",
        "source_kind": source_kind,
        "clean_tree": clean_tree,
        "disposition": disposition,
        "git_commit_sha": git_commit_sha,
        "git_tree_sha256": git_tree_sha256,
        "manifest_root_sha256": manifest_root_sha256,
        "binary_provenance_sha256": binary_manifest_root,
        "manifest_entry_count": len(entries),
        "staged_change_count": len(staged_changes),
        "staged_changes": staged_changes[:50],
        "unstaged_change_count": len(unstaged_changes),
        "unstaged_changes": unstaged_changes[:50],
        "untracked_file_count": len(untracked_files),
        "untracked_files": untracked_files[:50],
        "unreadable_paths": unreadable_paths[:50],
        "git_porcelain": git_porcelain[:100],
        "missing_indexed_paths": missing_indexed_paths[:50],
        "manifest_missing": manifest_missing[:50],
        "manifest_mismatched": manifest_mismatched[:50],
        "root_junk_files": root_junk,
        "symlink_escapes": symlink_escapes,
        "error_ids": sorted(set(error_ids)),
        "errors": errors,
        "elapsed_us": elapsed_us,
    }


def emit_repro_pack(repro_dir: Path, report: dict[str, Any]) -> None:
    repro_dir.mkdir(parents=True, exist_ok=True)
    env_payload = (
        json.dumps(
            {
                "tool": "tree_admission_check",
                "python": platform.python_version(),
                "platform": platform.platform(),
                "machine": platform.machine(),
            },
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    repro_lock_payload = (
        json.dumps(
            {
                "source_kind": report["source_kind"],
                "git_commit_sha": report["git_commit_sha"],
                "git_tree_sha256": report["git_tree_sha256"],
                "manifest_root_sha256": report["manifest_root_sha256"],
                "clean_tree": report["clean_tree"],
            },
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    (repro_dir / "env.json").write_bytes(env_payload)
    (repro_dir / "repro.lock").write_bytes(repro_lock_payload)
    manifest_payload = (
        json.dumps(
            {
                "files": [
                    {"path": "env.json", "sha256": "sha256:" + sha256_bytes(env_payload)},
                    {"path": "repro.lock", "sha256": "sha256:" + sha256_bytes(repro_lock_payload)},
                ]
            },
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    (repro_dir / "manifest.json").write_bytes(manifest_payload)


def build_env_vars(report: dict[str, Any]) -> dict[str, str]:
    """Derive deterministic `FSS_BUILD_*` compile-time provenance env vars from a tree report."""
    # Exclude non-deterministic timing (`elapsed_us`) so FSS_BUILD_ADMISSION_DIGEST is reproducible!
    deterministic_report = {k: v for k, v in report.items() if k != "elapsed_us"}
    canonical = json.dumps(deterministic_report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    env: dict[str, str] = {
        "FSS_BUILD_SOURCE_MODE": str(report.get("source_kind") or "unbound"),
        "FSS_BUILD_CLEAN_TREE": "true" if report.get("clean_tree") is True else "false",
        "FSS_BUILD_ADMISSION_DIGEST": "sha256:" + sha256_bytes(canonical),
    }
    if report.get("git_commit_sha"):
        env["FSS_BUILD_GIT_COMMIT"] = str(report["git_commit_sha"])
    if report.get("git_tree_sha256"):
        env["FSS_BUILD_GIT_TREE"] = str(report["git_tree_sha256"])
    if report.get("manifest_root_sha256"):
        env["FSS_BUILD_MANIFEST_ROOT"] = str(report["manifest_root_sha256"])
    return env


def main() -> int:
    parser = argparse.ArgumentParser(description="FSS atomic clean-tree & provenance admission check")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--require-clean", action="store_true")
    parser.add_argument("--require-git-clean", action="store_true")
    parser.add_argument("--skip-content-hash", action="store_true")
    parser.add_argument("--binary-manifest-root", type=str, default=None)
    parser.add_argument("--emit-repro-dir", type=Path, default=None)
    parser.add_argument("--emit-env", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = check_tree(
        args.root.resolve(),
        require_clean=args.require_clean,
        require_git_clean=args.require_git_clean,
        verify_manifest_contents=not args.skip_content_hash,
        binary_manifest_root=args.binary_manifest_root,
    )
    if args.emit_repro_dir is not None:
        emit_repro_pack(args.emit_repro_dir, report)

    if args.emit_env:
        for k, v in sorted(build_env_vars(report).items()):
            print(f"{k}={v}")
    elif args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"disposition={report['disposition']} clean_tree={report['clean_tree']} "
            f"source={report['source_kind']} manifest_root={report['manifest_root_sha256']}"
        )
        for err in report["errors"]:
            print(f"ERROR: {err}", file=sys.stderr)

    if (args.require_clean or args.require_git_clean) and not report["clean_tree"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
