#!/usr/bin/env python3
"""Install one trusted local Cargo build into a fresh, version-specific directory."""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUFFIX = ".exe" if os.name == "nt" else ""
OWNERS = {"fss": "fss-cli", "fss-mcp": "fss-cli", "fss-daemon": "fss-daemon"}

if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
import tree_admission_check  # noqa: E402


def companion_names(src=ROOT / "crates/fss-cli/src"):
    registry = (src / "multicall.rs").read_text(encoding="utf-8")
    table = (src / "legacy_bins.rs").read_text(encoding="utf-8")
    block = re.search(r"pub const LEGACY_MULTICALL_BINS: .*?= &\[(.*?)\];", registry, re.S)
    names = re.findall(r'^\s*"(fss-[a-z0-9-]+)",', block[1], re.M) if block else []
    dispatch = re.findall(r'^\s*"(fss-[a-z0-9-]+)"\s*=>\s*Some\((\w+)::main\(\)\)', table, re.M)
    if (len(names) != 46 or names != sorted(set(names)) or set(names) & OWNERS.keys()
            or dispatch != [(name, name.replace("-", "_")) for name in names]):
        raise ValueError("companion registry and dispatch must agree on all 46 commands")
    return names


def fingerprint(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"ERR-TREE-SYMLINK-ESCAPE: refusing symlinked binary artifact: {path}")
    if not stat.S_ISREG(info.st_mode) or not info.st_size or not os.access(path, os.X_OK):
        raise ValueError(f"expected nonempty executable: {path}")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def verify_no_symlink_escape(path: Path, boundary: Path) -> None:
    """Fail closed if `path` is a symlink or resolves outside `boundary`."""
    resolved_boundary = boundary.resolve()
    if path.is_symlink():
        raise ValueError(f"ERR-TREE-SYMLINK-ESCAPE: symlink artifact refused: {path}")
    resolved = path.resolve(strict=False)
    try:
        resolved.relative_to(resolved_boundary)
    except ValueError as exc:
        raise ValueError(
            f"ERR-TREE-SYMLINK-ESCAPE: artifact path {path} escapes boundary {boundary}"
        ) from exc


def artifacts(lines, required):
    files = {}
    finished = False
    for line in lines:
        row = json.loads(line)
        if finished or not isinstance(row, dict):
            raise ValueError("invalid Cargo message sequence")
        if row.get("reason") == "build-finished":
            if row.get("success") is not True:
                raise ValueError("Cargo build failed")
            finished = True
        elif row.get("reason") == "compiler-artifact" and row.get("executable"):
            target = row.get("target")
            if not isinstance(target, dict) or target.get("kind") != ["bin"]:
                raise ValueError("expected a binary artifact")
            name = target.get("name")
            if name not in required or name in files:
                raise ValueError(f"unexpected or duplicate binary {name}")
            manifest = ROOT / "crates" / OWNERS[name] / "Cargo.toml"
            path = Path(row["executable"])
            if (Path(row.get("manifest_path", "")).resolve() != manifest
                    or not path.is_absolute() or path.name != name + SUFFIX):
                raise ValueError(f"invalid Cargo executable or owner for {name}")
            files[name] = (path, fingerprint(path))
    if (not finished or files.keys() != required or len({p.parent for p, _ in files.values()}) != 1
            or len({info[:2] for _, info in files.values()}) != len(required)):
        raise ValueError(f"expected a successful Cargo build of {sorted(required)}")
    return files


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assert_unchanged_clean_tree(root: Path, baseline_report: dict) -> dict:
    """Re-verify clean-tree admission immediately before publication rename (root-last TOCTOU guard)."""
    final_report = tree_admission_check.check_tree(
        root,
        require_clean=True,
        verify_manifest_contents=True,
    )
    if not final_report["clean_tree"]:
        raise ValueError(
            f"ERR-TREE-DRIFT-DURING-BUILD: tree became dirty before publication: {final_report['error_ids']}"
        )
    for key in ("source_kind", "git_commit_sha", "git_tree_sha256", "manifest_root_sha256", "manifest_entry_count"):
        if final_report.get(key) != baseline_report.get(key):
            raise ValueError(
                f"ERR-TREE-DRIFT-DURING-BUILD: {key} changed during build/packaging "
                f"(before={baseline_report.get(key)}, after={final_report.get(key)})"
            )
    before_digest = tree_admission_check.build_env_vars(baseline_report)["FSS_BUILD_ADMISSION_DIGEST"]
    after_digest = tree_admission_check.build_env_vars(final_report)["FSS_BUILD_ADMISSION_DIGEST"]
    if after_digest != before_digest:
        raise ValueError(
            f"ERR-TREE-DRIFT-DURING-BUILD: admission digest changed during build/packaging "
            f"(before={before_digest}, after={after_digest})"
        )
    return final_report


def install(dest, aliases, lines, *, readers=False, verify_tree=None):
    names = companion_names()
    if len(set(aliases)) != len(aliases) or set(aliases).difference(names):
        raise ValueError("unknown or duplicate companion")
    required = {"fss", "fss-mcp"} if readers else {"fss"} if aliases else OWNERS.keys()
    files = artifacts(lines, required)
    if os.path.lexists(dest):
        raise FileExistsError(f"destination already exists: {dest}")
    # Copy once per binary so future Cargo builds cannot change installed bytes.
    # Hard links preserve the invoked basename even when callers resolve symlinks.
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".fss-") as temp:
        stage = Path(temp) / "bin"
        stage.mkdir()
        for path, original in files.values():
            if fingerprint(path) != original:
                raise ValueError(f"binary changed since Cargo reported it: {path.name}")
            copy = stage / path.name
            before = digest(path)
            shutil.copyfile(path, copy)
            copy.chmod(0o755)
            if before != digest(copy):
                raise ValueError(f"binary changed during packaging: {path.name}")
            print(f"{before}  {path.name}", file=sys.stderr)
        for name in aliases if readers else aliases or names:
            os.link(stage / ("fss" + SUFFIX), stage / (name + SUFFIX))
        for path, original in files.values():
            if fingerprint(path) != original:
                raise ValueError(f"binary changed during packaging: {path.name}")
        if verify_tree is not None:
            verify_tree()
        if os.path.lexists(dest):
            raise FileExistsError(f"destination already exists: {dest}")
        stage.rename(dest)


def build_messages(profile, aliases, readers, *, require_clean=False, pre_report=None):
    report = pre_report or tree_admission_check.check_tree(
        ROOT,
        require_clean=require_clean,
        verify_manifest_contents=require_clean,
    )
    if require_clean and not report["clean_tree"]:
        raise ValueError(
            f"ERR-TREE-DIRTY: refusing clean packaging on non-clean tree: {report['error_ids']}"
        )
    build_env = {**os.environ, **tree_admission_check.build_env_vars(report)}
    command = ["cargo", "build", "--locked", "--offline", "--message-format=json-render-diagnostics",
               "-p", "fss-cli"]
    if readers:
        command.append("--bins")
    elif aliases:
        command.extend(["--bin", "fss"])
    else:
        command.extend(["-p", "fss-daemon", "--bins"])
    if profile == "release":
        command.append("--release")
    # Exhausting the generator requires both Cargo's JSON completion and a clean exit.
    with subprocess.Popen(command, cwd=ROOT, env=build_env, stdout=subprocess.PIPE, encoding="utf-8") as cargo:
        yield from cargo.stdout
        if cargo.wait():
            raise subprocess.CalledProcessError(cargo.returncode, command)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path, help="new directory under an existing trusted parent")
    parser.add_argument("--build", choices=("debug", "release"),
                        help="run Cargo directly, otherwise redirect a completed local Cargo JSON file")
    parser.add_argument("--alias", action="append", default=[],
                        help="for qualification, install fss with only the selected companion names")
    parser.add_argument("--readers", action="store_true",
                        help="install fss and fss-mcp with any explicitly selected companions")
    parser.add_argument("--require-clean", action="store_true",
                        help="refuse packaging unless atomic tree_admission_check passes clean")
    args = parser.parse_args()
    try:
        pre_report = None
        verify_tree = None
        if args.require_clean:
            pre_report = tree_admission_check.check_tree(
                ROOT,
                require_clean=True,
                verify_manifest_contents=True,
            )
            if not pre_report["clean_tree"]:
                raise ValueError(
                    f"ERR-TREE-DIRTY: refusing clean packaging: {pre_report['error_ids']}"
                )
            verify_tree = lambda: assert_unchanged_clean_tree(ROOT, pre_report)
        if args.build:
            install(
                args.dest,
                args.alias,
                build_messages(
                    args.build,
                    args.alias,
                    args.readers,
                    require_clean=args.require_clean,
                    pre_report=pre_report,
                ),
                readers=args.readers,
                verify_tree=verify_tree,
            )
        elif stat.S_ISREG(os.fstat(sys.stdin.fileno()).st_mode):
            install(args.dest, args.alias, sys.stdin, readers=args.readers, verify_tree=verify_tree)
        else:
            raise ValueError("use --build or redirect a completed Cargo JSON file, never a live pipe")
    except (OSError, ValueError, TypeError, subprocess.CalledProcessError) as error:
        print(f"package_cli: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
