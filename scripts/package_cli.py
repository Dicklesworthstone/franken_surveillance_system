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


def artifacts(lines, required, *, root=ROOT):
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
            manifest = (root / "crates" / OWNERS[name] / "Cargo.toml").resolve()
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


def install(dest, aliases, lines, *, readers=False, verify_tree=None, root=ROOT):
    src_dir = root / "crates/fss-cli/src"
    names = companion_names(src_dir if (src_dir / "multicall.rs").is_file() else ROOT / "crates/fss-cli/src")
    if len(set(aliases)) != len(aliases) or set(aliases).difference(names):
        raise ValueError("unknown or duplicate companion")
    required = {"fss", "fss-mcp"} if readers else {"fss"} if aliases else OWNERS.keys()
    files = artifacts(lines, required, root=root)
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


def build_environment(report, inherited):
    """Do not let an omitted field (e.g. the commit of an archive) survive from a parent."""
    env = {k: v for k, v in inherited.items() if not k.startswith("FSS_BUILD_")}
    env.update(tree_admission_check.build_env_vars(report))
    return env


def check_reader_provenance(report, cli, mcp):
    """Two matching old programs can still disagree with the current simulator."""
    env = tree_admission_check.build_env_vars(report)
    clean = report["clean_tree"]
    binding = "clean_git" if report["source_kind"] == "git_checkout" else "clean_archive"
    expected = dict(schema="fss.build_provenance.v1", source_mode=report["source_kind"],
                    binding_status=binding if clean else "dirty_diagnostic_only",
                    git_commit_sha=report.get("git_commit_sha"),
                    git_tree_sha256=report.get("git_tree_sha256"),
                    manifest_root_sha256=report.get("manifest_root_sha256"),
                    admission_receipt_sha256=env["FSS_BUILD_ADMISSION_DIGEST"])
    if (not isinstance(cli, dict) or not isinstance(mcp, dict) or cli != mcp
            or not expected["manifest_root_sha256"] or cli.get("clean_tree") is not clean
            or mcp.get("clean_tree") is not clean
            or any(key not in cli or cli[key] != value for key, value in expected.items())):
        raise ValueError("ERR-BINARY-PROVENANCE-STALE: reader identities disagree with admission")


def check_all_binary_provenance(report, cli, daemon, mcp):
    """Verify all three shipped binaries (`fss`, `fss-daemon`, `fss-mcp`) agree on exact provenance."""
    check_reader_provenance(report, cli, mcp)
    if not isinstance(daemon, dict) or daemon != cli:
        raise ValueError("ERR-BINARY-PROVENANCE-STALE: fss-daemon provenance disagrees with fss/fss-mcp")


def verify_installed_binaries(dest: Path, report: dict, *, jsonl_path: Path | None = None) -> dict:
    """Reopen all three installed binaries (`fss`, `fss-daemon`, `fss-mcp`), verify their provenance
    matches each other and `report`, and optionally append a bounded redacted JSONL record."""
    probes = (
        ("fss", ["capabilities", "--json"]),
        ("fss-daemon", ["--version", "--json"]),
        ("fss-mcp", ["--version", "--json"]),
    )
    binary_digests = {}
    provenances = {}
    commands = []
    error_id = None
    status = "pass"
    try:
        for name, argv in probes:
            exe = dest / (name + SUFFIX)
            fingerprint(exe)
            binary_digests[name] = "sha256:" + digest(exe)
            commands.append([name, *argv])
            proc = subprocess.run(
                [str(exe), *argv],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                raise ValueError(
                    f"ERR-BINARY-PROVENANCE-STALE: {name} {' '.join(argv)} failed (rc={proc.returncode})"
                )
            parsed = json.loads(proc.stdout)
            prov = parsed.get("buildProvenance") if isinstance(parsed, dict) else None
            if not isinstance(prov, dict):
                raise ValueError(f"ERR-BINARY-PROVENANCE-STALE: {name} omitted buildProvenance")
            provenances[name] = prov
        check_all_binary_provenance(report, provenances["fss"], provenances["fss-daemon"], provenances["fss-mcp"])
    except Exception as exc:
        status = "refused"
        msg = str(exc)
        error_id = "ERR-BINARY-PROVENANCE-STALE" if "PROVENANCE" in msg else "ERR-TREE-PROVENANCE-VERIFY-FAILED"
        record = {
            "schema": "fss.binary_provenance_audit.v1",
            "commands": commands,
            "source_kind": report.get("source_kind"),
            "git_commit_sha": report.get("git_commit_sha"),
            "git_tree_sha256": report.get("git_tree_sha256"),
            "manifest_root_sha256": report.get("manifest_root_sha256"),
            "admission_digest": tree_admission_check.build_env_vars(report)["FSS_BUILD_ADMISSION_DIGEST"],
            "binary_digests": binary_digests,
            "status": status,
            "error_id": error_id,
        }
        if jsonl_path is not None:
            with jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        raise

    record = {
        "schema": "fss.binary_provenance_audit.v1",
        "commands": commands,
        "source_kind": report.get("source_kind"),
        "git_commit_sha": report.get("git_commit_sha"),
        "git_tree_sha256": report.get("git_tree_sha256"),
        "manifest_root_sha256": report.get("manifest_root_sha256"),
        "admission_digest": tree_admission_check.build_env_vars(report)["FSS_BUILD_ADMISSION_DIGEST"],
        "binary_digests": binary_digests,
        "status": status,
        "error_id": error_id,
    }
    if jsonl_path is not None:
        with jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def run_reader_command(dest, aliases, report, command):
    """Compile the simulator under the same admission as its newly installed readers."""
    env = build_environment(report, os.environ)
    env.pop("FSS_MULTICALL_ARGV0", None)
    programs = {name: dest.absolute() / (name + SUFFIX) for name in ["fss", "fss-mcp", *aliases]}
    for name, path in programs.items():
        env["FSS_BIN_" + name.upper().replace("-", "_")] = str(path)
    installed = {path: fingerprint(path) for path in programs.values()}

    def verify():
        current = tree_admission_check.check_tree(ROOT, verify_manifest_contents=True)
        if tree_admission_check.build_env_vars(current) != tree_admission_check.build_env_vars(report):
            raise ValueError("ERR-TREE-DRIFT-DURING-BUILD: reader inputs changed")
        if any(fingerprint(path) != stamp for path, stamp in installed.items()):
            raise ValueError("ERR-BINARY-PROVENANCE-STALE: reader changed during comparison")

    def provenance(name, option):
        result = subprocess.run([programs[name], option, "--json"], env=env, check=True,
                                stdout=subprocess.PIPE, timeout=30)
        data = json.loads(result.stdout)
        return data.get("buildProvenance") if isinstance(data, dict) else None

    verify()
    check_reader_provenance(report, provenance("fss", "capabilities"),
                            provenance("fss-mcp", "--version"))
    print(f"reader admission {env['FSS_BUILD_ADMISSION_DIGEST']} ({report['disposition']})",
          file=sys.stderr, flush=True)
    rc = subprocess.run(command, env=env).returncode
    if rc == 0:
        verify()
    return rc if rc >= 0 else 128 - rc


def build_messages(profile, aliases, readers, *, require_clean=False, pre_report=None, root=ROOT):
    report = pre_report or tree_admission_check.check_tree(
        root,
        require_clean=require_clean,
        verify_manifest_contents=require_clean or readers,
    )
    if require_clean and not report["clean_tree"]:
        raise ValueError(
            f"ERR-TREE-DIRTY: refusing clean packaging on non-clean tree: {report['error_ids']}"
        )
    build_env = build_environment(report, os.environ)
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
    with subprocess.Popen(command, cwd=root, env=build_env, stdout=subprocess.PIPE, encoding="utf-8") as cargo:
        yield from cargo.stdout
        if cargo.wait():
            raise subprocess.CalledProcessError(cargo.returncode, command)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path, help="new directory under an existing trusted parent")
    parser.add_argument("--root", type=Path, default=ROOT,
                        help="source snapshot root to admit and package (defaults to repository root)")
    parser.add_argument("--build", choices=("debug", "release"),
                        help="run Cargo directly, otherwise redirect a completed local Cargo JSON file")
    parser.add_argument("--alias", action="append", default=[],
                        help="for qualification, install fss with only the selected companion names")
    parser.add_argument("--readers", action="store_true",
                        help="install fss and fss-mcp with any explicitly selected companions")
    parser.add_argument("--require-clean", action="store_true",
                        help="refuse packaging unless atomic tree_admission_check passes clean")
    parser.add_argument("--reader-command", action="store_true",
                        help="run a local comparison after --build --readers with the same admission")
    # The child's Cargo and test-harness arguments include their own -- separator.
    # Keep that entire tail opaque to the packaging parser.
    end = argv.index("--reader-command") + 1 if "--reader-command" in argv else len(argv)
    args = parser.parse_args(argv[:end])
    command = argv[end:]
    if args.reader_command and not (args.build and args.readers and command):
        parser.error("--reader-command requires --build, --readers and a command")
    args.reader_command = command
    return args


def main():
    args = parse_args(sys.argv[1:])
    try:
        tree_root = args.root.resolve()
        pre_report = None
        verify_tree = None
        if args.require_clean or args.reader_command:
            pre_report = tree_admission_check.check_tree(
                tree_root,
                require_clean=args.require_clean,
                verify_manifest_contents=True,
            )
        if args.require_clean:
            if not pre_report["clean_tree"]:
                raise ValueError(
                    f"ERR-TREE-DIRTY: refusing clean packaging: {pre_report['error_ids']}"
                )
            verify_tree = lambda: assert_unchanged_clean_tree(tree_root, pre_report)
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
                    root=tree_root,
                ),
                readers=args.readers,
                verify_tree=verify_tree,
                root=tree_root,
            )
            if args.reader_command:
                return run_reader_command(args.dest, args.alias, pre_report, args.reader_command)
        elif stat.S_ISREG(os.fstat(sys.stdin.fileno()).st_mode):
            install(args.dest, args.alias, sys.stdin, readers=args.readers, verify_tree=verify_tree, root=tree_root)
        else:
            raise ValueError("use --build or redirect a completed Cargo JSON file, never a live pipe")
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        print(f"package_cli: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
