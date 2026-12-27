#!/usr/bin/env python3
"""The one durable writer for qualification receipts and release receipt outputs (fss-1geb3).

Every receipt byte that ``scripts/qualify.sh``, ``scripts/release_qualify.sh``,
``scripts/release_artifacts.py`` (verification.json, STAGE/ARTIFACT_SHA256SUMS.txt, the JSON and
checksum release assets) and ``scripts/claim_proof_bundle_checker.py`` persist goes through
:func:`atomic_write_bytes` (release archives themselves are not receipts):

1. missing parent directories are created one at a time and each new entry is fsynced into its
   parent, so a crash cannot lose the directory that holds a durable receipt;
2. the payload is written to a unique ``.<name>.tmp.*`` file in the target directory whose mode is
   set before the data is fsynced;
3. the temp file is renamed over the target with ``os.replace`` and the directory is fsynced.

A reader therefore sees either the previous complete file or the new complete file, never a
partial one. A crash (SIGKILL, power loss) can leave a ``.<name>.tmp.*`` file behind; its name
never equals ``qualification-receipt.json`` or a proof-bundle suffix, so the repository audit never
reads it as a receipt. The name shape is defined once, as :data:`ATOMIC_TEMP_NAME_RE`;
``release_artifacts.py package`` refuses an artifacts directory that still holds such a file.

Command-line entry points used by the shell scripts (stdlib only):

``prepare-run-dir (--unique BASE | --exact DIR)``
    Creates the per-run receipt directory and exclusively creates its empty ``commands.jsonl``;
    prints the absolute directory. ``--unique`` appends ``-<pid>[-<n>]`` and never reuses an
    existing directory; ``--exact`` refuses (exit 4) a directory that already holds a run's log
    and a path that is (or lies under) a regular file.
``finalize --output ... --records ... --lane ... [...]``
    Builds the qualification receipt from ``commands.jsonl`` and writes it atomically. Any
    malformed record becomes a failed ``corrupt_record`` command and fails the receipt. Prints the
    receipt status.
``capture --output FILE [--merge-stderr] -- COMMAND...``
    Runs COMMAND and atomically writes its stdout (plus stderr with ``--merge-stderr``) to FILE
    only if it exits 0; otherwise FILE is left untouched and the exit status is propagated.
``mkdirs DIR``
    Creates DIR (and missing parents) durably.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

RECORDS_FILENAME = "commands.jsonl"
RECEIPT_SCHEMA = "fss.release_qualification_receipt.v1"
RECEIPT_STATUSES = frozenset({"passed", "failed", "partial", "interrupted"})
COMMAND_STATUSES = frozenset({"passed", "failed", "skipped"})
# Mirrors schemas/release_qualification_receipt.v1.json commands[].outputDigest.
OUTPUT_DIGEST_RE = re.compile(r"^[a-z0-9][a-z0-9:+._-]{7,255}$")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ARGV_ITEM_MAX = 4096
UNIQUE_DIR_ATTEMPTS = 1000
EXIT_RUN_DIR_IN_USE = 4

# The single definition of the atomic writer's same-directory temp-file name (fss-0uofb):
# ``tempfile.mkstemp(prefix=atomic_temp_prefix(name))`` yields ``.<name>.tmp.<random suffix>``.
# Consumers that enumerate a directory the writer targets (release_artifacts.py package) import
# ATOMIC_TEMP_NAME_RE / is_atomic_temp_name instead of re-spelling the pattern. The suffix is
# matched as any non-empty run of non-separator characters rather than mkstemp's current
# 8-character alphabet, so a leftover is recognised regardless of the stdlib's random-name format.
ATOMIC_TEMP_INFIX = ".tmp."
ATOMIC_TEMP_NAME_RE = re.compile(r"\A\.(?P<target>.+)" + re.escape(ATOMIC_TEMP_INFIX) + r"(?P<suffix>[^/\\]+)\Z")


def atomic_temp_prefix(target_name: str) -> str:
    """The ``mkstemp`` prefix atomic_write_bytes uses for a temp file replacing ``target_name``."""
    return f".{target_name}{ATOMIC_TEMP_INFIX}"


def is_atomic_temp_name(name: str) -> bool:
    """True when ``name`` has the shape of an atomic_write_bytes temp file (possibly a crash leftover)."""
    return ATOMIC_TEMP_NAME_RE.fullmatch(name) is not None


def safe_bundle_path(bundle_dir: Path | str, rel: Any) -> Path | None:
    """Resolve a bundle-relative path strictly inside ``bundle_dir``.

    Refuses non-strings, empty paths, NUL bytes, absolute paths, backslash separators,
    self-directory aliases (``.``), ``..`` traversal, and any symlink component.
    """
    if not isinstance(rel, str) or not rel or "\x00" in rel or rel.startswith("/") or "\\" in rel:
        return None
    rel_parts = Path(rel).parts
    if not rel_parts or ".." in rel_parts:
        return None
    bundle_path = Path(bundle_dir)
    if bundle_path.is_symlink():
        return None
    base = bundle_path.resolve()
    walk = base
    for part in rel_parts:
        walk = walk / part
        if walk.is_symlink():
            return None
    cand = walk.resolve()
    if cand == base:
        return None
    try:
        cand.relative_to(base)
    except ValueError:
        return None
    return cand


def compiled_tests_passed(result: Any) -> bool:
    """Require a completed, nonempty Rust test run with consistent integer counters."""
    return (
        isinstance(result, dict) and result.get("verified") is True
        and type(result.get("testsPassed")) is int and result["testsPassed"] > 0
        and all(type(result.get(k)) is int and result[k] == 0
                for k in ("exitCode", "testsFailed", "testsIgnored"))
    )


def read_bundle_bytes(bundle_dir: Path, relative: Path, *, limit: int = 4 * 1024 * 1024) -> bytes:
    """Read one nonempty, bounded regular artifact for parsing and hashing together."""
    path = safe_bundle_path(bundle_dir, relative.as_posix())
    if path is None:
        raise ValueError("invalid artifact path")
    guards = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with open(path, "rb", opener=lambda name, flags: os.open(name, flags | guards)) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("invalid artifact type or size")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("artifact size changed during read")
        return data


# Maps every `scripts/qualify.sh` lane profile name to its canonical lane ID registered in
# `architecture/local_qualification.toml` and `architecture/release_qualification.json`
# (REL-INV-001 bijection). DSR sub-lanes (`custody`, `security`, `perf`, `reference`, `native`)
# also retain their dedicated `QL-CUSTODY-001` / `QL-SECURITY-001` / `QL-PERF-001` /
# `QL-REFERENCE-001` / `QL-NATIVE-001` receipts under `$RECEIPT_DIR/lane-bundle-<stem>/`.
LANE_IDS = {
    "policy": "QL-POLICY-001", "docs": "QL-POLICY-001", "rust": "QL-RUST-001",
    "full": "QL-RUST-001", "lab": "QL-LAB-001", "adapter": "QL-ADAPTER-001",
    "media": "QL-MEDIA-001", "archive": "QL-ARCHIVE-001", "model": "QL-MODEL-001",
    "geometry": "QL-GEOMETRY-001", "threat": "QL-THREAT-001", "agent": "QL-AGENT-001",
    "privacy": "QL-PRIVACY-001",
    "custody": "QL-RELEASE-001", "security": "QL-PRIVACY-001", "perf": "QL-RUST-001",
    "reference": "QL-LAB-001", "native": "QL-RELEASE-001",
    "scale-benchmark": "QL-SCALE-001", "macos-parity": "QL-MACOS-001",
    "linux-native": "QL-LINUX-001", "macos-native": "QL-MACOS-001", "windows-native": "QL-WINDOWS-001",
    "release-preflight": "QL-RELEASE-001", "release": "QL-RELEASE-001",
}

# Dedicated reusable sub-lane identifiers (`docs/LOCAL_QUALIFICATION_WITH_DSR.md`)
# permitted via explicit `--lane-id` when standalone `scripts/lanes/*.sh` scripts emit
# their own per-lane receipts (`*-receipt.json`), keeping `LANE_IDS` strictly aligned
# with `architecture/local_qualification.toml` (REL-INV-001).
SUBLANE_IDS = {
    "custody": "QL-CUSTODY-001",
    "security": "QL-SECURITY-001",
    "perf": "QL-PERF-001",
    "reference": "QL-REFERENCE-001",
    "native": "QL-NATIVE-001",
}


def fsync_directory(path: Path) -> None:
    dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def make_durable_dirs(path: Path | str) -> Path:
    """Creates ``path`` and any missing ancestors, fsyncing each new entry into its parent."""
    target = Path(path).resolve()
    missing: list[Path] = []
    probe = target
    while not probe.is_dir():
        missing.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    for directory in reversed(missing):
        try:
            os.mkdir(directory)
        except FileExistsError:
            if not directory.is_dir():
                raise NotADirectoryError(
                    errno.ENOTDIR, "exists and is not a directory", os.fspath(directory)
                ) from None
            continue
        fsync_directory(directory.parent)
    return target


def _discard_temp(temp_path: Path) -> None:
    """Removes an unrenamed temp file while a write is failing. A removal error other than
    FileNotFoundError is attached to the in-flight exception and logged, never raised in its
    place: the caller must see why the write failed, not why the cleanup failed."""
    original = sys.exc_info()[1]
    try:
        os.unlink(temp_path)
    except FileNotFoundError:
        pass
    except OSError as secondary:
        if original is None:
            raise
        note = f"additionally failed to remove temp file {temp_path}: {secondary!r}"
        # BaseException.add_note is Python >= 3.11; the repository declares no minimum Python
        # version, so on older interpreters the note is only logged (below), never lost silently.
        if hasattr(original, "add_note"):
            original.add_note(note)
        print(f"qualification_receipt: {note}", file=sys.stderr)


def atomic_write_bytes(output_path: Path | str, data: bytes, mode: int = 0o644) -> Path:
    """Durably and atomically replaces ``output_path`` with ``data`` (see module docstring)."""
    raw_str = os.fspath(output_path)
    if isinstance(raw_str, bytes):
        raw_str = os.fsdecode(raw_str)
    if (
        not raw_str
        or raw_str.endswith(("/", "\\"))
        or raw_str in (".", "..")
        or raw_str.endswith(("/.", "/..", "\\.", "\\.."))
        or "\x00" in raw_str
    ):
        raise OSError(errno.EINVAL, "refusing atomic write to empty or directory-only target", raw_str)
    raw_target = Path(output_path)
    if raw_target.name in ("", ".", ".."):
        raise OSError(errno.EINVAL, "refusing atomic write to empty or directory-only target", os.fspath(raw_target))
    if raw_target.is_symlink():
        raise OSError(errno.ELOOP, "refusing atomic write through symlink", os.fspath(raw_target))
    parent = make_durable_dirs(raw_target.parent)
    target = parent / raw_target.name
    if target.is_symlink():
        raise OSError(errno.ELOOP, "refusing atomic write through symlink", os.fspath(target))
    descriptor, temp_name = tempfile.mkstemp(prefix=atomic_temp_prefix(target.name), dir=target.parent)
    temp_path = Path(temp_name)
    replaced = False
    try:
        handle = None
        try:
            os.fchmod(descriptor, mode)
            handle = os.fdopen(descriptor, "wb")
        finally:
            if handle is None:
                os.close(descriptor)
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
        replaced = True
        fsync_directory(target.parent)
    finally:
        if not replaced:
            _discard_temp(temp_path)
    return target


def write_json_atomic(output_path: Path | str, document: Any, *, sort_keys: bool = False) -> Path:
    return atomic_write_bytes(output_path, (json.dumps(document, indent=2, sort_keys=sort_keys) + "\n").encode("utf-8"))


def write_qualification_receipt(output_path: Path | str, receipt: dict[str, Any]) -> Path:
    """Atomically writes a qualification receipt (the only receipt writer in the repository)."""
    return write_json_atomic(output_path, receipt)


def _corrupt_command(raw: bytes) -> dict[str, Any]:
    return {
        "argv": ["corrupt_record"],
        "status": "failed",
        "outputDigest": "sha256:" + hashlib.sha256(raw).hexdigest(),
    }


def _valid_command(row: Any) -> dict[str, Any] | None:
    if not isinstance(row, dict):
        return None
    argv, status, digest = row.get("argv"), row.get("status"), row.get("outputDigest")
    if not isinstance(argv, list) or not argv:
        return None
    if not all(isinstance(item, str) and len(item) <= ARGV_ITEM_MAX for item in argv):
        return None
    if not isinstance(status, str) or status not in COMMAND_STATUSES:
        return None
    if not isinstance(digest, str) or not OUTPUT_DIGEST_RE.fullmatch(digest):
        return None
    return {"argv": argv, "status": status, "outputDigest": digest}


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def load_command_records(records_path: Path | str) -> tuple[list[dict[str, Any]], bool]:
    """Reads ``commands.jsonl``. Returns (commands, any_malformed); every line that is not a
    well-formed command object becomes a failed ``corrupt_record`` command."""
    path = Path(records_path)
    if path.is_symlink():
        return [_corrupt_command(f"symlinked {RECORDS_FILENAME}".encode("utf-8"))], True
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return [], False
    except OSError as exc:
        if exc.errno == getattr(os, "ELOOP", errno.ELOOP):
            return [_corrupt_command(f"symlinked {RECORDS_FILENAME}".encode("utf-8"))], True
        return [_corrupt_command(f"unreadable {RECORDS_FILENAME}: {exc.strerror or exc}".encode("utf-8"))], True
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return [_corrupt_command(f"non-regular {RECORDS_FILENAME}".encode("utf-8"))], True
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw_bytes = handle.read()
    except OSError as exc:
        return [_corrupt_command(f"unreadable {RECORDS_FILENAME}: {exc.strerror or exc}".encode("utf-8"))], True
    finally:
        if fd >= 0:
            os.close(fd)
    commands: list[dict[str, Any]] = []
    malformed = False
    for raw in raw_bytes.split(b"\n"):
        raw = raw.strip()
        if not raw:
            continue
        try:
            command = _valid_command(json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys))
        except (UnicodeDecodeError, ValueError, RecursionError):
            command = None
        if command is None:
            commands.append(_corrupt_command(raw))
            malformed = True
        else:
            commands.append(command)
    return commands, malformed


def checked_policy_run(
    run_dir: Path, source: Path, manifest_root: str, *, archive: bool = False
) -> tuple[str, str]:
    """Check the policy run just invoked by a local driver, including its gate logs.

    Git-free archives have no commit binding. Only an explicitly diagnostic
    consumer can accept that disposition. This is never release evidence.
    """
    raw = read_bundle_bytes(run_dir, Path("qualification-receipt.json"))
    receipt = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    expected = {
        "schema": RECEIPT_SCHEMA, "laneId": LANE_IDS["policy"], "status": "passed",
        "artifactManifestDigest": manifest_root,
        "cargoLockDigest": "sha256:" + hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
    }
    if archive:
        if (source / ".git").exists():
            raise ValueError("expected a Git-free diagnostic archive")
        commit, tree = "unknown00000000", "unknown00000000"
    else:
        commit, tree = subprocess.check_output(
            ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=source, text=True
        ).splitlines()
    expected.update(sourceCommit="git:" + commit, sourceTree="git-tree:" + tree)
    if (not SHA256_DIGEST_RE.fullmatch(manifest_root) or not isinstance(receipt, dict)
            or any(receipt.get(key) != value for key, value in expected.items())):
        raise ValueError("policy run lacks a matching source, manifest, or passing verdict")

    required = {
        "policy": ["python3", "scripts/check-policy.py", "--skip-manifest"],
        "manifest-audit": ["python3", "scripts/manifest_audit.py"],
        "no-zero-cargo-theater": ["python3", "scripts/no_zero_cargo_theater_checker.py"],
        "capacity-preflight": ["python3", str(source / "scripts/capacity_check.py"), "--qualification"],
    }
    entries = []
    seen = set()
    for line in read_bundle_bytes(run_dir, Path(RECORDS_FILENAME)).splitlines():
        row = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        cmd = _valid_command(row)
        if cmd is None or cmd["status"] != "passed":
            raise ValueError("incomplete policy command")
        step = row.get("id")
        if not isinstance(step, str) or not step or step in seen:
            raise ValueError("missing or repeated policy step")
        seen.add(step)
        entries.append(cmd)
        if step not in required:
            continue
        argv = cmd["argv"]
        log = read_bundle_bytes(run_dir, Path(step + ".log"))
        if step == "capacity-preflight":
            capacity = json.loads(log, object_pairs_hook=_no_duplicate_keys)
            if (len(argv) != 5 or not argv[3].isdigit() or not Path(argv[4]).is_absolute()
                    or not isinstance(capacity, dict) or capacity.get("schema") != "fss.capacity_check.v1"
                    or capacity.get("path") != argv[4] or capacity.get("needBytes") != int(argv[3])
                    or capacity.get("state") not in ("sufficient", "unavailable")):
                raise ValueError("invalid capacity check")
            argv = argv[:3]
        if argv != required[step] or cmd["outputDigest"] != "sha256:" + hashlib.sha256(log).hexdigest():
            raise ValueError(f"policy step disagrees with its command or retained output: {step}")
        if step == "manifest-audit":
            roots = [s for s in log.decode().splitlines() if s.startswith("effectiveRoot=")]
            if roots != ["effectiveRoot=" + manifest_root] or b"status=passed" not in log.splitlines():
                raise ValueError("manifest audit disagrees with effective source")
    if entries != receipt.get("commands") or not required.keys() <= seen:
        raise ValueError("policy run is missing required steps or disagrees with its command log")
    return expected["sourceCommit"], "sha256:" + hashlib.sha256(raw).hexdigest()


def build_receipt(
    *,
    commands: list[dict[str, Any]],
    malformed: bool,
    lane: str,
    source_commit: str,
    source_tree: str,
    sibling_digest: str,
    host_digest: str,
    toolchain: str,
    target: str,
    started_ns: int,
    finished_ns: int,
    status: str,
    manifest_root: str,
    cargo_lock: Path,
    lane_id: str | None = None,
) -> dict[str, Any]:
    canonical_lane_id = LANE_IDS[lane]
    allowed_lane_ids = {canonical_lane_id}
    if lane in SUBLANE_IDS:
        allowed_lane_ids.add(SUBLANE_IDS[lane])
    if lane_id is None:
        resolved_lane_id = canonical_lane_id
    elif lane_id in allowed_lane_ids:
        resolved_lane_id = lane_id
    else:
        raise ValueError(f"lane_id {lane_id!r} is not permitted for lane {lane!r} (allowed: {sorted(allowed_lane_ids)})")
    if malformed or status not in RECEIPT_STATUSES:
        status = "failed"
    if not commands:
        commands = [{
            "argv": ["scripts/qualify.sh", "--lane", lane],
            "status": "failed",
            "outputDigest": "sha256:" + hashlib.sha256(b"no-command-record").hexdigest(),
        }]
        status = "failed"
    if status == "passed" and (
        any(not isinstance(command, dict) or command.get("status") not in COMMAND_STATUSES or command.get("status") == "failed" for command in commands)
        or not any(isinstance(command, dict) and command.get("status") == "passed" for command in commands)
    ):
        status = "failed"
    cargo_lock_digest: str | None = None
    if not cargo_lock.is_symlink() and cargo_lock.is_file():
        try:
            cargo_lock_digest = "sha256:" + hashlib.sha256(cargo_lock.read_bytes()).hexdigest()
        except OSError:
            cargo_lock_digest = None
    return {
        "schema": RECEIPT_SCHEMA,
        "receiptId": f"local:{lane}:{source_commit.split(':', 1)[-1][:16]}",
        "laneId": resolved_lane_id,
        "sourceCommit": source_commit,
        "sourceTree": source_tree,
        "siblingClosureDigest": sibling_digest,
        "cargoLockDigest": cargo_lock_digest,
        "toolchain": toolchain[:256],
        "hostIdentity": host_digest,
        "target": target[:256],
        "features": [],
        "commands": commands,
        "artifactManifestDigest": (
            manifest_root
            if isinstance(manifest_root, str) and SHA256_DIGEST_RE.fullmatch(manifest_root)
            else None
        ),
        "startedAt": {"earliestNs": started_ns, "latestNs": started_ns, "clockBasis": "host-realtime"},
        "finishedAt": {"earliestNs": finished_ns, "latestNs": finished_ns, "clockBasis": "host-realtime"},
        "status": status,
    }


def _create_records_file(run_dir: Path) -> None:
    descriptor = os.open(run_dir / RECORDS_FILENAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    fsync_directory(run_dir)


def prepare_unique_run_dir(base: Path | str) -> Path:
    base_path = Path(base).resolve()
    parent = make_durable_dirs(base_path.parent)
    pid = os.getpid()
    for attempt in range(UNIQUE_DIR_ATTEMPTS):
        suffix = f"-{pid}" if attempt == 0 else f"-{pid}-{attempt}"
        candidate = parent / f"{base_path.name}{suffix}"
        try:
            os.mkdir(candidate)
        except FileExistsError:
            continue
        fsync_directory(parent)
        _create_records_file(candidate)
        return candidate
    raise FileExistsError(f"no unused run directory for {base_path} after {UNIQUE_DIR_ATTEMPTS} attempts")


def prepare_exact_run_dir(run_dir: Path | str) -> Path:
    """Raises FileExistsError if ``run_dir`` already holds another run's ``commands.jsonl``."""
    directory = make_durable_dirs(run_dir)
    _create_records_file(directory)
    return directory


def _run_capture(output: str, merge_stderr: bool, command: list[str]) -> int:
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("capture: missing command after --", file=sys.stderr)
        return 2
    try:
        completed = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merge_stderr else None, check=False
        )
    except FileNotFoundError:
        print(f"capture: command not found: {command[0]}", file=sys.stderr)
        return 127
    except PermissionError:
        print(f"capture: command not executable: {command[0]}", file=sys.stderr)
        return 126
    if completed.returncode != 0:
        sys.stderr.buffer.write(completed.stdout)
        sys.stderr.flush()
        print(f"capture: {command[0]} exited {completed.returncode}; {output} left untouched", file=sys.stderr)
        return completed.returncode if completed.returncode > 0 else 128 - completed.returncode
    atomic_write_bytes(output, completed.stdout)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)

    prep = sub.add_parser("prepare-run-dir", help="create a fresh per-run receipt directory")
    group = prep.add_mutually_exclusive_group(required=True)
    group.add_argument("--unique", metavar="BASE")
    group.add_argument("--exact", metavar="DIR")

    fin = sub.add_parser("finalize", help="build and atomically write a qualification receipt")
    fin.add_argument("--output", required=True)
    fin.add_argument("--records", required=True)
    fin.add_argument("--lane", required=True, choices=sorted(LANE_IDS))
    fin.add_argument("--lane-id", default=None, help="optional registered sub-lane ID for standalone lane receipts")
    fin.add_argument("--source-commit", required=True)
    fin.add_argument("--source-tree", required=True)
    fin.add_argument("--sibling-digest", required=True)
    fin.add_argument("--host-digest", required=True)
    fin.add_argument("--toolchain", required=True)
    fin.add_argument("--target", required=True)
    fin.add_argument("--started-ns", required=True, type=int)
    fin.add_argument("--finished-ns", required=True, type=int)
    fin.add_argument("--status", required=True, choices=["passed", "failed", "partial", "interrupted"])
    fin.add_argument("--manifest-root", required=True)
    fin.add_argument("--cargo-lock", default="Cargo.lock")

    cap = sub.add_parser("capture", help="atomically capture a command's output")
    cap.add_argument("--output", required=True)
    cap.add_argument("--merge-stderr", action="store_true")
    cap.add_argument("command", nargs=argparse.REMAINDER)

    mk = sub.add_parser("mkdirs", help="durably create a directory")
    mk.add_argument("directory")

    args = parser.parse_args(argv)
    if args.action == "prepare-run-dir":
        try:
            run_dir = prepare_unique_run_dir(args.unique) if args.unique else prepare_exact_run_dir(args.exact)
        except NotADirectoryError as exc:
            where = args.unique or args.exact
            print(
                f"refusing qualification run directory {where}: {exc.filename} is not a directory "
                f"(it is an existing regular or special file); choose a fresh --receipt-dir",
                file=sys.stderr,
            )
            return EXIT_RUN_DIR_IN_USE
        except FileExistsError as exc:
            where = args.unique or args.exact
            print(
                f"refusing to reuse qualification run directory {where}: it already holds a run's "
                f"{RECORDS_FILENAME} ({exc.strerror or exc}); choose a fresh --receipt-dir",
                file=sys.stderr,
            )
            return EXIT_RUN_DIR_IN_USE
        print(run_dir)
        return 0
    if args.action == "finalize":
        commands, malformed = load_command_records(args.records)
        receipt = build_receipt(
            commands=commands,
            malformed=malformed,
            lane=args.lane,
            source_commit=args.source_commit,
            source_tree=args.source_tree,
            sibling_digest=args.sibling_digest,
            host_digest=args.host_digest,
            toolchain=args.toolchain,
            target=args.target,
            started_ns=args.started_ns,
            finished_ns=args.finished_ns,
            status=args.status,
            manifest_root=args.manifest_root,
            cargo_lock=Path(args.cargo_lock),
            lane_id=args.lane_id,
        )
        write_qualification_receipt(args.output, receipt)
        print(receipt["status"])
        return 0
    if args.action == "capture":
        return _run_capture(args.output, args.merge_stderr, args.command)
    make_durable_dirs(args.directory)
    return 0


if __name__ == "__main__":
    sys.exit(main())
