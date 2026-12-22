"""RC-53 source binding for the local RC-T36 harness, never a release receipt."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from qualification_receipt import safe_bundle_path

COST = "architecture/operation_cost_registry.toml"
MATRIX = "architecture/release_qualification.json"
INPUTS = (
    "Cargo.lock", "Cargo.toml", "rust-toolchain.toml", COST, MATRIX, "registries/SLOS.md",
    "scripts/check_cargo_tests.py", "scripts/qualification_receipt.py",
    "scripts/e2e/rc_t36_contract.sh", "scripts/rc_t36_evidence.py",
    "crates/fss-qual-sim/src/slo_release_001.rs",
    "crates/fss-qual-sim/tests/slo_release_001_qualification_contract.rs",
)
HARNESS = "slo_release_001_qualification_contract"


def hash_file(path, limit):
    if path is None or path.is_symlink() or not path.is_file():
        raise ValueError("ERR-RC53-INPUT")
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with open(path, "rb", opener=lambda name, mode: os.open(name, mode | flags)) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("ERR-RC53-LIMIT")
        remaining = info.st_size
        digest = hashlib.sha256()
        while remaining:
            chunk = source.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError("ERR-RC53-SOURCE-CHANGED")
            digest.update(chunk)
            remaining -= len(chunk)
        if source.read(1):
            raise ValueError("ERR-RC53-SOURCE-CHANGED")
    return "sha256:" + digest.hexdigest()


def capture(root, anchor="working-tree"):
    names = set(INPUTS)
    for name in (".cargo/config.toml", ".cargo/config"):
        if (root / name).exists():
            names.add(name)
    for path in (root / "crates").rglob("*"):
        if path.is_symlink():
            raise ValueError("ERR-RC53-INPUT")
        if path.is_file() and "__pycache__" not in path.parts:
            names.add(path.relative_to(root).as_posix())
        if len(names) > 32_768:
            raise ValueError("ERR-RC53-LIMIT")
    hashes = {name: hash_file(safe_bundle_path(root, name), 256 << 20) for name in sorted(names)}
    tools = {}
    for tool in ("rustc", "cargo"):
        version = subprocess.run([tool, "-vV"], cwd=root, check=True, capture_output=True,
                                 timeout=15, env={**os.environ, "RUSTUP_AUTO_INSTALL": "0"})
        tools[tool] = "sha256:" + hashlib.sha256(version.stdout).hexdigest()
    jobs = int(os.environ.get("CARGO_BUILD_JOBS", "8"))
    payload = json.dumps([anchor, hashes, tools, jobs], sort_keys=True, separators=(",", ":")).encode()
    return {"basis": "sha256:" + hashlib.sha256(payload).hexdigest(), "anchor": anchor,
            "tools": tools, "files": len(names), "cargoBuildJobs": jobs,
            "inputs": {name: hashes[name] for name in INPUTS}}


def validate(root, binding, rows, executable):
    if capture(root, binding["anchor"]) != binding:
        raise ValueError("ERR-RC53-SOURCE-CHANGED")
    actual = hash_file(executable, 2 << 30)
    if not rows or len({row["case"] for row in rows}) != len(rows):
        raise ValueError("ERR-RC53-DUPLICATE-OR-EMPTY")
    selection = "--working-tree" if binding["anchor"] == "working-tree" else binding["anchor"].removeprefix("git:")
    for row in rows:
        if row.get("replay_command") != "bash scripts/e2e/rc_t36_contract.sh " + selection:
            raise ValueError("ERR-RC53-COMMAND")
        if (row.get("schema") != "fss.rc_t36.stage.v2" or row.get("basis") != binding["basis"]
                or row.get("executable") != actual):
            raise ValueError("ERR-RC53-STALE-EXECUTABLE")
        if (row.get("seed") != 36036 or row["source_digest"] != binding["inputs"][COST]
                or not re.fullmatch("sha256:[a-f0-9]{64}", row["fixture_digest"])):
            raise ValueError("ERR-RC53-INPUT")
        # The rollback case hashes the serialized v2 receipt, not the matrix.
        if (row["case"] != "fsrl_v1_v2_disk_migration_and_rollback"
                and row["fixture_digest"] != binding["inputs"][MATRIX]):
            raise ValueError("ERR-RC53-FIXTURE")
    return actual


def harness(root, target, log):
    # check_cargo_tests performs one discovery and one execution. Require the
    # very same binary for both, inside the selected target directory.
    paths = re.findall(r"^\s*Running tests/" + HARNESS + r"\.rs \((.+)\)$", log, re.M)
    if len(paths) != 2 or paths[0] != paths[1]:
        raise ValueError("ERR-RC53-HARNESS")
    path = (root / paths[0]).absolute()
    target = (root / target).resolve()
    if (not path.is_relative_to(target) or path.resolve() != path
            or not re.fullmatch(HARNESS + r"-[a-f0-9]+(?:\.exe)?", path.name)):
        raise ValueError("ERR-RC53-HARNESS")
    return path


if __name__ == "__main__":
    root, anchor, output = sys.argv[1:]
    binding = capture(Path(root), anchor)
    with Path(output).open("x") as stream:
        json.dump(binding, stream, sort_keys=True)
    print(binding["basis"])
