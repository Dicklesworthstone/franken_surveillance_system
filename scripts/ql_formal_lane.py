#!/usr/bin/env python3
"""QL-FORMAL — Real Lean 4 + TLA+ Formal Verification Lane (`RC-18` / `RC-T01`).

Executes actual formal verification toolchains against `proofs/lean4/Formal*.lean`
and `proofs/tla/*.tla`:
  - Lean 4: invokes `elan run <pinned-toolchain> lean <file>` (or `lean <file>`),
    rejects any `sorry` / `sorryAx` or non-standard axiom outside
    `{propext, Classical.choice, Quot.sound}`, and pins SHA-256 digests of every
    checked `.lean` source file and tool output.
  - TLA+: invokes `java -cp <tla2tools.jar> tlc2.TLC -deadlock -config <cfg> <tla>`
    when `tla2tools.jar` is present, and explicitly emits `"toolchain_unavailable"`
    (NEVER `"passed"`) when `tla2tools.jar` or `java` is absent.

Zero external dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

DEFAULT_LEAN_TOOLCHAIN = "leanprover/lean4:v4.32.0"
STANDARD_LEAN_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
SORRY_TOKEN_RE = re.compile(r"\bsorry\b|\bsorryAx\b")
AXIOM_LINE_RE = re.compile(r"depends on axioms:\s*\[([^\]]*)\]")

TLA_TARGETS: tuple[tuple[str, str], ...] = (
    ("RootLastPublication.tla", "RootLastPublication.cfg"),
    ("EffectIdempotency.tla", "EffectIdempotency.cfg"),
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _strip_lean_comments(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        if block_depth == 0 and source[i : i + 2] == "--":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if source[i : i + 2] == "/-":
            block_depth += 1
            i += 2
            continue
        if block_depth > 0 and source[i : i + 2] == "-/":
            block_depth -= 1
            i += 2
            continue
        if block_depth == 0:
            out.append(source[i])
        i += 1
    return "".join(out)


def _find_lean_cmd(toolchain: str) -> list[str] | None:
    elan = shutil.which("elan") or str(Path.home() / ".elan" / "bin" / "elan")
    if Path(elan).is_file() and os.access(elan, os.X_OK):
        chk = subprocess.run(
            [elan, "toolchain", "list"],
            capture_output=True,
            text=True,
            check=False,
        )
        if chk.returncode == 0 and toolchain in chk.stdout:
            return [elan, "run", toolchain, "lean"]
    lean = shutil.which("lean")
    if lean:
        ver = subprocess.run([lean, "--version"], capture_output=True, text=True, check=False)
        if ver.returncode == 0:
            return [lean]
    return None


def _find_tla_jar() -> Path | None:
    candidates: list[Path] = []
    if os.environ.get("TLA2TOOLS_JAR"):
        candidates.append(Path(os.environ["TLA2TOOLS_JAR"]))
    candidates.extend(
        [
            REPO_ROOT / "tools" / "tla2tools.jar",
            Path("/usr/share/java/tla2tools.jar"),
            Path("/opt/tla/tla2tools.jar"),
            Path.home() / ".local" / "share" / "tla2tools.jar",
        ]
    )
    for c in candidates:
        if c.is_file():
            return c
    return None


def _run_lean_verification(
    repo_root: Path,
    toolchain: str,
    commands_log: list[dict[str, Any]],
) -> dict[str, Any]:
    lean_dir = repo_root / "proofs" / "lean4"
    lean_files = sorted(lean_dir.glob("Formal*.lean"))
    if not lean_files:
        return {
            "status": "failed",
            "reason": "no_lean4_proof_files_found",
            "toolchain": toolchain,
            "files": [],
        }

    lean_cmd = _find_lean_cmd(toolchain)
    if lean_cmd is None:
        return {
            "status": "toolchain_unavailable",
            "reason": f"lean4 toolchain {toolchain!r} not installed",
            "toolchain": toolchain,
            "files": [
                {
                    "path": f.relative_to(repo_root).as_posix(),
                    "sha256": sha256_bytes(f.read_bytes()),
                    "status": "toolchain_unavailable",
                }
                for f in lean_files
            ],
        }

    ver_proc = subprocess.run(
        [*lean_cmd, "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    version_str = (ver_proc.stdout or ver_proc.stderr).strip().splitlines()[0] if (ver_proc.stdout or ver_proc.stderr).strip() else "unknown"

    results: list[dict[str, Any]] = []
    all_passed = True
    for lean_file in lean_files:
        rel = lean_file.relative_to(repo_root).as_posix()
        raw_bytes = lean_file.read_bytes()
        file_sha = sha256_bytes(raw_bytes)
        code_only = _strip_lean_comments(raw_bytes.decode("utf-8"))
        sorry_in_source = bool(SORRY_TOKEN_RE.search(code_only))

        t0 = time.monotonic()
        argv = [*lean_cmd, str(lean_file)]
        proc = subprocess.run(
            argv,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        combined = proc.stdout + "\n" + proc.stderr
        sorry_in_output = bool(SORRY_TOKEN_RE.search(combined))

        non_standard_axioms: list[str] = []
        observed_axioms: list[str] = []
        for match in AXIOM_LINE_RE.finditer(combined):
            raw_axioms = [a.strip() for a in match.group(1).split(",") if a.strip()]
            for ax in raw_axioms:
                if ax not in observed_axioms:
                    observed_axioms.append(ax)
                if ax not in STANDARD_LEAN_AXIOMS and ax not in non_standard_axioms:
                    non_standard_axioms.append(ax)

        ok = (
            proc.returncode == 0
            and not sorry_in_source
            and not sorry_in_output
            and not non_standard_axioms
        )
        if not ok:
            all_passed = False

        entry = {
            "path": rel,
            "sha256": file_sha,
            "exitCode": proc.returncode,
            "durationMs": duration_ms,
            "sorryDetected": sorry_in_source or sorry_in_output,
            "observedAxioms": observed_axioms,
            "nonStandardAxioms": non_standard_axioms,
            "stdoutDigest": sha256_bytes(proc.stdout.encode("utf-8")),
            "stderrDigest": sha256_bytes(proc.stderr.encode("utf-8")),
            "status": "passed" if ok else "failed",
        }
        results.append(entry)
        commands_log.append(
            {
                "step": f"lean4:{lean_file.stem}",
                "command": argv,
                "exitCode": proc.returncode,
                "durationMs": duration_ms,
                "status": entry["status"],
                "inputDigest": file_sha,
                "outputDigest": entry["stdoutDigest"],
            }
        )

    return {
        "status": "passed" if all_passed else "failed",
        "toolchain": toolchain,
        "compilerVersion": version_str,
        "checkedCount": len(results),
        "passedCount": sum(1 for r in results if r["status"] == "passed"),
        "files": results,
    }


def _run_tla_verification(
    repo_root: Path,
    commands_log: list[dict[str, Any]],
) -> dict[str, Any]:
    tla_dir = repo_root / "proofs" / "tla"
    java = shutil.which("java")
    jar = _find_tla_jar()

    file_records: list[dict[str, Any]] = []
    if not java or jar is None:
        reason = "java_unavailable" if not java else "tla2tools_jar_unavailable"
        for tla_name, cfg_name in TLA_TARGETS:
            tla_path = tla_dir / tla_name
            file_records.append(
                {
                    "spec": tla_path.relative_to(repo_root).as_posix(),
                    "config": (tla_dir / cfg_name).relative_to(repo_root).as_posix(),
                    "sha256": sha256_bytes(tla_path.read_bytes()) if tla_path.is_file() else "missing",
                    "status": "toolchain_unavailable",
                }
            )
        return {
            "status": "toolchain_unavailable",
            "reason": reason,
            "jarPath": None,
            "models": file_records,
        }

    jar_sha = sha256_bytes(jar.read_bytes())
    all_passed = True
    for tla_name, cfg_name in TLA_TARGETS:
        tla_path = tla_dir / tla_name
        cfg_path = tla_dir / cfg_name
        if not tla_path.is_file() or not cfg_path.is_file():
            all_passed = False
            file_records.append(
                {
                    "spec": tla_path.relative_to(repo_root).as_posix(),
                    "config": cfg_path.relative_to(repo_root).as_posix(),
                    "status": "failed",
                    "reason": "missing_spec_or_cfg",
                }
            )
            continue
        spec_sha = sha256_bytes(tla_path.read_bytes())
        argv = [java, "-cp", str(jar), "tlc2.TLC", "-deadlock", "-config", cfg_name, tla_name]
        t0 = time.monotonic()
        proc = subprocess.run(
            argv,
            cwd=str(tla_dir),
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        ok = proc.returncode == 0 and "Model checking completed. No error has been found." in proc.stdout
        if not ok:
            all_passed = False
        rec = {
            "spec": tla_path.relative_to(repo_root).as_posix(),
            "config": cfg_path.relative_to(repo_root).as_posix(),
            "sha256": spec_sha,
            "exitCode": proc.returncode,
            "durationMs": duration_ms,
            "stdoutDigest": sha256_bytes(proc.stdout.encode("utf-8")),
            "stderrDigest": sha256_bytes(proc.stderr.encode("utf-8")),
            "status": "passed" if ok else "failed",
        }
        file_records.append(rec)
        commands_log.append(
            {
                "step": f"tlc:{tla_path.stem}",
                "command": argv,
                "exitCode": proc.returncode,
                "durationMs": duration_ms,
                "status": rec["status"],
                "inputDigest": spec_sha,
                "outputDigest": rec["stdoutDigest"],
            }
        )

    return {
        "status": "passed" if all_passed else "failed",
        "jarPath": str(jar),
        "jarSha256": jar_sha,
        "models": file_records,
    }


def run_formal_lane(
    repo_root: Path,
    receipt_dir: Path,
    *,
    toolchain: str = DEFAULT_LEAN_TOOLCHAIN,
    allow_tla_unavailable: bool = False,
) -> dict[str, Any]:
    receipt_dir.mkdir(parents=True, exist_ok=True)
    commands_log: list[dict[str, Any]] = []
    started_ms = int(time.time() * 1000)

    lean_report = _run_lean_verification(repo_root, toolchain, commands_log)
    tla_report = _run_tla_verification(repo_root, commands_log)

    if lean_report["status"] == "failed" or tla_report["status"] == "failed":
        overall = "failed"
    elif lean_report["status"] == "toolchain_unavailable":
        overall = "toolchain_unavailable"
    elif tla_report["status"] == "toolchain_unavailable":
        overall = "passed_lean4_only_tla_unavailable" if allow_tla_unavailable else "toolchain_unavailable"
    else:
        overall = "passed"

    git_rev = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip() or "unknown"

    commands_path = receipt_dir / "commands.jsonl"
    commands_bytes = "".join(
        json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in commands_log
    ).encode("utf-8")
    qualification_receipt.atomic_write_bytes(commands_path, commands_bytes)

    receipt = {
        "receiptKind": "ql_formal_001_v1",
        "laneId": "QL-FORMAL-001",
        "gitHead": git_rev,
        "startedAtMs": started_ms,
        "finishedAtMs": int(time.time() * 1000),
        "status": overall,
        "lean4": lean_report,
        "tla": tla_report,
        "commandsJsonl": commands_path.name,
        "commandsJsonlSha256": sha256_bytes(commands_bytes),
    }
    receipt_path = receipt_dir / "formal-qualification-receipt.json"
    qualification_receipt.atomic_write_bytes(
        receipt_path,
        (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Execute real Lean 4 and TLA+ formal qualification (QL-FORMAL-001).")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--receipt-dir", type=Path, required=True)
    parser.add_argument("--lean-toolchain", default=DEFAULT_LEAN_TOOLCHAIN)
    parser.add_argument(
        "--allow-tla-unavailable",
        action="store_true",
        help="Exit 0 when all Lean 4 proofs pass even if tla2tools.jar is absent (still explicitly marks tla as toolchain_unavailable).",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    receipt = run_formal_lane(
        args.repo_root.resolve(),
        args.receipt_dir.resolve(),
        toolchain=args.lean_toolchain,
        allow_tla_unavailable=args.allow_tla_unavailable,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(
            f"QL-FORMAL-001: status={receipt['status']} "
            f"lean4={receipt['lean4']['status']} ({receipt['lean4'].get('passedCount', 0)}/{receipt['lean4'].get('checkedCount', 0)}) "
            f"tla={receipt['tla']['status']}"
        )
    if receipt["status"] == "passed":
        return 0
    if args.allow_tla_unavailable and receipt["status"] == "passed_lean4_only_tla_unavailable":
        return 0
    if receipt["status"] == "toolchain_unavailable":
        return 5
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
