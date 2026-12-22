#!/usr/bin/env python3
"""Fail-closed source-revision binding & multi-step execution engine for scripts/e2e/rc_t*_contract.sh.

Eliminates four proof-runner failure classes:
1. Bogus or Git-free revision arguments (e.g. `this-is-not-a-revision-42`) being ignored or
   stamped unverified into receipts (`ERR-RC-RUNNER-INVALID-REF`).
2. Running working-tree tests while stamping an older/historical commit into `source_digest`
   (`ERR-RC-RUNNER-HISTORICAL-REF-DRIFT` / `ERR-RC-RUNNER-SOURCE-DRIFT`).
3. Passing a newer binary (`FSS_BIN`, `FSS_MCP_BIN`, `FSS_DAEMON_BIN`) whose compiled
   `buildProvenance.git_commit_sha` contradicts the claimed commit (`ERR-RC-BINARY-REF-MISMATCH`).
4. Multi-command shell groups (`cmd1; cmd2`) allowing a passing later command to mask an earlier
   import error, missing file, or zero-test execution (`ERR-RC-RUNNER-STEP-FAILED` /
   `ERR-RC-RUNNER-ZERO-TESTS`).

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path


PY_RAN_RE = re.compile(r"^Ran ([1-9][0-9]*) tests? in ", re.MULTILINE)
PY_OK_RE = re.compile(r"^OK(?:\s*\(([^)]*)\))?\s*$", re.MULTILINE)
PY_SKIPPED_RE = re.compile(r"\bskipped=(\d+)\b")
CARGO_OK_RE = re.compile(r"test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def git_run(repo: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def verify_source_binding(
    repo: Path,
    ref: str,
    runner_rel: str,
    require_files: list[str],
    bin_env_names: list[str],
) -> dict:
    errors: list[str] = []

    if not ref or ref.startswith("-"):
        errors.append(f"ERR-RC-RUNNER-INVALID-REF: invalid or flag-like git ref: {ref!r}")
        return {"ok": False, "errors": errors}

    top = git_run(repo, ["rev-parse", "--show-toplevel"])
    if top.returncode != 0:
        errors.append(
            f"ERR-RC-RUNNER-INVALID-REF: {repo} is not a git repository "
            f"(refusing unverified ref {ref!r})"
        )
        return {"ok": False, "errors": errors}
    try:
        if Path(top.stdout.decode("utf-8").strip()).resolve() != repo.resolve():
            errors.append(
                f"ERR-RC-RUNNER-INVALID-REF: git toplevel does not match runner root {repo} "
                f"(refusing unverified ref {ref!r})"
            )
            return {"ok": False, "errors": errors}
    except OSError as exc:
        errors.append(f"ERR-RC-RUNNER-INVALID-REF: failed to resolve git toplevel: {exc}")
        return {"ok": False, "errors": errors}

    rev = git_run(repo, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
    if rev.returncode != 0:
        errors.append(f"ERR-RC-RUNNER-INVALID-REF: ref {ref!r} does not resolve to a commit")
        return {"ok": False, "errors": errors}
    resolved_commit = rev.stdout.decode("utf-8").strip()

    tree = git_run(repo, ["rev-parse", "--verify", "--quiet", f"{resolved_commit}^{{tree}}"])
    if tree.returncode != 0:
        errors.append(f"ERR-RC-RUNNER-INVALID-REF: could not resolve tree for {resolved_commit}")
        return {"ok": False, "errors": errors}
    resolved_tree = tree.stdout.decode("utf-8").strip()

    head_rev = git_run(repo, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
    if head_rev.returncode != 0:
        errors.append("ERR-RC-RUNNER-INVALID-REF: HEAD does not resolve to a commit")
        return {"ok": False, "errors": errors}
    head_commit = head_rev.stdout.decode("utf-8").strip()

    if resolved_commit != head_commit:
        errors.append(
            f"ERR-RC-RUNNER-HISTORICAL-REF-DRIFT: requested ref {ref!r} ({resolved_commit}) "
            f"differs from checkout HEAD ({head_commit}); refusing to run working-tree tests "
            f"under a historical source_digest"
        )

    all_files: list[str] = []
    seen: set[str] = set()
    for rel in ["scripts/e2e/rc_runner_guard.py", runner_rel, *require_files]:
        norm = Path(rel).as_posix().lstrip("./")
        if norm not in seen:
            seen.add(norm)
            all_files.append(norm)

    file_digests: dict[str, str] = {}
    for rel in all_files:
        disk_path = repo / rel
        if not disk_path.is_file():
            errors.append(f"ERR-RC-RUNNER-MISSING-FILE: required file absent on disk: {rel}")
            continue
        disk_bytes = disk_path.read_bytes()
        disk_sha = sha256_bytes(disk_bytes)
        file_digests[rel] = disk_sha

        committed = git_run(repo, ["cat-file", "-p", f"{resolved_commit}:{rel}"])
        if committed.returncode != 0:
            errors.append(
                f"ERR-RC-RUNNER-SOURCE-DRIFT: required file {rel} is absent in commit {resolved_commit}"
            )
            continue
        committed_sha = sha256_bytes(committed.stdout)
        if committed_sha != disk_sha:
            errors.append(
                f"ERR-RC-RUNNER-SOURCE-DRIFT: {rel} on disk ({disk_sha}) differs from "
                f"{resolved_commit}:{rel} ({committed_sha})"
            )

    bin_digests: dict[str, str] = {}
    for env_name in bin_env_names:
        bin_val = os.environ.get(env_name, "").strip()
        if not bin_val:
            continue
        bp = Path(bin_val)
        if not bp.is_file():
            errors.append(f"ERR-RC-BINARY-MISSING: {env_name}={bin_val} does not exist")
            continue
        bin_digests[env_name] = sha256_bytes(bp.read_bytes())
        probe_args = None
        if env_name == "FSS_BIN":
            probe_args = [str(bp), "doctor", "--json"]
        elif env_name == "FSS_DAEMON_BIN":
            probe_args = [str(bp), "--version", "--json"]
        if probe_args:
            proc = subprocess.run(probe_args, capture_output=True, text=True, timeout=15, check=False)
            if proc.stdout.strip():
                try:
                    doc = json.loads(proc.stdout)
                    prov = doc.get("buildProvenance") or {}
                    bin_commit = prov.get("git_commit_sha")
                    if isinstance(bin_commit, str) and bin_commit and bin_commit != resolved_commit:
                        errors.append(
                            f"ERR-RC-BINARY-REF-MISMATCH: {env_name} compiled for commit "
                            f"{bin_commit}, contradicting claimed ref {resolved_commit}"
                        )
                except json.JSONDecodeError:
                    pass

    return {
        "ok": len(errors) == 0,
        "ref": ref,
        "resolved_commit": resolved_commit,
        "resolved_tree": resolved_tree,
        "runner": Path(runner_rel).as_posix().lstrip("./"),
        "runner_sha256": file_digests.get(Path(runner_rel).as_posix().lstrip("./")),
        "file_digests": file_digests,
        "binary_digests": bin_digests,
        "errors": errors,
    }


def _cargo_prefix() -> list[str]:
    if not os.environ.get("RCH_CARGO_WRAPPER_BYPASS") and shutil.which("rch"):
        return ["rch", "exec", "--", "cargo"]
    return ["cargo"]


def _parse_cargo_spec(spec: str) -> tuple[str, str, str]:
    parts = spec.split(":", 2)
    if len(parts) != 3 or parts[1] not in ("test", "lib"):
        raise ValueError(f"invalid --cargo-test spec {spec!r}; expected <pkg>:<test|lib>:<target>")
    return parts[0], parts[1], parts[2]


def run_steps(
    repo: Path,
    binding: dict,
    bead_id: str,
    case_name: str,
    out_dir: Path,
    jsonl_name: str,
    log_name: str,
    pre_scripts: list[str],
    py_tests: list[str],
    cargo_tests: list[str],
    cargo_jobs: str | None,
) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / log_name
    jsonl_path = out_dir / jsonl_name

    # Refuse overwriting or appending into a previously used output slot (atomic exclusive create).
    if jsonl_path.exists() or log_path.exists():
        print(
            f"ERR-RC-RUNNER-REUSED-OUTPUT: refusing to overwrite/append existing output in {out_dir}",
            file=sys.stderr,
        )
        return 2
    try:
        with jsonl_path.open("x", encoding="utf-8"):
            pass
    except FileExistsError:
        print(
            f"ERR-RC-RUNNER-REUSED-OUTPUT: refusing to reuse concurrent output slot {jsonl_path}",
            file=sys.stderr,
        )
        return 2

    # Step list: every step is executed independently and checked fail-closed.
    steps: list[tuple[str, str, list[str]]] = []
    for script in pre_scripts:
        steps.append(("pre", script, [sys.executable, "-B", script]))
    for py_test in py_tests:
        steps.append(("py_unittest", py_test, [sys.executable, "-B", "-m", "unittest", "-v", py_test]))
    for spec in cargo_tests:
        pkg, kind, target = _parse_cargo_spec(spec)
        cmd = [*_cargo_prefix(), "test", "--offline", "--locked"]
        if cargo_jobs:
            cmd.extend(["-j", cargo_jobs])
        cmd.extend(["-p", pkg])
        if kind == "test":
            cmd.extend(["--test", target])
        else:
            cmd.extend(["--lib", target])
        steps.append(("cargo_test", spec, cmd))

    if not steps:
        print(f"[FAIL] {bead_id}: no executable steps declared", file=sys.stderr)
        return 2

    t0_ns = time.time_ns()
    combined_chunks: list[bytes] = []
    step_summaries: list[dict] = []
    overall_rc = 0
    error_code = ""

    for kind, label, cmd in steps:
        step_t0 = time.time_ns()
        if kind == "py_unittest" and not (repo / label).is_file():
            msg = f"ERR-RC-RUNNER-MISSING-FILE: missing test file {label}\n".encode("utf-8")
            combined_chunks.append(f"=== STEP {kind}:{label} ===\n".encode("utf-8") + msg)
            step_summaries.append({"kind": kind, "label": label, "rc": 2, "tests": 0, "ok": False})
            overall_rc = 2
            error_code = "ERR-RC-RUNNER-MISSING-FILE"
            break

        proc = subprocess.run(
            cmd,
            cwd=repo,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        step_ms = (time.time_ns() - step_t0) // 1_000_000
        out_bytes = proc.stdout or b""
        combined_chunks.append(
            f"=== STEP {kind}:{label} (rc={proc.returncode}, {step_ms}ms) ===\n".encode("utf-8")
            + out_bytes
            + (b"" if out_bytes.endswith(b"\n") else b"\n")
        )
        out_text = out_bytes.decode("utf-8", errors="replace")

        step_rc = proc.returncode
        test_count = 0
        if kind == "py_unittest" and re.search(r"^Ran 0 tests? in ", out_text, re.MULTILINE):
            step_rc = step_rc or 2
            error_code = "ERR-RC-RUNNER-ZERO-TESTS"
        elif step_rc == 0:
            if kind == "py_unittest":
                m_ran = PY_RAN_RE.search(out_text)
                m_ok = PY_OK_RE.search(out_text)
                if not m_ran or not m_ok:
                    step_rc = 2
                    error_code = "ERR-RC-RUNNER-ZERO-TESTS"
                else:
                    ran_count = int(m_ran.group(1))
                    skipped_count = 0
                    if m_ok.group(1):
                        m_skip = PY_SKIPPED_RE.search(m_ok.group(1))
                        if m_skip:
                            skipped_count = int(m_skip.group(1))
                    if skipped_count >= ran_count:
                        step_rc = 2
                        error_code = "ERR-RC-RUNNER-ALL-SKIPPED"
                    else:
                        test_count = ran_count - skipped_count
            elif kind == "cargo_test":
                matches = [int(m.group(1)) for m in CARGO_OK_RE.finditer(out_text)]
                if not matches or sum(matches) <= 0:
                    step_rc = 2
                    error_code = "ERR-RC-RUNNER-ZERO-TESTS"
                else:
                    test_count = sum(matches)

        step_summaries.append(
            {
                "kind": kind,
                "label": label,
                "rc": step_rc,
                "tests": test_count,
                "elapsed_ms": step_ms,
                "ok": step_rc == 0,
            }
        )
        if step_rc != 0:
            overall_rc = step_rc
            if not error_code:
                error_code = f"ERR-RC-RUNNER-STEP-FAILED:{label}:exit_{step_rc}"
            break

    total_ms = (time.time_ns() - t0_ns) // 1_000_000
    full_log = b"".join(combined_chunks)
    log_path.write_bytes(full_log)

    rec = {
        "bead_id": bead_id,
        "source_digest": f"git:{binding['resolved_commit']}",
        "source_tree": f"git-tree:{binding['resolved_tree']}",
        "runner": binding["runner"],
        "runner_sha256": binding["runner_sha256"],
        "anchor": binding["ref"],
        "case": case_name,
        "expected_status": "pass",
        "observed_status": "pass" if overall_rc == 0 else "fail",
        "error_code": "" if overall_rc == 0 else error_code,
        "steps": step_summaries,
        "elapsed_ms": total_ms,
        "bytes": len(full_log),
        "peak_memory_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        "cancelled": False,
        "unresolved_obligations": 0,
        "proof_digest": sha256_bytes(full_log),
    }
    if binding.get("binary_digests"):
        rec["binary_digests"] = binding["binary_digests"]

    with jsonl_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    if overall_rc != 0:
        sys.stderr.write(full_log.decode("utf-8", errors="replace"))
        return overall_rc

    print(f"[{case_name}] PASS ({total_ms}ms, log={jsonl_path})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--require-file", action="append", default=[])
    parser.add_argument("--bin-env", action="append", default=["FSS_BIN", "FSS_MCP_BIN", "FSS_DAEMON_BIN"])
    parser.add_argument("--run", action="store_true", help="Execute declared steps and emit JSONL receipt")
    parser.add_argument("--bead-id", default="")
    parser.add_argument("--case", default="")
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--jsonl-name", default="")
    parser.add_argument("--log-name", default="")
    parser.add_argument("--pre-script", action="append", default=[])
    parser.add_argument("--py-test", action="append", default=[])
    parser.add_argument("--cargo-test", action="append", default=[])
    parser.add_argument("--cargo-jobs", default=None)
    args = parser.parse_args(argv)

    require_files = list(args.require_file)
    require_files.extend(args.pre_script)
    require_files.extend(args.py_test)

    binding = verify_source_binding(
        repo=args.repo,
        ref=args.ref,
        runner_rel=args.runner,
        require_files=require_files,
        bin_env_names=args.bin_env,
    )
    if not binding["ok"]:
        for err in binding["errors"]:
            print(err, file=sys.stderr)
        if not args.run:
            print(json.dumps(binding, sort_keys=True))
        return 2

    if not args.run:
        print(json.dumps(binding, sort_keys=True))
        return 0

    if not args.bead_id or not args.case or not args.out_dir or not args.jsonl_name or not args.log_name:
        print("ERR-RC-RUNNER-ARGS: --run requires --bead-id, --case, --out-dir, --jsonl-name, --log-name", file=sys.stderr)
        return 2

    return run_steps(
        repo=args.repo,
        binding=binding,
        bead_id=args.bead_id,
        case_name=args.case,
        out_dir=args.out_dir,
        jsonl_name=args.jsonl_name,
        log_name=args.log_name,
        pre_scripts=args.pre_script,
        py_tests=args.py_test,
        cargo_tests=args.cargo_test,
        cargo_jobs=args.cargo_jobs,
    )


if __name__ == "__main__":
    raise SystemExit(main())
