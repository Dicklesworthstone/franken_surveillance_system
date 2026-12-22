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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import manifest_audit  # noqa: E402


PY_RAN_RE = re.compile(r"^Ran ([1-9][0-9]*) tests? in ", re.MULTILINE)
PY_OK_RE = re.compile(r"^OK(?:\s*\(([^)]*)\))?\s*$", re.MULTILINE)
PY_SKIPPED_RE = re.compile(r"\bskipped=(\d+)\b")
CARGO_OK_RE = re.compile(r"test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;")

ENV_TO_BIN_NAME = {
    "FSS_BIN": "fss",
    "FSS_MCP_BIN": "fss-mcp",
    "FSS_DAEMON_BIN": "fss-daemon",
}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def git_run(repo: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def verify_committed_blobs(repo: Path, objects: dict[str, bytes], entries: dict[str, str]) -> None:
    """Read exact blob IDs in one Git process, with at most one request outstanding."""
    with subprocess.Popen(
        ["git", "-C", str(repo), "--no-replace-objects", "cat-file", "--batch"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as proc:
        assert proc.stdin is not None and proc.stdout is not None
        for path, expected in sorted(entries.items()):
            oid = objects[path]
            proc.stdin.write(oid + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline(160).split()
            if len(header) != 3 or header[:2] != [oid, b"blob"] or not header[2].isdigit():
                raise ValueError(f"unreadable committed blob: {path}")
            remaining = int(header[2])
            digest = hashlib.sha256()
            while remaining:
                chunk = proc.stdout.read(min(remaining, 64 * 1024))
                if not chunk:
                    raise ValueError(f"truncated committed blob: {path}")
                digest.update(chunk)
                remaining -= len(chunk)
            if proc.stdout.read(1) != b"\n" or digest.hexdigest() != expected:
                raise ValueError(f"committed digest mismatch: {path}")
        proc.stdin.close()
        if proc.stdout.read(1) or proc.wait() != 0:
            raise ValueError("Git failed to finish committed source verification")


def compute_committed_manifest_root(repo: Path, resolved_commit: str) -> tuple[str | None, str | None]:
    """Only a successful listing with neither layer permits a manifest-free fixture."""
    try:
        listing = git_run(repo, ["ls-tree", "-r", "-z", "--full-tree", resolved_commit])
        if listing.returncode or not listing.stdout.endswith(b"\0"):
            raise ValueError("could not enumerate the selected tree")
        objects: dict[str, bytes] = {}
        for record in listing.stdout[:-1].split(b"\0"):
            meta, raw_path = record.split(b"\t", 1)
            mode, kind, oid = meta.split()
            path = raw_path.decode("utf-8")
            if path not in manifest_audit.LAYER_NAMES and not manifest_audit.is_source_path(Path(path)):
                continue
            if kind != b"blob" or mode not in (b"100644", b"100755"):
                raise ValueError(f"not a regular file: {path}")
            objects[path] = oid
        if objects.keys().isdisjoint(manifest_audit.LAYER_NAMES):
            return None, None

        layers: list[dict[str, str]] = []
        findings: list[str] = []
        for name in manifest_audit.LAYER_NAMES:
            if name not in objects:
                raise ValueError(f"missing layer: {name}")
            layer = git_run(repo, ["cat-file", "blob", objects.pop(name).decode("ascii")])
            if layer.returncode:
                raise ValueError(f"unreadable layer: {name}")
            try:
                raw = layer.stdout.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"non-UTF8 layer: {name}") from exc
            layers.append(manifest_audit.parse_manifest_text(name, raw, findings))
        entries = manifest_audit.merge_layers(layers[0], layers[1], findings)
        if findings:
            raise manifest_audit.ManifestError(findings)
        if entries.keys() != objects.keys():
            missing = sorted(objects.keys() - entries.keys())[:10]
            stale = sorted(entries.keys() - objects.keys())[:10]
            raise ValueError(f"committed source coverage mismatch, missing={missing!r}, stale={stale!r}")
        verify_committed_blobs(repo, objects, entries)
        return manifest_audit.compute_manifest_root(entries), None
    except (OSError, ValueError) as exc:
        return None, f"ERR-RC-MANIFEST-CORRUPT: {resolved_commit}: {exc}"


def resolve_fallback_binary(repo: Path, env_name: str) -> Path | None:
    """Resolve an executable using the exact fallback search order used by RC Python tests."""
    bin_name = ENV_TO_BIN_NAME.get(env_name)
    if not bin_name:
        return None
    candidates: list[Path] = []
    target_dir = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if target_dir:
        candidates.append(Path(target_dir) / "debug" / bin_name)
    candidates.extend(
        [
            repo / "target" / "debug" / bin_name,
            Path(f"/data/cargo-targets/debug/{bin_name}"),
            Path(f"/tmp/fss-verify-mirror/target/debug/{bin_name}"),
        ]
    )
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    which = shutil.which(bin_name)
    if which:
        return Path(which).resolve()
    return None


def probe_binary_provenance(
    env_name: str,
    bp: Path,
    resolved_commit: str,
    resolved_tree: str,
    expected_manifest_root: str | None,
) -> tuple[dict | None, list[str]]:
    """Probe and strictly verify a compiled executable's embedded BuildProvenance fail-closed."""
    errs: list[str] = []
    if env_name == "FSS_BIN":
        probe_args = [str(bp), "doctor", "--json"]
        allowed_rcs = {0, 1}
    elif env_name in ("FSS_DAEMON_BIN", "FSS_MCP_BIN"):
        probe_args = [str(bp), "--version", "--json"]
        allowed_rcs = {0}
    else:
        return None, [f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: unsupported binary env {env_name}"]

    try:
        proc = subprocess.run(probe_args, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, [f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: {env_name} probe failed: {exc}"]

    if proc.returncode not in allowed_rcs:
        return None, [
            f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: {env_name} probe exited {proc.returncode} "
            f"(stderr: {proc.stderr.strip()[:200]})"
        ]
    if not proc.stdout.strip():
        return None, [f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: {env_name} probe produced empty stdout"]

    try:
        doc = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, [f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: {env_name} probe emitted invalid JSON: {exc}"]

    if not isinstance(doc, dict) or not isinstance(doc.get("buildProvenance"), dict):
        return None, [f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: {env_name} output missing buildProvenance object"]

    prov = doc["buildProvenance"]
    source_mode = prov.get("source_mode")
    binding_status = prov.get("binding_status")
    clean_tree = prov.get("clean_tree")
    bin_commit = prov.get("git_commit_sha")
    bin_tree = prov.get("git_tree_sha256")
    bin_manifest_root = prov.get("manifest_root_sha256")

    if clean_tree is not True:
        errs.append(
            f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: {env_name} is not a clean-tree build "
            f"(binding_status={binding_status!r}, source_mode={source_mode!r}, clean_tree={clean_tree!r})"
        )
    elif binding_status == "clean_git" and source_mode == "git_checkout":
        if not isinstance(bin_commit, str) or bin_commit != resolved_commit:
            errs.append(
                f"ERR-RC-BINARY-REF-MISMATCH: {env_name} compiled for commit "
                f"{bin_commit!r}, contradicting claimed ref {resolved_commit}"
            )
        if not isinstance(bin_tree, str) or bin_tree != resolved_tree:
            errs.append(
                f"ERR-RC-BINARY-TREE-MISMATCH: {env_name} compiled for tree "
                f"{bin_tree!r}, contradicting claimed tree {resolved_tree}"
            )
        if expected_manifest_root is None or bin_manifest_root != expected_manifest_root:
            errs.append(
                f"ERR-RC-BINARY-MANIFEST-MISMATCH: {env_name} manifest_root_sha256 "
                f"{bin_manifest_root!r} != selected revision {expected_manifest_root}"
            )
    elif binding_status == "clean_archive" and source_mode == "archive_snapshot":
        if expected_manifest_root is None:
            errs.append(
                f"ERR-RC-BINARY-MANIFEST-MISMATCH: {env_name} declares clean_archive origin "
                f"({bin_manifest_root!r}), but selected revision {resolved_commit} has no MANIFEST.sha256"
            )
        elif not isinstance(bin_manifest_root, str) or bin_manifest_root != expected_manifest_root:
            errs.append(
                f"ERR-RC-BINARY-MANIFEST-MISMATCH: {env_name} clean_archive manifest_root_sha256 "
                f"{bin_manifest_root!r} != selected revision {expected_manifest_root}"
            )
    else:
        errs.append(
            f"ERR-RC-BINARY-PROVENANCE-UNVERIFIED: {env_name} reports unsupported provenance "
            f"(binding_status={binding_status!r}, source_mode={source_mode!r})"
        )

    return prov, errs


def verify_source_binding(
    repo: Path,
    ref: str,
    runner_rel: str,
    require_files: list[str],
    bin_env_names: list[str],
    require_bins: list[str] | None = None,
) -> dict:
    errors: list[str] = []
    required_bin_set = set(require_bins or [])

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
    for rel in ["scripts/e2e/rc_runner_guard.py", "scripts/manifest_audit.py", runner_rel, *require_files]:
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

    expected_manifest_root = None
    if not errors:
        expected_manifest_root, manifest_err = compute_committed_manifest_root(repo, resolved_commit)
        if manifest_err:
            errors.append(manifest_err)
        elif expected_manifest_root is None and (
            required_bin_set or any(os.environ.get(name, "").strip() for name in bin_env_names)
        ):
            errors.append("ERR-RC-BINARY-MANIFEST-MISMATCH: no committed layers for a bound binary")

    bin_digests: dict[str, str] = {}
    bin_paths: dict[str, str] = {}
    bin_provenance: dict[str, dict] = {}
    ordered_bin_envs: list[str] = []
    for name in [*bin_env_names, *(require_bins or [])]:
        if name not in ordered_bin_envs:
            ordered_bin_envs.append(name)

    for env_name in ordered_bin_envs if not errors else []:
        bin_val = os.environ.get(env_name, "").strip()
        bp: Path | None = None
        if bin_val:
            bp = Path(bin_val)
            if not bp.is_file():
                errors.append(f"ERR-RC-BINARY-MISSING: {env_name}={bin_val} does not exist")
                continue
        elif env_name in required_bin_set:
            bp = resolve_fallback_binary(repo, env_name)
            if bp is None:
                errors.append(
                    f"ERR-RC-BINARY-MISSING: required binary {env_name} is unset and absent in fallback paths"
                )
                continue
        else:
            continue

        bin_paths[env_name] = str(bp)
        bin_digests[env_name] = sha256_bytes(bp.read_bytes())
        prov, probe_errs = probe_binary_provenance(
            env_name=env_name,
            bp=bp,
            resolved_commit=resolved_commit,
            resolved_tree=resolved_tree,
            expected_manifest_root=expected_manifest_root,
        )
        if prov is not None:
            bin_provenance[env_name] = prov
        errors.extend(probe_errs)

    return {
        "ok": len(errors) == 0,
        "ref": ref,
        "resolved_commit": resolved_commit,
        "resolved_tree": resolved_tree,
        "expected_manifest_root": expected_manifest_root,
        "runner": Path(runner_rel).as_posix().lstrip("./"),
        "runner_sha256": file_digests.get(Path(runner_rel).as_posix().lstrip("./")),
        "file_digests": file_digests,
        "binary_paths": bin_paths,
        "binary_digests": bin_digests,
        "binary_provenance": bin_provenance,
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

    child_env = dict(os.environ)
    for env_name, bin_path in binding.get("binary_paths", {}).items():
        child_env[env_name] = bin_path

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
            env=child_env,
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
    if binding.get("expected_manifest_root"):
        rec["expected_manifest_root"] = binding["expected_manifest_root"]
    if binding.get("binary_digests"):
        rec["binary_digests"] = binding["binary_digests"]
    if binding.get("binary_provenance"):
        rec["binary_provenance"] = binding["binary_provenance"]

    with jsonl_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    if overall_rc != 0:
        sys.stderr.write(full_log.decode("utf-8", errors="replace"))
        return overall_rc

    print(f"[{case_name}] PASS ({total_ms}ms, log={jsonl_path})")
    return 0


def write_negative_binding_receipt(
    binding: dict,
    bead_id: str,
    case_name: str,
    out_dir: Path | None,
    jsonl_name: str,
) -> None:
    """Persist a bounded negative JSONL receipt on pre-execution refusal without overwriting existing runs."""
    if not out_dir or not jsonl_name:
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / jsonl_name
    if jsonl_path.exists():
        return
    errors = binding.get("errors") or ["ERR-RC-RUNNER-BINDING-FAILED"]
    first_code = str(errors[0]).split(":", 1)[0].strip()
    rec: dict = {
        "bead_id": bead_id,
        "source_digest": f"git:{binding['resolved_commit']}" if binding.get("resolved_commit") else "unverified",
        "source_tree": f"git-tree:{binding['resolved_tree']}" if binding.get("resolved_tree") else "unverified",
        "runner": binding.get("runner", ""),
        "runner_sha256": binding.get("runner_sha256"),
        "anchor": binding.get("ref", ""),
        "case": case_name,
        "expected_status": "pass",
        "observed_status": "fail",
        "error_code": first_code,
        "errors": errors,
        "steps": [],
        "elapsed_ms": 0,
        "bytes": 0,
        "cancelled": False,
        "unresolved_obligations": 0,
    }
    if binding.get("expected_manifest_root"):
        rec["expected_manifest_root"] = binding["expected_manifest_root"]
    if binding.get("binary_digests"):
        rec["binary_digests"] = binding["binary_digests"]
    if binding.get("binary_provenance"):
        rec["binary_provenance"] = binding["binary_provenance"]
    try:
        with jsonl_path.open("x", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except FileExistsError:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--require-file", action="append", default=[])
    parser.add_argument("--bin-env", action="append", default=["FSS_BIN", "FSS_MCP_BIN", "FSS_DAEMON_BIN"])
    parser.add_argument(
        "--require-bin",
        action="append",
        default=[],
        help="Binary env var that MUST be resolved (explicitly or via fallback) and provenance-verified",
    )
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
        require_bins=args.require_bin,
    )
    if not binding["ok"]:
        for err in binding["errors"]:
            print(err, file=sys.stderr)
        if args.run:
            write_negative_binding_receipt(
                binding=binding,
                bead_id=args.bead_id,
                case_name=args.case,
                out_dir=args.out_dir,
                jsonl_name=args.jsonl_name,
            )
        else:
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
