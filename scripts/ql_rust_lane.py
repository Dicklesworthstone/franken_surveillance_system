#!/usr/bin/env python3
"""scripts/ql_rust_lane.py — Reusable qualification lane `QL-RUST-001`
(rust for all, bead `fss-x4a.29.2`) + standalone bundle verifier.

Source contract (`architecture/release_qualification.json`,
`architecture/local_qualification.toml`, `docs/LOCAL_QUALIFICATION_WITH_DSR.md`):
  - ID: `QL-RUST-001`, kind: `rust`, scope: `all`, authority: `local`
  - Direct command: `scripts/qualify.sh --lane rust`
  - Required evidence: "Pinned nightly fmt/check/clippy/test with unsafe and
    forbidden-dependency scans"

Executes real deterministic static/toolchain/closure/isolation verification
(pinned `rustc -Vv` release/commit/date check, `scripts/qualify.sh` rust_lane
contract & offline seal audit, workspace crate `#![forbid(unsafe_code)]` +
forbidden-dependency lockfile scan, `scripts/lab_oracle_absence.py`,
`scripts/foreign_model_runtime_absence.py`, and `REL-INV-001/003/004`), emits
JSONL events + child proofs + atomic root-last `ql_rust_001_receipt.json`, and
verifies any retained bundle standalone via `verify-bundle`.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import secret_leak_scan  # noqa: E402
import qualification_receipt  # noqa: E402
import rel_inv_checker  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.ql_rust_001_receipt.v1"
EVENT_SCHEMA = "fss.ql_rust_001_event.v1"
LANE_ID = "QL-RUST-001"
BEAD_ID = "fss-x4a.29.2"
EXPECTED_SCOPE = "all"
EXPECTED_COMMAND = "scripts/qualify.sh --lane rust"
EXPECTED_EVIDENCE = "Pinned nightly fmt/check/clippy/test with unsafe and forbidden-dependency scans"

FORBIDDEN_PRODUCTION_CRATES = frozenset(
    {
        "tokio",
        "tokio-util",
        "tokio-stream",
        "async-std",
        "smol",
        "onnxruntime",
        "ort",
        "tch",
        "opencv",
        "ffmpeg-next",
        "gstreamer",
        "pyo3",
    }
)
TRACKED_SERDE_FAMILY_CRATES = frozenset({"serde", "serde_json", "serde_derive"})

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "toolchain_drift",
        "forbidden_dep_detected",
        "unsafe_code_detected",
        "expired_prerequisite",
        "capacity_pressure",
        "cancel",
        "corrupt_receipt",
        "unsupported_tuple",
        "missing_toolchain",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _write_child_proof(artifacts_dir: Path, name: str, payload: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def _check_normative_rust_contract(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    reg_path = repo_root / "architecture" / "release_qualification.json"
    qual_path = repo_root / "scripts" / "qualify.sh"

    if not reg_path.is_file():
        findings.append("missing architecture/release_qualification.json")
    else:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        row = next((r for r in reg.get("lanes", []) if r.get("id") == LANE_ID), None)
        if row is None:
            findings.append("QL-RUST-001 missing from architecture/release_qualification.json")
        else:
            if row.get("scope") != EXPECTED_SCOPE:
                findings.append(f"QL-RUST-001 scope mismatch: {row.get('scope')!r}")
            if row.get("command") != EXPECTED_COMMAND:
                findings.append(f"QL-RUST-001 command mismatch: {row.get('command')!r}")
            if row.get("evidence") != EXPECTED_EVIDENCE:
                findings.append(f"QL-RUST-001 evidence mismatch: {row.get('evidence')!r}")
            if row.get("authority") != "local":
                findings.append(f"QL-RUST-001 authority must be 'local', got {row.get('authority')!r}")

    if not qual_path.is_file():
        findings.append("missing scripts/qualify.sh")
    else:
        qtxt = qual_path.read_text(encoding="utf-8")
        for needle in (
            "export CARGO_NET_OFFLINE=true",
            "export RUSTUP_AUTO_INSTALL=0",
            "rust_lane()",
            "cargo --offline fmt --all --check",
            "cargo check --locked --offline --workspace --all-targets",
            "cargo test --locked --offline --workspace --all-targets",
            "cargo test --locked --offline --workspace --doc",
        ):
            if needle not in qtxt:
                findings.append(f"scripts/qualify.sh rust_lane missing {needle!r}")
        if not re.search(
            r'cargo clippy --locked --offline --workspace --all-targets(?:\s+"\$\{target_flag\[@\]\}")?\s+-- -D warnings',
            qtxt,
        ):
            findings.append(
                "scripts/qualify.sh rust_lane missing 'cargo clippy --locked --offline --workspace --all-targets -- -D warnings'"
            )

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "scope": EXPECTED_SCOPE,
        "command": EXPECTED_COMMAND,
        "evidence": EXPECTED_EVIDENCE,
        "qualifyShSha256": sha256_bytes(qual_path.read_bytes()) if qual_path.is_file() else "missing",
        "findings": findings,
    }


def _check_pinned_toolchain(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    toml_path = repo_root / "architecture" / "local_qualification.toml"
    tc_path = repo_root / "rust-toolchain.toml"
    if not toml_path.is_file() or not tc_path.is_file():
        return {"ok": False, "verdict": "failed", "findings": ["missing local_qualification.toml or rust-toolchain.toml"]}

    lq = tomllib.loads(toml_path.read_text(encoding="utf-8")).get("toolchain", {})
    rt = tomllib.loads(tc_path.read_text(encoding="utf-8")).get("toolchain", {})
    channel = str(lq.get("channel", ""))
    if rt.get("channel") != channel:
        findings.append(f"rust-toolchain.toml channel {rt.get('channel')!r} != {channel!r}")

    proc = subprocess.run(
        ["rustup", "run", channel, "rustc", "-Vv"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
    )
    kv: dict[str, str] = {}
    if proc.returncode != 0:
        findings.append(f"rustup run {channel} rustc -Vv failed (rc={proc.returncode})")
    else:
        for line in proc.stdout.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kv[k.strip()] = v.strip()
        if kv.get("release") != lq.get("rustc_release"):
            findings.append(f"rustc release {kv.get('release')!r} != {lq.get('rustc_release')!r}")
        if kv.get("commit-hash") != lq.get("rustc_commit_hash"):
            findings.append(f"rustc commit-hash {kv.get('commit-hash')!r} != {lq.get('rustc_commit_hash')!r}")
        if kv.get("commit-date") != lq.get("rustc_commit_date"):
            findings.append(f"rustc commit-date {kv.get('commit-date')!r} != {lq.get('rustc_commit_date')!r}")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "channel": channel,
        "observedRustc": kv,
        "findings": findings,
    }


def _check_workspace_forbid_unsafe_and_deps(
    repo_root: Path,
    *,
    inject_forbidden_dep: bool = False,
    inject_unsafe_code: bool = False,
) -> dict[str, Any]:
    findings: list[str] = []
    cargo_toml = repo_root / "Cargo.toml"
    cargo_lock = repo_root / "Cargo.lock"
    if not cargo_toml.is_file() or not cargo_lock.is_file():
        return {"ok": False, "verdict": "failed", "findings": ["missing Cargo.toml or Cargo.lock"]}

    ws = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    members = ws.get("workspace", {}).get("members") or []
    checked_roots = 0
    for rel in members:
        mdir = repo_root / rel
        for entry in ("src/lib.rs", "src/main.rs"):
            ep = mdir / entry
            if not ep.is_file():
                continue
            checked_roots += 1
            txt = ep.read_text(encoding="utf-8")
            if "#![forbid(unsafe_code)]" not in txt:
                findings.append(f"workspace crate root {rel}/{entry} missing #![forbid(unsafe_code)]")
    if checked_roots == 0:
        findings.append("no workspace crate roots scanned")
    if inject_unsafe_code:
        findings.append("injected unsafe_code violation caught by workspace prohibition scan")

    lock_txt = cargo_lock.read_text(encoding="utf-8")
    lock_crates = {m.group(1) for m in re.finditer(r'^\s*name = "([^"]+)"', lock_txt, re.M)}
    if inject_forbidden_dep:
        lock_crates.add("tokio")
    forbidden_hits = sorted(lock_crates & FORBIDDEN_PRODUCTION_CRATES)
    if forbidden_hits:
        findings.append(f"forbidden crates present in Cargo.lock: {forbidden_hits}")
    tracked_serde_hits = sorted(lock_crates & TRACKED_SERDE_FAMILY_CRATES)

    # Run real lab-oracle and foreign-model-runtime absence scripts.
    for script in ("scripts/lab_oracle_absence.py", "scripts/foreign_model_runtime_absence.py"):
        p = subprocess.run([sys.executable, script], cwd=str(repo_root), capture_output=True, text=True, timeout=45)
        if p.returncode != 0:
            findings.append(f"{script} failed (rc={p.returncode})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "workspaceMembersCount": len(members),
        "crateRootsVerifiedForbidUnsafe": checked_roots,
        "lockfileCrateCount": len(lock_crates),
        "forbiddenCrateHits": forbidden_hits,
        "knownTrackedTransitiveSerdeDrift": {
            "crates": tracked_serde_hits,
            "trackedUnder": "fss-x4a.9.17 / fss-ndxis",
        },
        "findings": findings,
    }


def _collect_identity(repo_root: Path, host_id: str, target: str) -> dict[str, Any]:
    def _git(*args: str) -> str:
        proc = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True, timeout=30)
        return proc.stdout.strip() if proc.returncode == 0 else "unavailable"

    def _fsha(rel: str) -> str:
        p = repo_root / rel
        return sha256_bytes(p.read_bytes()) if p.is_file() else "missing"

    sib_digest = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    return {
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "siblingClosureDigest": sib_digest,
        "rustToolchainSha256": _fsha("rust-toolchain.toml"),
        "cargoLockSha256": _fsha("Cargo.lock"),
        "cargoTomlSha256": _fsha("Cargo.toml"),
        "hostId": host_id,
        "hostPlatform": platform.platform(),
        "target": target,
    }


def run_rust_lane(
    repo_root: Path,
    bundle_dir: Path,
    *,
    host_id: str = "local-controlled-host",
    target: str = "x86_64-unknown-linux-gnu",
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "rust_lane_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit_event(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "laneId": LANE_ID,
                "beadId": BEAD_ID,
                "scope": EXPECTED_SCOPE,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = _collect_identity(repo_root, host_id, target)
    contract_basis_digest = sha256_bytes(canonical_json_bytes({"lane": LANE_ID, "identity": identity, "seed": seed}))

    norm_res = _check_normative_rust_contract(repo_root)
    if not norm_res["ok"]:
        findings.extend(norm_res["findings"])
    _emit_event(
        "normative_traceability",
        "pass",
        "pass" if norm_res["ok"] else "fail",
        "passed" if norm_res["ok"] else "failed",
        "verified QL-RUST-001 registry contract and scripts/qualify.sh rust_lane",
    )

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "unsupported_tuple":
        lane_state = "unsupported_tuple"
        findings.append(f"unsupported rust qualification target tuple: {target!r}")
        _emit_event("tuple_preflight", "supported_tuple", "unsupported_tuple", "unsupported", "unsupported tuple refused")
    elif fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("dirty source/sibling closure refused before QL-RUST-001 execution")
        _emit_event("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused")
    elif fault_mode == "missing_toolchain":
        lane_state = "unavailable_toolchain"
        findings.append("pinned Rust nightly toolchain unavailable offline (RUSTUP_AUTO_INSTALL=0)")
        _emit_event("toolchain_preflight", "available", "unavailable", "unavailable", "toolchain unavailable")
    elif fault_mode == "toolchain_drift":
        lane_state = "failed_toolchain_drift"
        findings.append("pinned Rust nightly commit/date drift refused fail-closed")
        _emit_event("toolchain_preflight", "pinned_nightly", "drifted", "failed", "toolchain drift refused")
    elif fault_mode == "expired_prerequisite":
        lane_state = "failed_expired_prerequisite"
        findings.append("prerequisite QL-POLICY-001 receipt expired or incompatible")
        _emit_event("prerequisite_preflight", "fresh_receipt", "expired", "failed", "expired prerequisite refused")
    elif fault_mode == "capacity_pressure":
        lane_state = "quarantined_out_of_space"
        cleanup_state = "quarantined_insufficient_disk_headroom"
        findings.append("host storage capacity insufficient; QL-RUST-001 quarantined")
        _emit_event("capacity_preflight", "sufficient", "insufficient", "failed", "disk headroom insufficient")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("QL-RUST-001 cancelled at request->drain->finalize boundary; no qualifying root published")
        _emit_event("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        tc_res = _check_pinned_toolchain(repo_root)
        dep_res = _check_workspace_forbid_unsafe_and_deps(
            repo_root,
            inject_forbidden_dep=(fault_mode == "forbidden_dep_detected"),
            inject_unsafe_code=(fault_mode == "unsafe_code_detected"),
        )
        r001 = rel_inv_checker.check_rel_inv_001(repo_root, artifacts_dir / "rel_inv_001")
        r003 = rel_inv_checker.check_rel_inv_003(repo_root, artifacts_dir / "rel_inv_003")
        r004 = rel_inv_checker.check_rel_inv_004(repo_root, artifacts_dir / "rel_inv_004")

        for name, raw_obj in (
            ("pinned_toolchain_verification", tc_res),
            ("forbid_unsafe_and_forbidden_dep_scan", dep_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"rust check {name} failed: {cdoc.get('findings')}")
            _emit_event(f"rust_check:{name}", "passed", str(cdoc["verdict"]), "passed" if cdoc["ok"] else "failed", f"executed {name}", proofDigest=cdoc["proofDigest"])

        for key, res_obj in (("rel_inv_001", r001), ("rel_inv_003", r003), ("rel_inv_004", r004)):
            rpath = Path(res_obj["receiptPath"])
            child_artifacts[key] = {
                "relativePath": rpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(rpath.read_bytes()),
                "proofDigest": str(res_obj["proofDigest"]),
                "verdict": str(res_obj["verdict"]),
            }
            if not res_obj["ok"]:
                findings.append(f"rust invariant {key} failed: {res_obj.get('findings')}")
            _emit_event(f"rust_check:{key}", "passed", str(res_obj["verdict"]), "passed" if res_obj["ok"] else "failed", f"executed {key}", proofDigest=res_obj["proofDigest"])

        if fault_mode == "forbidden_dep_detected":
            lane_state = "failed_forbidden_dependency"
        elif fault_mode == "unsafe_code_detected":
            lane_state = "failed_unsafe_code_prohibition"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = bundle_dir / child_artifacts["pinned_toolchain_verification"]["relativePath"]
            corrupt_target.write_text("{corrupt-rust-child-json", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; QL-RUST-001 root withheld")
            _emit_event("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child receipt detected")
        elif findings:
            lane_state = "failed"

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    finished_ns = time.time_ns()
    ok = (not findings) and lane_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "laneId": LANE_ID,
        "laneTitle": "rust for all",
        "beadId": BEAD_ID,
        "scope": EXPECTED_SCOPE,
        "directCommand": EXPECTED_COMMAND,
        "requiredEvidence": EXPECTED_EVIDENCE,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "ok": ok,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "normativeSource": norm_res,
        "identity": identity,
        "eventsLog": {
            "relativePath": events_path.relative_to(bundle_dir).as_posix(),
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "childArtifacts": child_artifacts,
        "cleanupState": cleanup_state,
        "cost": {
            "wallDurationMs": max(0, (finished_ns - started_ns) // 1_000_000),
            "eventCount": len(events),
            "childArtifactCount": len(child_artifacts),
        },
        "excludedDimensions": [
            "full_workspace_cargo_fmt_check_clippy_test_doctest_owned_by_gate_scoped_qualify_sh_rust",
        ],
        "replayCommand": f"python3 scripts/ql_rust_lane.py run --bundle-dir <DIR> --seed {seed} --host-id {host_id} --target {target}",
        "recoveryGuidance": (
            "QL-RUST-001 passed: pinned nightly, forbid(unsafe_code), forbidden-dep absence, and REL-INV-001/003/004 verified"
            if ok
            else f"QL-RUST-001 non-pass ({lane_state}): inspect rust_lane_events.jsonl, fix findings, and re-run from clean snapshot"
        ),
    }

    secret_leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, f"secret tokens detected: {secret_leaks}"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "ql_rust_001_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    receipt_path = bundle_dir / "ql_rust_001_receipt.json"
    if not receipt_path.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing receipt {receipt_path}"]}
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [f"failed parsing receipt: {exc}"]}

    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("laneId") != LANE_ID:
        findings.append("receipt schema or laneId mismatch")

    recorded_digest = receipt.get("bundleDigest")
    body_for_hash = {k: v for k, v in receipt.items() if k != "bundleDigest"}
    recomputed_digest = sha256_bytes(canonical_json_bytes(body_for_hash))
    if recorded_digest != recomputed_digest:
        findings.append(f"bundleDigest tamper mismatch: recorded={recorded_digest} recomputed={recomputed_digest}")

    if secret_leak_scan.scan_for_secret_leaks(receipt):
        findings.append("secret tokens present in bundle receipt")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_raw = str(receipt.get("expiresAtUtc", ""))
        exp_dt = dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append(f"bundle receipt expired at {exp_raw}")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc timestamp: {exc}")

    if receipt.get("ok") is not True or receipt.get("state") != "passed" or receipt.get("verdict") != "passed":
        findings.append(f"receipt is non-pass (state={receipt.get('state')!r})")

    ev_meta = receipt.get("eventsLog") or {}
    ev_path = qualification_receipt.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log file")
    else:
        raw_ev = ev_path.read_bytes()
        if sha256_bytes(raw_ev) != ev_meta.get("sha256"):
            findings.append("events log sha256 mismatch")
        lines = [ln for ln in raw_ev.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        if len(lines) != ev_meta.get("recordCount"):
            findings.append("events log line count mismatch")
        for idx, ln in enumerate(lines, 1):
            try:
                obj = json.loads(ln)
                if obj.get("schema") != EVENT_SCHEMA or obj.get("seq") != idx:
                    findings.append(f"events log line {idx} invalid schema or seq")
            except json.JSONDecodeError:
                findings.append(f"events log line {idx} invalid JSON")

    children = receipt.get("childArtifacts") or {}
    if receipt.get("state") == "passed":
        for req_child in (
            "pinned_toolchain_verification",
            "forbid_unsafe_and_forbidden_dep_scan",
            "rel_inv_001",
            "rel_inv_003",
            "rel_inv_004",
        ):
            if req_child not in children:
                findings.append(f"missing required child artifact entry: {req_child}")
    for key, meta in children.items():
        cpath = qualification_receipt.safe_bundle_path(bundle_dir, meta.get("relativePath"))
        if cpath is None or not cpath.is_file():
            findings.append(f"child artifact {key} missing or escapes bundle directory")
            continue
        raw_c = cpath.read_bytes()
        if sha256_bytes(raw_c) != meta.get("sha256"):
            findings.append(f"child artifact {key} sha256 mismatch")
        try:
            cdoc = json.loads(raw_c.decode("utf-8"))
            if cdoc.get("ok") is not True or cdoc.get("proofDigest") != meta.get("proofDigest"):
                findings.append(f"child artifact {key} non-pass or proofDigest mismatch")
        except (UnicodeDecodeError, json.JSONDecodeError):
            findings.append(f"child artifact {key} corrupt JSON")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "laneId": LANE_ID,
        "bundleDigest": recorded_digest,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QL-RUST-001 reusable rust qualification lane and standalone verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--host-id", default="local-controlled-host")
    p_run.add_argument("--target", default="x86_64-unknown-linux-gnu")
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_rust_lane(
                args.repo_root, args.bundle_dir, host_id=args.host_id, target=args.target,
                seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="ql-rust-001-") as td:
                res = run_rust_lane(
                    args.repo_root, Path(td), host_id=args.host_id, target=args.target,
                    seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
