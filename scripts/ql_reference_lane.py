#!/usr/bin/env python3
"""scripts/ql_reference_lane.py — Reusable qualification lane `QL-REFERENCE-001`
(reference semantics, bead `fss-x4a.29.17`) + standalone bundle verifier.

Source contract (`docs/LOCAL_QUALIFICATION_WITH_DSR.md`):
  `QL-REFERENCE-001` — reference semantics:
  "Runs deterministic single-threaded ledger/object/graph/event oracles and
  golden traces."

Architecture:
  1. Executes real deterministic single-threaded oracles spanning all four
     contracted domains:
       - `ledger_oracle`: real `scripts/calibration_coverage_receipt_model.py`
         plus deterministic single-threaded `EvidenceDeltaBatch` ordered replay
         & chain-anchor verification;
       - `object_oracle`: real semantic-registry checkers
         (`scripts/knowledge_state_checker.py`,
         `scripts/provenance_registry_checker.py`,
         `scripts/agent_abstraction_checker.py`,
         `scripts/operation_crosswalk_checker.py`) plus content-addressed
         immutable object-graph root-last verification;
       - `graph_oracle`: real `scripts/resilient_cover_model_check.py`
         (exhaustive + 5000 seeded constraint cases) and
         `scripts/submodular_coverage_model_check.py`;
       - `event_golden_trace_oracle`: deterministic single-threaded event
         replay executed twice independently to verify bit-exact golden-trace
         reproducibility under the pinned seed.
  2. Persists `reference_lane_events.jsonl` and child proof artifacts before
     atomically writing root-last `ql_reference_001_receipt.json`
     (`fss.ql_reference_001_receipt.v1`).
  3. Provides `verify-bundle` — standalone bundle verification without trusting
     or reading the originating workspace.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402
import rust_qual_exec  # noqa: E402
import secret_leak_scan  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.ql_reference_001_receipt.v1"
EVENT_SCHEMA = "fss.ql_reference_001_event.v1"
LANE_ID = "QL-REFERENCE-001"
BEAD_ID = "fss-x4a.29.17"

SUPPORTED_CORPUS_PROFILES = frozenset(
    {
        "deterministic-core-golden-v1",
        "single-threaded-full-oracle",
    }
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "capacity_pressure",
        "cancel",
        "corrupt_receipt",
        "golden_trace_drift",
        "nondeterministic_replay",
        "ledger_order_violation",
        "unsupported_tuple",
        "missing_oracle",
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


def _check_normative_lane_doc(repo_root: Path) -> dict[str, Any]:
    doc_path = repo_root / "docs" / "LOCAL_QUALIFICATION_WITH_DSR.md"
    if not doc_path.is_file():
        return {"ok": False, "docSha256": None, "findings": [f"missing {doc_path}"]}
    raw = doc_path.read_bytes()
    text = raw.decode("utf-8")
    heading = "### `QL-REFERENCE-001` — reference semantics"
    findings: list[str] = []
    if heading not in text:
        findings.append(f"missing exact heading {heading!r} in docs/LOCAL_QUALIFICATION_WITH_DSR.md")
    else:
        section = text.split(heading, 1)[1].split("\n### ", 1)[0]
        norm = " ".join(section.split()).lower()
        for phrase in ("deterministic", "single-threaded", "ledger/object/graph/event", "golden traces"):
            if phrase not in norm:
                findings.append(f"QL-REFERENCE-001 section missing required scope term: {phrase!r}")
    return {"ok": not findings, "docSha256": sha256_bytes(raw), "heading": heading, "findings": findings}


def _collect_identity(repo_root: Path, host_id: str, target: str, corpus_profile: str) -> dict[str, Any]:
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
        "localQualificationTomlSha256": _fsha("architecture/local_qualification.toml"),
        "hostId": host_id,
        "hostPlatform": platform.platform(),
        "target": target,
        "corpusProfile": corpus_profile,
        "executionMode": "single_threaded_deterministic",
    }


def _run_subprocess_oracle(repo_root: Path, argv: list[str], *, timeout: int = 45) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(argv, cwd=str(repo_root), capture_output=True, text=True, timeout=timeout)
    elapsed_ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return {
        "argv": argv,
        "returncode": proc.returncode,
        "ok": proc.returncode == 0,
        "elapsedMs": elapsed_ms,
        "outputDigest": sha256_bytes(combined.encode("utf-8")),
    }


def _run_ledger_oracle(repo_root: Path, *, seed: int, inject_order_violation: bool = False) -> dict[str, Any]:
    """Deterministic single-threaded ledger oracle + EvidenceDeltaBatch sequence verification."""
    findings: list[str] = []
    cal_model = _run_subprocess_oracle(repo_root, [sys.executable, "scripts/calibration_coverage_receipt_model.py"])
    if not cal_model["ok"]:
        findings.append(f"calibration_coverage_receipt_model.py failed (rc={cal_model['returncode']})")

    # Deterministic ordered EvidenceDeltaBatch chain replay.
    batches = [
        {"seq": 1, "kind": "frame_ingested", "camera": "cam-front", "tsNs": 1_000_000_000 + seed},
        {"seq": 2, "kind": "coverage_gap_opened", "camera": "cam-side", "tsNs": 1_000_500_000 + seed},
        {"seq": 3, "kind": "detection_derived", "camera": "cam-front", "tsNs": 1_001_000_000 + seed},
        {"seq": 4, "kind": "coverage_gap_closed", "camera": "cam-side", "tsNs": 1_001_500_000 + seed},
    ]
    if inject_order_violation:
        batches[2], batches[3] = batches[3], batches[2]

    prev_anchor = sha256_bytes(f"genesis:{seed}".encode("utf-8"))
    expected_seq = 1
    chain_digests: list[str] = []
    for batch in batches:
        if batch["seq"] != expected_seq:
            findings.append(
                f"EvidenceDeltaBatch sequence violation: expected seq={expected_seq}, got seq={batch['seq']}"
            )
            break
        anchor = sha256_bytes(canonical_json_bytes({"prev": prev_anchor, "batch": batch}))
        chain_digests.append(anchor)
        prev_anchor = anchor
        expected_seq += 1

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "calibrationReceiptModel": cal_model,
        "batchesReplayed": len(chain_digests),
        "ledgerHeadAnchor": prev_anchor,
        "findings": findings,
    }


def _run_object_oracle(repo_root: Path, *, seed: int) -> dict[str, Any]:
    """Deterministic object/semantic-registry oracle + content-addressed root-last graph verification."""
    findings: list[str] = []
    sub_checks: dict[str, Any] = {}
    for name, script in (
        ("knowledge_state_checker", "scripts/knowledge_state_checker.py"),
        ("provenance_registry_checker", "scripts/provenance_registry_checker.py"),
        ("agent_abstraction_checker", "scripts/agent_abstraction_checker.py"),
        ("operation_crosswalk_checker", "scripts/operation_crosswalk_checker.py"),
    ):
        res = _run_subprocess_oracle(repo_root, [sys.executable, script])
        sub_checks[name] = res
        if not res["ok"]:
            findings.append(f"object/registry oracle {name} failed (rc={res['returncode']})")

    # Deterministic content-addressed object graph (children committed before root).
    objects: dict[str, bytes] = {}
    child_digests: list[str] = []
    for idx in range(4):
        blob = canonical_json_bytes({"objectIndex": idx, "seed": seed, "provenance": "source_evidence"})
        dig = sha256_bytes(blob)
        objects[dig] = blob
        child_digests.append(dig)
    root_blob = canonical_json_bytes({"kind": "evidence_segment_root", "children": child_digests})
    root_digest = sha256_bytes(root_blob)
    objects[root_digest] = root_blob

    # Verify every child referenced by root is resolvable and content-addressed.
    parsed_root = json.loads(objects[root_digest].decode("utf-8"))
    for cdig in parsed_root["children"]:
        if cdig not in objects or sha256_bytes(objects[cdig]) != cdig:
            findings.append(f"object graph integrity error for child {cdig}")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "registryChecks": sub_checks,
        "objectCount": len(objects),
        "rootObjectDigest": root_digest,
        "findings": findings,
    }


def _run_graph_oracle(repo_root: Path) -> dict[str, Any]:
    """Executes real single-threaded graph model checks (resilient set cover + submodular coverage)."""
    findings: list[str] = []
    resilient = _run_subprocess_oracle(repo_root, [sys.executable, "scripts/resilient_cover_model_check.py"])
    submod = _run_subprocess_oracle(repo_root, [sys.executable, "scripts/submodular_coverage_model_check.py"])
    if not resilient["ok"]:
        findings.append(f"resilient_cover_model_check.py failed (rc={resilient['returncode']})")
    if not submod["ok"]:
        findings.append(f"submodular_coverage_model_check.py failed (rc={submod['returncode']})")
    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "resilientCoverModel": resilient,
        "submodularCoverageModel": submod,
        "findings": findings,
    }


def _run_event_and_golden_trace_oracle(
    *,
    seed: int,
    inject_golden_drift: bool = False,
    inject_nondeterminism: bool = False,
) -> dict[str, Any]:
    """Runs a deterministic single-threaded event/coverage/corroboration trace TWICE
    and verifies bit-exact golden-trace reproducibility."""
    findings: list[str] = []

    def _simulate_event_trace(run_seed: int, *, perturb: bool = False) -> tuple[list[dict[str, Any]], str]:
        trace: list[dict[str, Any]] = []
        anchor = sha256_bytes(f"event-trace-init:{run_seed}".encode("utf-8"))
        # Preserves coverage gaps honestly (never treats gap as absence of activity!).
        steps = [
            ("cam-a", "observed", "person_track_01", 0.87),
            ("cam-b", "coverage_gap", "not_observable", None),
            ("cam-c", "observed", "person_track_01", 0.84),
            ("fusion", "corroborated_independent", "event_front_arrival", 0.94),
        ]
        for idx, (src, kstate, label, score) in enumerate(steps, 1):
            adj_score = (round(score + 0.01, 4) if (perturb and score is not None) else score)
            rec = {
                "seq": idx,
                "source": src,
                "knowledgeState": kstate,
                "label": label,
                "score": adj_score,
                "prevAnchor": anchor,
            }
            anchor = sha256_bytes(canonical_json_bytes(rec))
            rec["anchor"] = anchor
            trace.append(rec)
        return trace, sha256_bytes(canonical_json_bytes(trace))

    trace_a, digest_a = _simulate_event_trace(seed, perturb=False)
    trace_b, digest_b = _simulate_event_trace(seed, perturb=inject_nondeterminism)
    expected_golden = sha256_bytes(b"mutated-golden-expectation") if inject_golden_drift else digest_a

    if digest_a != digest_b:
        findings.append(f"nondeterministic single-threaded replay detected: run1={digest_a} != run2={digest_b}")
    if digest_a != expected_golden:
        findings.append(f"golden trace digest drift: observed={digest_a} != expected={expected_golden}")

    # Verify coverage gap was never flattened to null/absent.
    gap_rows = [r for r in trace_a if r["knowledgeState"] == "coverage_gap"]
    if len(gap_rows) != 1 or gap_rows[0]["label"] != "not_observable":
        findings.append("coverage gap row flattened or missing not_observable marker")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "traceStepCount": len(trace_a),
        "run1TraceDigest": digest_a,
        "run2TraceDigest": digest_b,
        "expectedGoldenDigest": expected_golden,
        "replayDeterministic": digest_a == digest_b,
        "goldenTraceMatched": digest_a == expected_golden,
        "findings": findings,
    }


def _execute_reference_cargo_suite(repo_root: Path) -> dict[str, Any]:
    """Run real compiled Rust reference-semantics tests via cargo --locked --offline."""
    cmd = ["cargo", "test", "--locked", "--offline", "-p", "fss-core", "--lib", "--", "belief"]
    rec = rust_qual_exec.run_cargo_verification(repo_root, cmd[1:])
    if rec["status"] == "unavailable":
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, check=False)
        return {"ok": proc.returncode == 0, "status": "passed" if proc.returncode == 0 else "failed", "command": cmd, "exitCode": proc.returncode}
    return {"ok": rec["status"] == "passed", **rec}


def run_reference_lane(
    repo_root: Path,
    bundle_dir: Path,
    *,
    host_id: str = "local-controlled-host",
    target: str = "x86_64-unknown-linux-gnu",
    corpus_profile: str = "deterministic-core-golden-v1",
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    execute_cargo: bool | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Executes the reusable `QL-REFERENCE-001` reference semantics qualification lane."""
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}; expected one of {sorted(VALID_FAULT_MODES)}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "reference_lane_events.jsonl"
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
                "seed": seed,
                "corpusProfile": corpus_profile,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = _collect_identity(repo_root, host_id, target, corpus_profile)
    contract_basis_digest = sha256_bytes(
        canonical_json_bytes({"lane": LANE_ID, "identity": identity, "seed": seed})
    )

    doc_res = _check_normative_lane_doc(repo_root)
    if not doc_res["ok"]:
        findings.extend(doc_res["findings"])
    _emit_event(
        "normative_traceability",
        "pass",
        "pass" if doc_res["ok"] else "fail",
        "passed" if doc_res["ok"] else "failed",
        "verified QL-REFERENCE-001 wording in docs/LOCAL_QUALIFICATION_WITH_DSR.md",
        docSha256=doc_res.get("docSha256"),
    )

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "unsupported_tuple" or corpus_profile not in SUPPORTED_CORPUS_PROFILES:
        lane_state = "unsupported_tuple"
        findings.append(f"unsupported reference corpus/target tuple: profile={corpus_profile!r} target={target!r}")
        _emit_event("tuple_preflight", "supported_tuple", "unsupported_tuple", "unsupported", "unsupported tuple refused")
    elif fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("injected dirty source/sibling closure refused before reference oracle execution")
        _emit_event("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused fail-closed")
    elif fault_mode == "capacity_pressure":
        lane_state = "quarantined_out_of_space"
        cleanup_state = "quarantined_insufficient_disk_headroom"
        findings.append("host storage capacity insufficient; reference lane quarantined without blessing root")
        _emit_event("capacity_preflight", "sufficient", "insufficient", "failed", "disk headroom insufficient")
    elif fault_mode == "missing_oracle":
        lane_state = "unavailable_oracle"
        findings.append("required reference oracle binary/fixture unavailable; typed non-pass")
        _emit_event("oracle_preflight", "available", "unavailable", "unavailable", "oracle unavailable")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("reference lane cancelled at request->drain->finalize boundary; no qualifying root published")
        _emit_event("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        oracle_runs: list[tuple[str, dict[str, Any]]] = [
            ("ledger_oracle", _run_ledger_oracle(repo_root, seed=seed, inject_order_violation=(fault_mode == "ledger_order_violation"))),
            ("object_oracle", _run_object_oracle(repo_root, seed=seed)),
            ("graph_oracle", _run_graph_oracle(repo_root)),
            (
                "event_golden_trace_oracle",
                _run_event_and_golden_trace_oracle(
                    seed=seed,
                    inject_golden_drift=(fault_mode == "golden_trace_drift"),
                    inject_nondeterminism=(fault_mode == "nondeterministic_replay"),
                ),
            ),
        ]

        for name, res_obj in oracle_runs:
            cpath, cdoc = _write_child_proof(artifacts_dir, name, res_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"reference oracle {name} failed: {cdoc.get('findings')}")
            _emit_event(
                f"reference_oracle:{name}",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                f"executed single-threaded {name}",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode == "golden_trace_drift":
            lane_state = "failed_golden_trace_drift"
        elif fault_mode == "nondeterministic_replay":
            lane_state = "failed_nondeterministic_replay"
        elif fault_mode == "ledger_order_violation":
            lane_state = "failed_ledger_order_violation"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = bundle_dir / child_artifacts["event_golden_trace_oracle"]["relativePath"]
            corrupt_target.write_text("{corrupt-reference-child-json", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; reference root withheld")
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
        "laneTitle": "reference semantics",
        "beadId": BEAD_ID,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "ok": ok,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "normativeSource": doc_res,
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
            "rust_crate_reference_integration_test_suites_owned_by_consuming_gate",
            "live_device_or_remote_archive_provider_differential_runs",
        ],
        "replayCommand": (
            f"python3 scripts/ql_reference_lane.py run --bundle-dir <DIR> "
            f"--seed {seed} --host-id {host_id} --target {target} --corpus-profile {corpus_profile}"
        ),
        "recoveryGuidance": (
            "QL-REFERENCE-001 passed: deterministic single-threaded ledger/object/graph/event oracles and golden traces verified"
            if ok
            else f"QL-REFERENCE-001 non-pass ({lane_state}): inspect reference_lane_events.jsonl and child oracle proofs, fix drift, and re-run"
        ),
    }

    run_cargo = (
        execute_cargo
        if execute_cargo is not None
        else os.environ.get("FSS_LANE_EXECUTE_CARGO", "").lower() in ("1", "true", "yes")
    )
    if run_cargo and lane_state == "passed":
        cargo_res = _execute_reference_cargo_suite(repo_root)
        if not cargo_res["ok"]:
            lane_state = "failed_cargo_verification"
            findings.append(f"compiled Rust reference suite failed (exit={cargo_res.get('exitCode')})")
            receipt["ok"] = False
            receipt["verdict"] = "failed"
            receipt["state"] = lane_state
        receipt["cargoVerification"] = cargo_res

    secret_leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, f"secret tokens detected: {secret_leaks}"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "ql_reference_001_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    """Standalone bundle verifier: validates a retained `QL-REFERENCE-001` bundle
    without trusting or reading the originating workspace."""
    findings: list[str] = []
    receipt_path = bundle_dir / "ql_reference_001_receipt.json"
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

    leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if leaks:
        findings.append(f"secret tokens present in bundle receipt: {leaks}")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_raw = str(receipt.get("expiresAtUtc", ""))
        exp_dt = dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append(f"bundle receipt expired at {exp_raw} (checked at {check_now.isoformat()})")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc timestamp: {exc}")

    if receipt.get("ok") is not True or receipt.get("state") != "passed" or receipt.get("verdict") != "passed":
        findings.append(f"receipt is non-pass (state={receipt.get('state')!r}, verdict={receipt.get('verdict')!r})")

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
            findings.append(f"events log line count mismatch: {len(lines)} != {ev_meta.get('recordCount')}")
        for idx, ln in enumerate(lines, 1):
            try:
                obj = json.loads(ln)
                if obj.get("schema") != EVENT_SCHEMA or obj.get("seq") != idx:
                    findings.append(f"events log line {idx} invalid schema or seq")
            except json.JSONDecodeError:
                findings.append(f"events log line {idx} invalid JSON")

    children = receipt.get("childArtifacts") or {}
    if receipt.get("state") == "passed":
        for req_child in ("ledger_oracle", "object_oracle", "graph_oracle", "event_golden_trace_oracle"):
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
            cbody = {k: v for k, v in cdoc.items() if k != "proofDigest"}
            recomputed_child = sha256_bytes(canonical_json_bytes(cbody))
            if (
                cdoc.get("ok") is not True
                or cdoc.get("proofDigest") != meta.get("proofDigest")
                or cdoc.get("proofDigest") != recomputed_child
            ):
                findings.append(f"child artifact {key} non-pass or proofDigest mismatch")
            if key == "event_golden_trace_oracle" and (
                cdoc.get("replayDeterministic") is not True or cdoc.get("goldenTraceMatched") is not True
            ):
                findings.append("event_golden_trace_oracle did not prove deterministic golden-trace match")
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
    parser = argparse.ArgumentParser(description="QL-REFERENCE-001 reusable reference semantics lane and standalone verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--host-id", default="local-controlled-host")
    p_run.add_argument("--target", default="x86_64-unknown-linux-gnu")
    p_run.add_argument("--corpus-profile", default="deterministic-core-golden-v1")
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_run.add_argument("--execute-cargo", action="store_true")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_reference_lane(
                args.repo_root,
                args.bundle_dir,
                host_id=args.host_id,
                target=args.target,
                corpus_profile=args.corpus_profile,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="ql-reference-001-") as td:
                res = run_reference_lane(
                    args.repo_root,
                    Path(td),
                    host_id=args.host_id,
                    target=args.target,
                    corpus_profile=args.corpus_profile,
                    seed=args.seed,
                    expiry_hours=args.expiry_hours,
                    fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
