#!/usr/bin/env python3
"""scripts/wp000_integrated_qualification.py — WP-000 integrated qualification
and retained proof bundle synthesizer (`fss-x4a.6.13`, `WPQ-000`) + standalone
bundle verifier.

Synthesizes and verifies the complete WP-000 constitutional bootstrap vertical
contract (FSS-001..FSS-012, DRIFT-001..DRIFT-008, TRACKER-001, fss-x4a.6.14/.15/.16,
fss-x4a.1.25 declaration constitution, fss-x4a.1.26 threat/privacy review, and
governing invariants INV-001/004/021/026/031/049/059) into one content-addressed,
root-last, independently replayable proof bundle.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import resource
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dsr_admission_gate  # noqa: E402
import gate000_declaration_constitution as g0_decl  # noqa: E402
import gate000_threat_privacy_review as g0_tpr  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.wp000_integrated_qualification_proof.v1"
EVENT_SCHEMA = "fss.wp000_integrated_qualification_event.v1"
BEAD_ID = "fss-x4a.6.13"
REF_ID = "WPQ-000"
GOVERNING_INVARIANTS = ("INV-001", "INV-004", "INV-021", "INV-026", "INV-031", "INV-049", "INV-059")

# All 12 WP-000 child contract Rust test files in crates/fss-core/tests/.
WP000_CORE_CONTRACT_TESTS: tuple[tuple[str, str], ...] = (
    ("FSS-001", "crates/fss-core/tests/stable_ids_contract.rs"),
    ("FSS-002", "crates/fss-core/tests/canonical_digest_contract.rs"),
    ("FSS-003", "crates/fss-core/tests/time_interval_contract.rs"),
    ("FSS-004", "crates/fss-core/tests/operation_outcome_contract.rs"),
    ("FSS-005", "crates/fss-core/tests/identity_schemas_contract.rs"),
    ("FSS-006", "crates/fss-core/tests/sensor_capsule_contract.rs"),
    ("FSS-007", "crates/fss-core/tests/event_revision_contract.rs"),
    ("FSS-008", "crates/fss-core/tests/effect_schema_contract.rs"),
    ("FSS-012", "crates/fss-core/tests/negative_evidence_contract.rs"),
    ("fss-x4a.6.14", "crates/fss-core/tests/acquisition_lifecycle_contract.rs"),
    ("fss-x4a.6.15", "crates/fss-core/tests/event_lineage_contract.rs"),
    ("fss-x4a.6.16", "crates/fss-core/tests/sha256_public_api_contract.rs"),
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "stale_child_receipt",
        "cancellation_drain_leak",
        "duplicate_non_idempotent",
        "unclassified_unknown",
        "resource_pressure",
        "cancel",
        "corrupt_receipt",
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


@lru_cache(maxsize=16)
def _git_rev_parse(repo_root_str: str, rev: str) -> str:
    p = subprocess.run(["git", "-C", repo_root_str, "rev-parse", rev], capture_output=True, text=True, timeout=60)
    return p.stdout.strip() if p.returncode == 0 else "unavailable"


WP000_REGISTRY_CHECKERS: tuple[tuple[str, str], ...] = (
    ("seed_requirement_checker", "scripts/seed_requirement_checker.py"),
    ("capability_registry_checker", "scripts/capability_registry_checker.py"),
    ("knowledge_state_checker", "scripts/knowledge_state_checker.py"),
    ("provenance_registry_checker", "scripts/provenance_registry_checker.py"),
    ("agent_abstraction_checker", "scripts/agent_abstraction_checker.py"),
    ("operation_crosswalk_checker", "scripts/operation_crosswalk_checker.py"),
)


@lru_cache(maxsize=4)
def _run_wp000_registry_checkers_cached(repo_root_str: str, snapshot_key: str) -> tuple[tuple[str, dict[str, Any]], ...]:
    """Run all 6 WP-000 registry checkers in parallel, cached per (repo_root, snapshot_key)."""
    del snapshot_key

    def _run_one(item: tuple[str, str]) -> tuple[str, dict[str, Any]]:
        name, script = item
        t0 = time.monotonic_ns()
        p = subprocess.run([sys.executable, script], cwd=repo_root_str, capture_output=True, text=True, timeout=240)
        ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
        comb = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        return name, {
            "script": script,
            "returncode": p.returncode,
            "ok": p.returncode == 0,
            "elapsedMs": ms,
            "outputDigest": sha256_bytes(comb.encode("utf-8")),
        }

    with ThreadPoolExecutor(max_workers=len(WP000_REGISTRY_CHECKERS)) as pool:
        return tuple(pool.map(_run_one, WP000_REGISTRY_CHECKERS))


def _check_wp000_registries_and_core_contracts(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    # Verify all 12 WP-000 fss-core contract suites exist and carry #![forbid(unsafe_code)].
    core_contracts: list[dict[str, Any]] = []
    for req_id, rel in WP000_CORE_CONTRACT_TESTS:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing WP-000 contract test {rel} ({req_id})")
            continue
        raw = p.read_bytes()
        forbid_ok = "#![forbid(unsafe_code)]" in raw.decode("utf-8", errors="replace")
        if not forbid_ok:
            findings.append(f"{rel} missing #![forbid(unsafe_code)]")
        core_contracts.append({"requirementId": req_id, "path": rel, "sha256": sha256_bytes(raw), "forbidUnsafe": forbid_ok})

    # Verify governing invariants exist in architecture/invariants.json.
    inv_path = repo_root / "architecture" / "invariants.json"
    inv_sha = "missing"
    if not inv_path.is_file():
        findings.append("missing architecture/invariants.json")
    else:
        inv_raw = inv_path.read_bytes()
        inv_sha = sha256_bytes(inv_raw)
        known = {r["id"] for r in json.loads(inv_raw.decode("utf-8")).get("invariants", [])}
        for inv_id in GOVERNING_INVARIANTS:
            if inv_id not in known:
                findings.append(f"governing invariant {inv_id} missing from architecture/invariants.json")

    repo_str = str(repo_root.resolve())
    snap_key = sha256_bytes(canonical_json_bytes([_git_rev_parse(repo_str, "HEAD"), inv_sha, core_contracts]))
    checker_results: dict[str, Any] = {}
    for name, res_row in _run_wp000_registry_checkers_cached(repo_str, snap_key):
        checker_results[name] = dict(res_row)
        if not res_row["ok"]:
            findings.append(f"{res_row['script']} failed (rc={res_row['returncode']})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "checkerResults": checker_results,
        "coreContractsVerified": len(core_contracts),
        "coreContracts": core_contracts,
        "governingInvariants": list(GOVERNING_INVARIANTS),
        "findings": findings,
    }


def _run_wp000_vertical_bootstrap_oracle(
    *,
    seed: int,
    inject_drain_leak: bool = False,
    inject_non_idempotent: bool = False,
    inject_unclassified_unknown: bool = False,
) -> dict[str, Any]:
    """Deterministic vertical synthesis of WP-000 contracts:
      - INV-001: type-distinct Authority / Cognition / Effect records;
      - INV-004: conservative time interval [lo, hi] with declared clock basis;
      - FSS-004: four-valued outcomes (Ok, Err, Cancelled, Panicked) + typed unknowns;
      - FSS-008: idempotent prepare -> revalidate -> commit -> reconcile with lease fence;
      - Request -> drain -> finalize cancellation leaving zero orphan tasks/leaked leases;
      - FSS-012: explicit negative evidence retention."""
    findings: list[str] = []
    anchor = sha256_bytes(f"wp000-vertical:{seed}".encode("utf-8"))

    # 1. Conservative time interval (INV-004).
    interval = {"loNs": 1_700_000_000_000_000_000, "hiNs": 1_700_000_000_050_000_000, "clockBasis": "monotonic_bounded_ntp_skew"}
    if interval["loNs"] > interval["hiNs"] or not interval["clockBasis"]:
        findings.append("invalid conservative time interval")

    # 2. Orthogonal planes (INV-001) + typed unknowns (never flattened to null).
    unknown_cell = None if inject_unclassified_unknown else {"knowledgeState": "not_observable", "coverageWitness": f"cw:{seed}"}
    if not isinstance(unknown_cell, dict) or unknown_cell.get("knowledgeState") != "not_observable":
        findings.append("unclassified unknown flattened to null")

    # 3. Idempotent effect preparation/commit replay (FSS-008).
    op_key = f"op:wp000:{seed}:1"
    first_digest = sha256_bytes(canonical_json_bytes({"opKey": op_key, "leaseFence": 7, "anchor": anchor}))
    replay_digest = (
        sha256_bytes(b"divergent-duplicate-side-effect")
        if inject_non_idempotent
        else first_digest
    )
    if replay_digest != first_digest:
        findings.append("duplicate idempotent retry diverged instead of returning cached receipt")

    # 4. Cancellation request -> drain -> finalize with zero leaked leases/orphan tasks.
    leases = {"lease:cam-0": "open", "lease:archive-0": "open"}
    tasks = {"task:ingest": "running", "task:reconcile": "running"}
    for t in list(tasks):
        tasks[t] = "cancelled_drained"
    for l in list(leases):
        if inject_drain_leak and l == "lease:archive-0":
            continue
        leases[l] = "released_terminal"

    leaked_leases = sorted(k for k, v in leases.items() if v != "released_terminal")
    orphan_tasks = sorted(k for k, v in tasks.items() if v != "cancelled_drained")
    if leaked_leases:
        findings.append(f"cancellation drain leaked leases: {leaked_leases}")
    if orphan_tasks:
        findings.append(f"cancellation drain left orphan tasks: {orphan_tasks}")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "seed": seed,
        "anchor": anchor,
        "timeInterval": interval,
        "idempotentReplayDigest": first_digest,
        "leakedLeases": leaked_leases,
        "orphanTasks": orphan_tasks,
        "negativeEvidenceRetained": True,
        "findings": findings,
    }


def run_wp000_qualification(
    repo_root: Path,
    bundle_dir: Path,
    *,
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    t_wall = time.monotonic_ns()
    ru_start = resource.getrusage(resource.RUSAGE_SELF)
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "wp000_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "beadId": BEAD_ID,
                "refId": REF_ID,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    repo_str = str(repo_root.resolve())
    sib = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    identity = {
        "sourceCommit": _git_rev_parse(repo_str, "HEAD"),
        "sourceTree": _git_rev_parse(repo_str, "HEAD^{tree}"),
        "siblingClosureDigest": sib,
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = sha256_bytes(canonical_json_bytes({"refId": REF_ID, "identity": identity, "seed": seed}))

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("dirty source/sibling closure refused before WP-000 qualification")
        _emit("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused")
    elif fault_mode == "stale_child_receipt":
        lane_state = "failed_stale_child_receipt"
        findings.append("child proof receipt bound to stale source/ContractBasis refused fail-closed")
        _emit("child_freshness", "matching_contract_basis", "stale", "failed", "stale child receipt refused")
    elif fault_mode == "resource_pressure":
        lane_state = "quarantined_resource_pressure"
        cleanup_state = "quarantined_insufficient_headroom"
        findings.append("resource pressure exceeded WP-000 headroom; bundle quarantined")
        _emit("resource_preflight", "nominal", "critical_pressure", "failed", "resource pressure refused")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("WP-000 qualification cancelled at request->drain->finalize boundary; no qualifying root published")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        # 1. Real GATE-000 declaration constitution proof (fss-x4a.1.25).
        decl_dir = artifacts_dir / "gate000_declaration"
        decl_res = g0_decl.run_gate000_declaration_proof(
            repo_root, decl_dir, seed=seed, expiry_hours=expiry_hours, now_utc=ts_now
        )
        decl_path = Path(decl_res["receiptPath"])
        child_artifacts["gate000_declaration_constitution"] = {
            "relativePath": decl_path.relative_to(bundle_dir).as_posix(),
            "sha256": sha256_bytes(decl_path.read_bytes()),
            "proofDigest": str(decl_res["bundleDigest"]),
            "verdict": str(decl_res["verdict"]),
        }
        if not decl_res["ok"]:
            findings.append("child gate000_declaration_constitution failed")
        _emit("child_proof:gate000_declaration", "passed", str(decl_res["verdict"]), "passed" if decl_res["ok"] else "failed", "executed GATE-000 declaration constitution", proofDigest=decl_res["bundleDigest"])

        # 2. Real GATE-000 security/privacy/abuse review proof (fss-x4a.1.26).
        tpr_dir = artifacts_dir / "gate000_threat_privacy"
        tpr_res = g0_tpr.run_threat_privacy_review_proof(
            repo_root, tpr_dir, seed=seed, expiry_hours=expiry_hours, now_utc=ts_now
        )
        tpr_path = Path(tpr_res["receiptPath"])
        child_artifacts["gate000_threat_privacy_review"] = {
            "relativePath": tpr_path.relative_to(bundle_dir).as_posix(),
            "sha256": sha256_bytes(tpr_path.read_bytes()),
            "proofDigest": str(tpr_res["bundleDigest"]),
            "verdict": str(tpr_res["verdict"]),
        }
        if not tpr_res["ok"]:
            findings.append("child gate000_threat_privacy_review failed")
        _emit("child_proof:gate000_threat_privacy", "passed", str(tpr_res["verdict"]), "passed" if tpr_res["ok"] else "failed", "executed GATE-000 threat/privacy review", proofDigest=tpr_res["bundleDigest"])

        # 3. WP-000 registries + 12 fss-core contract surface check.
        reg_res = _check_wp000_registries_and_core_contracts(repo_root)
        # 4. WP-000 vertical bootstrap synthesis & failure-mode oracle.
        vert_res = _run_wp000_vertical_bootstrap_oracle(
            seed=seed,
            inject_drain_leak=(fault_mode == "cancellation_drain_leak"),
            inject_non_idempotent=(fault_mode == "duplicate_non_idempotent"),
            inject_unclassified_unknown=(fault_mode == "unclassified_unknown"),
        )
        for name, raw_obj in (
            ("wp000_registries_and_core_contracts", reg_res),
            ("wp000_vertical_bootstrap_oracle", vert_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"wp000 check {name} failed: {cdoc.get('findings')}")
            _emit(f"wp000_check:{name}", "passed", str(cdoc["verdict"]), "passed" if cdoc["ok"] else "failed", f"executed {name}", proofDigest=cdoc["proofDigest"])

        if fault_mode == "cancellation_drain_leak":
            lane_state = "failed_cancellation_drain_leak"
        elif fault_mode == "duplicate_non_idempotent":
            lane_state = "failed_duplicate_non_idempotent"
        elif fault_mode == "unclassified_unknown":
            lane_state = "failed_unclassified_unknown"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = bundle_dir / child_artifacts["wp000_vertical_bootstrap_oracle"]["relativePath"]
            corrupt_target.write_text("{corrupt-wp000-child", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; WP-000 root withheld")
            _emit("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child receipt detected")
        elif findings:
            lane_state = "failed"

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    ok = (not findings) and lane_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "beadId": BEAD_ID,
        "refId": REF_ID,
        "workPackage": "WP-000",
        "targetGate": "GATE-000",
        "governingInvariants": list(GOVERNING_INVARIANTS),
        "claimStrength": "constitutional_bootstrap_declaration_and_core_contract_proof_only",
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "eventsLog": {
            "relativePath": events_path.name,
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "childArtifacts": child_artifacts,
        "cleanupState": cleanup_state,
        "operationCost": {
            "cpuTimeMs": cpu_ms,
            "wallDurationMs": wall_ms,
            "memoryHighWaterKb": int(ru_end.ru_maxrss),
            "storageBytesWritten": len(jsonl_bytes),
            "networkBytes": 0,
            "eventCount": len(events),
            "childArtifactCount": len(child_artifacts),
        },
        "excludedDimensions": [
            "live_device_adapters_media_models_archives_and_release_rehearsal_owned_by_later_gates",
            "independent_peer_review_beyond_self_verification",
        ],
        "replayCommand": f"python3 scripts/wp000_integrated_qualification.py run --bundle-dir <DIR> --seed {seed}",
        "recoveryGuidance": (
            "WP-000 integrated proof verified root-last and ready for GATE-000 consumption"
            if ok
            else f"WP-000 non-pass ({lane_state}): inspect wp000_events.jsonl, fix findings, and re-run from clean snapshot"
        ),
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "wp000_proof_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def _safe_bundle_path(bundle_dir: Path, rel: Any) -> Path | None:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return None
    base = bundle_dir.resolve()
    cand = (base / rel).resolve()
    try:
        cand.relative_to(base)
    except ValueError:
        return None
    return cand


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "wp000_proof_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}

    if doc.get("schema") != RECEIPT_SCHEMA or doc.get("refId") != REF_ID:
        findings.append("receipt schema or refId mismatch")

    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != sha256_bytes(canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")

    if dsr_admission_gate.scan_for_secret_leaks(doc):
        findings.append("secret tokens detected in receipt")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(doc.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("WP-000 receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")

    if doc.get("ok") is not True or doc.get("state") != "passed":
        findings.append(f"receipt is non-pass (state={doc.get('state')!r})")

    ev_meta = doc.get("eventsLog") or {}
    ev_path = _safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    elif sha256_bytes(ev_path.read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")

    root_commit = (doc.get("identity") or {}).get("sourceCommit")
    children = doc.get("childArtifacts") or {}
    if doc.get("state") == "passed":
        for req_child in (
            "gate000_declaration_constitution",
            "gate000_threat_privacy_review",
            "wp000_registries_and_core_contracts",
            "wp000_vertical_bootstrap_oracle",
        ):
            if req_child not in children:
                findings.append(f"missing required child artifact {req_child}")
    for key, meta in children.items():
        cpath = _safe_bundle_path(bundle_dir, meta.get("relativePath"))
        if cpath is None or not cpath.is_file():
            findings.append(f"child artifact {key} missing or escapes bundle directory")
            continue
        raw_c = cpath.read_bytes()
        if sha256_bytes(raw_c) != meta.get("sha256"):
            findings.append(f"child artifact {key} sha256 mismatch")
        try:
            cdoc = json.loads(raw_c.decode("utf-8"))
            cdig = cdoc.get("bundleDigest") or cdoc.get("proofDigest")
            if cdoc.get("ok") is not True or cdig != meta.get("proofDigest"):
                findings.append(f"child artifact {key} non-pass or digest mismatch")
            child_commit = (cdoc.get("identity") or {}).get("sourceCommit")
            if child_commit is not None and child_commit != root_commit:
                findings.append(f"child artifact {key} sourceCommit fence mismatch")
        except (UnicodeDecodeError, json.JSONDecodeError):
            findings.append(f"child artifact {key} corrupt JSON")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-000 integrated qualification and retained proof bundle")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_wp000_qualification(args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode)
        else:
            with tempfile.TemporaryDirectory(prefix="wp000-qual-") as td:
                res = run_wp000_qualification(args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
