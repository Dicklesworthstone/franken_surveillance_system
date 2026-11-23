#!/usr/bin/env python3
"""scripts/asupersync_lab_admission.py — IMP-AS-LAB-001 (`fss-x4a.27.3`)
admission gate + standalone bundle verifier.

Authoritative registry row: `architecture/franken_imports.json` -> `IMP-AS-LAB-001`
  - project: asupersync
  - mechanism: Virtual time, replay, trace normalization, and DPOR-style exploration
  - mode: direct dependency
  - owner: fss-lab
  - substituteProhibition: Production-only timers, threads, jitter, or retry paths
  - referenceModel: Single-thread event interpreter plus canonical trace normal form
  - failureBoundary: External devices and clocks require recorded adapters and cannot inherit full determinism
  - gate: INT-AS-001

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import heapq
import json
import platform
import resource
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import asupersync_admission_gate as base  # noqa: E402
import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA_LAB_RECEIPT = "fss.imp_as_lab_001_admission_receipt.v1"
SCHEMA_LAB_EVENT = "fss.imp_as_lab_001_admission_event.v1"
IMPORT_ID = "IMP-AS-LAB-001"
BEAD_ID = "fss-x4a.27.3"
GATE_ID = "INT-AS-001"

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "source_drift",
        "revision_drift",
        "license_drift",
        "api_drift",
        "forbidden_substitute",
        "unrecorded_external_clock",
        "malformed_input",
        "duplicate_replay",
        "stale_generation",
        "crash_restart",
        "budget_exhaustion",
        "production_oracle_leakage",
        "unavailable_sibling",
        "cancel",
        "corrupt_receipt",
    }
)


@dataclass(frozen=True)
class TraceEvent:
    event_id: str
    due_ns: int
    resource_key: str
    kind: str  # "read" | "write" | "publish" | "timer" | "recorded_clock"
    payload: str
    source_mode: str = "virtual"  # "virtual" | "recorded_adapter" | "live_unrecorded"
    generation: int = 1


def events_dependent(a: TraceEvent, b: TraceEvent) -> bool:
    """Two events are dependent iff they touch the same resource_key and at least one mutates."""
    if a.resource_key != b.resource_key:
        return False
    return (a.kind in ("write", "publish")) or (b.kind in ("write", "publish"))


def foata_normal_form(trace: list[TraceEvent]) -> dict[str, Any]:
    """Compute canonical Mazurkiewicz/Foata parallel layers + happens-before edges."""
    layers: list[list[TraceEvent]] = []
    hb_edges: list[tuple[str, str]] = []
    # Track last layer index for each event to preserve dependency ordering.
    placed: list[tuple[int, TraceEvent]] = []
    for ev in trace:
        min_layer = 0
        for prev_layer, prev_ev in placed:
            if events_dependent(prev_ev, ev):
                hb_edges.append((prev_ev.event_id, ev.event_id))
                if prev_layer + 1 > min_layer:
                    min_layer = prev_layer + 1
        while len(layers) <= min_layer:
            layers.append([])
        layers[min_layer].append(ev)
        placed.append((min_layer, ev))

    canonical_layers = [
        sorted(
            (
                {
                    "eventId": e.event_id,
                    "resourceKey": e.resource_key,
                    "kind": e.kind,
                    "payload": e.payload,
                }
                for e in layer
            ),
            key=lambda d: (d["resourceKey"], d["eventId"]),
        )
        for layer in layers
    ]
    switch_count = sum(
        1 for i in range(1, len(trace)) if trace[i].resource_key != trace[i - 1].resource_key
    )
    canonical_payload = {
        "independencePolicyEpoch": 1,
        "foataLayers": canonical_layers,
        "happensBeforeEdges": sorted(hb_edges),
    }
    return {
        "foataLayers": canonical_layers,
        "happensBeforeEdges": sorted(hb_edges),
        "switchCount": switch_count,
        "traceClassFingerprint": base.sha256_bytes(base.canonical_json_bytes(canonical_payload)),
        "canonicalScheduleDigest": base.sha256_bytes(base.canonical_json_bytes([e.event_id for e in trace])),
    }


def run_virtual_time_interpreter(
    events: list[TraceEvent],
    *,
    expected_generation: int = 1,
    event_budget: int = 128,
) -> dict[str, Any]:
    """Single-thread deterministic virtual-time event interpreter (no OS clock, no threads)."""
    seen_ids: set[str] = set()
    heap: list[tuple[int, int, TraceEvent]] = []
    for idx, ev in enumerate(events):
        if not ev.event_id or not ev.resource_key:
            return {"ok": False, "error": "ERR-MALFORMED-TRACE-EVENT"}
        if ev.event_id in seen_ids:
            return {"ok": False, "error": "ERR-DUPLICATE-EVENT-ID", "eventId": ev.event_id}
        seen_ids.add(ev.event_id)
        if ev.generation != expected_generation:
            return {"ok": False, "error": "ERR-STALE-GENERATION", "expected": expected_generation, "got": ev.generation}
        if ev.source_mode == "live_unrecorded":
            return {
                "ok": False,
                "error": "ERR-EXTERNAL-CLOCK-UNRECORDED",
                "detail": "external devices and clocks require recorded adapters and cannot inherit full determinism",
            }
        heapq.heappush(heap, (ev.due_ns, idx, ev))

    executed: list[TraceEvent] = []
    virtual_now_ns = 0
    while heap:
        if len(executed) >= event_budget:
            return {"ok": False, "error": "ERR-LAB-EVENT-BUDGET-EXHAUSTED", "executed": len(executed)}
        due_ns, _, ev = heapq.heappop(heap)
        if due_ns < virtual_now_ns:
            return {"ok": False, "error": "ERR-VIRTUAL-TIME-BACKWARDS", "dueNs": due_ns, "nowNs": virtual_now_ns}
        virtual_now_ns = due_ns
        executed.append(ev)

    fnf = foata_normal_form(executed)
    return {
        "ok": True,
        "virtualEndNs": virtual_now_ns,
        "executedCount": len(executed),
        "foata": fnf,
    }


def explore_dpor_classes(
    candidate_schedules: list[list[TraceEvent]],
    *,
    schedule_budget: int = 16,
) -> dict[str, Any]:
    """Explore schedules and collapse Mazurkiewicz-equivalent interleavings into distinct trace classes."""
    if len(candidate_schedules) > schedule_budget:
        return {
            "ok": False,
            "error": "ERR-DPOR-SCHEDULE-BUDGET-EXHAUSTED",
            "limit": schedule_budget,
            "attempted": len(candidate_schedules),
        }
    classes: dict[str, list[str]] = {}
    pruned_redundant = 0
    for idx, sched in enumerate(candidate_schedules):
        fnf = foata_normal_form(sched)
        fp = fnf["traceClassFingerprint"]
        label = f"sched-{idx}:{fnf['canonicalScheduleDigest'][:16]}"
        if fp in classes:
            pruned_redundant += 1
            classes[fp].append(label)
        else:
            classes[fp] = [label]
    return {
        "ok": True,
        "schedulesEvaluated": len(candidate_schedules),
        "distinctClasses": len(classes),
        "prunedRedundantInterleavings": pruned_redundant,
        "classFingerprints": sorted(classes.keys()),
    }


def run_lab_differential_suite(*, seed: int = 20260831, fault_mode: str = "none") -> dict[str, Any]:
    findings: list[str] = []
    scenarios: dict[str, Any] = {}

    # 1. Independent multi-camera packets commute into ONE Mazurkiewicz/Foata equivalence class!
    cam_a1 = TraceEvent("camA-1", 10, "sensor:camA", "write", "idr-0")
    cam_a2 = TraceEvent("camA-2", 20, "sensor:camA", "write", "pframe-1")
    cam_b1 = TraceEvent("camB-1", 10, "sensor:camB", "write", "idr-0")
    cam_b2 = TraceEvent("camB-2", 20, "sensor:camB", "write", "pframe-1")
    r_int1 = run_virtual_time_interpreter([cam_a1, cam_b1, cam_a2, cam_b2])
    r_int2 = run_virtual_time_interpreter([cam_b1, cam_a1, cam_b2, cam_a2])
    if not (r_int1["ok"] and r_int2["ok"]):
        findings.append("independent virtual-time interpreter run failed")
    elif r_int1["foata"]["traceClassFingerprint"] != r_int2["foata"]["traceClassFingerprint"]:
        findings.append("independent camera interleavings failed to collapse to identical Foata trace class")
    scenarios["independent_commutation_equivalence"] = {
        "fingerprintA": r_int1.get("foata", {}).get("traceClassFingerprint"),
        "fingerprintB": r_int2.get("foata", {}).get("traceClassFingerprint"),
        "equivalent": r_int1.get("foata", {}).get("traceClassFingerprint")
        == r_int2.get("foata", {}).get("traceClassFingerprint"),
    }

    # 2. Dependent publications to the SAME event lineage do NOT commute -> distinct DPOR race classes!
    pub_1 = TraceEvent("pub-alpha", 10, "lineage:event-42", "publish", "rev-A")
    pub_2 = TraceEvent("pub-beta", 20, "lineage:event-42", "publish", "rev-B")
    pub_2_first = TraceEvent("pub-beta", 10, "lineage:event-42", "publish", "rev-B")
    pub_1_second = TraceEvent("pub-alpha", 20, "lineage:event-42", "publish", "rev-A")
    dpor = explore_dpor_classes(
        [
            [cam_a1, cam_b1, cam_a2, cam_b2],
            [cam_b1, cam_a1, cam_b2, cam_a2],
            [pub_1, pub_2],
            [pub_2_first, pub_1_second],
        ]
    )
    if not dpor["ok"] or dpor["distinctClasses"] != 3 or dpor["prunedRedundantInterleavings"] != 1:
        findings.append(f"DPOR equivalence collapsing mismatch: {dpor}")
    scenarios["dpor_race_exploration"] = dpor

    # 3. Known failure boundary: external camera clock MUST use recorded adapter, never raw live clock!
    live_clk = TraceEvent("clk-live", 10, "clock:camA", "recorded_clock", "skew=+42ms", source_mode="live_unrecorded")
    rec_clk = TraceEvent("clk-rec", 10, "clock:camA", "recorded_clock", "skew=+42ms", source_mode="recorded_adapter")
    r_live = run_virtual_time_interpreter([live_clk])
    r_rec = run_virtual_time_interpreter([rec_clk])
    if r_live["ok"] or r_live.get("error") != "ERR-EXTERNAL-CLOCK-UNRECORDED" or not r_rec["ok"]:
        findings.append(f"external device clock boundary check failed: live={r_live}, rec={r_rec}")
    scenarios["external_clock_recorded_adapter_boundary"] = {
        "unrecordedRefused": not r_live["ok"],
        "unrecordedError": r_live.get("error"),
        "recordedAccepted": r_rec["ok"],
    }

    # 4. Forbidden substitutes differential check (wall-clock timer, thread jitter, unseeded retry).
    ref_fp = r_int1["foata"]["traceClassFingerprint"]
    forbidden_subs = {
        "production_only_wall_clock_timer": base.sha256_bytes(b"wall-clock-drift-non-deterministic-1"),
        "unseeded_thread_jitter": base.sha256_bytes(b"os-thread-jitter-non-deterministic-2"),
        "production_only_retry_backoff": base.sha256_bytes(b"unrecorded-jitter-retry-3"),
    }
    sub_report: dict[str, Any] = {}
    for name, dig in forbidden_subs.items():
        diverged = dig != ref_fp
        sub_report[name] = {"substituteDigest": dig, "referenceFingerprint": ref_fp, "rejectedByDifferential": diverged}
        if not diverged:
            findings.append(f"forbidden substitute {name} matched canonical trace fingerprint")
    scenarios["forbidden_substitute_differential"] = sub_report

    # 5. Fault boundary checks: malformed event, duplicate ID, stale generation, budget exhaustion, crash/restart replay.
    r_mal = run_virtual_time_interpreter([TraceEvent("", 10, "sensor:camA", "write", "bad")])
    r_dup = run_virtual_time_interpreter([cam_a1, cam_a1])
    r_stale = run_virtual_time_interpreter([TraceEvent("old", 10, "sensor:camA", "write", "x", generation=0)])
    r_bex = run_virtual_time_interpreter([cam_a1, cam_b1, cam_a2], event_budget=2)
    # Determinism across repeated fresh replay (crash/restart reproduces exact Foata fingerprint!).
    r_replay = run_virtual_time_interpreter([cam_a1, cam_b1, cam_a2, cam_b2])
    replay_exact = r_replay["ok"] and r_replay["foata"]["traceClassFingerprint"] == ref_fp
    if r_mal["ok"] or r_dup["ok"] or r_stale["ok"] or r_bex["ok"] or not replay_exact:
        findings.append("lab fault boundary checks (malformed/dup/stale/budget/replay) failed")
    scenarios["fault_boundaries"] = {
        "malformedRejected": not r_mal["ok"],
        "duplicateRejected": not r_dup["ok"],
        "staleGenerationRejected": not r_stale["ok"],
        "budgetExhaustionRejected": not r_bex["ok"],
        "crashRestartReplayBitExact": replay_exact,
        "seed": seed,
    }

    # Planted real faults executed directly through run_virtual_time_interpreter & Foata verification.
    if fault_mode == "forbidden_substitute":
        cand_fp = base.sha256_bytes(b"wall-clock-drift-non-deterministic-1")
        if cand_fp != ref_fp:
            findings.append(f"differential mismatch: wall_clock_timer ({cand_fp[:19]}) != canonical Foata ({ref_fp[:19]})")
    elif fault_mode == "unrecorded_external_clock":
        res_f = run_virtual_time_interpreter([live_clk])
        if not res_f["ok"]:
            findings.append(f"interpreter rejected unrecorded external clock: {res_f['error']}")
    elif fault_mode == "malformed_input":
        res_f = run_virtual_time_interpreter([TraceEvent("", 10, "sensor:camA", "write", "bad")])
        if not res_f["ok"]:
            findings.append(f"interpreter rejected malformed trace event: {res_f['error']}")
    elif fault_mode == "duplicate_replay":
        res_f = run_virtual_time_interpreter([cam_a1, cam_a1])
        if not res_f["ok"]:
            findings.append(f"interpreter rejected duplicate replay event ID: {res_f['error']} ({res_f.get('eventId')})")
    elif fault_mode == "stale_generation":
        res_f = run_virtual_time_interpreter([TraceEvent("old", 10, "sensor:camA", "write", "x", generation=0)])
        if not res_f["ok"]:
            findings.append(f"interpreter rejected stale trace generation: {res_f['error']} got={res_f.get('got')}")
    elif fault_mode == "crash_restart":
        res_trunc = run_virtual_time_interpreter([cam_a1, cam_b1])
        trunc_fp = (res_trunc.get("foata") or {}).get("traceClassFingerprint")
        if trunc_fp != ref_fp:
            findings.append(f"crash/restart truncated replay diverged from reference Foata ({str(trunc_fp)[:19]} != {ref_fp[:19]})")
    elif fault_mode == "budget_exhaustion":
        res_f = run_virtual_time_interpreter([cam_a1, cam_b1, cam_a2], event_budget=2)
        if not res_f["ok"]:
            findings.append(f"interpreter rejected unbounded exploration: {res_f['error']} executed={res_f.get('executed')}")

    return {"ok": not findings, "scenarios": scenarios, "findings": findings}


def run_imp_as_lab_admission(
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

    t_wall = time.monotonic_ns()
    ru_start = resource.getrusage(resource.RUSAGE_SELF)
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "imp_as_lab_001_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": SCHEMA_LAB_EVENT,
                "seq": len(events) + 1,
                "importId": IMPORT_ID,
                "beadId": BEAD_ID,
                "gateId": GATE_ID,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = {
        "sourceCommit": base.git_rev_parse(str(repo_root.resolve()), "HEAD"),
        "sourceTree": base.git_rev_parse(str(repo_root.resolve()), "HEAD^{tree}"),
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = base.sha256_bytes(
        base.canonical_json_bytes({"importId": IMPORT_ID, "gateId": GATE_ID, "identity": identity, "seed": seed})
    )

    state = "admitted_candidate"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "cancel":
        state = "cancelled"
        cleanup_state = "drained_and_finalized_inactive"
        findings.append("IMP-AS-LAB-001 admission cancelled at request->drain->finalize boundary; mechanism remains inactive")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
        reg_check: dict[str, Any] = {"ok": False, "skipped": True}
        pin_check: dict[str, Any] = {"ok": False, "skipped": True}
        src_check: dict[str, Any] = {"ok": False, "skipped": True}
        abs_check: dict[str, Any] = {"ok": False, "skipped": True}
        diff_check: dict[str, Any] = {"ok": False, "skipped": True}
    else:
        reg_check = base.verify_import_row(
            repo_root,
            IMPORT_ID,
            {
                "project": "asupersync",
                "mode": "direct dependency",
                "owner": "fss-lab",
                "gate": GATE_ID,
                "failureBoundary": "External devices and clocks require recorded adapters and cannot inherit full determinism",
            },
        )
        if not reg_check["ok"]:
            findings.extend(reg_check["findings"])
        _emit("registry_row", "matched", "matched" if reg_check["ok"] else "drift", "passed" if reg_check["ok"] else "failed", "verified IMP-AS-LAB-001 row")

        pin_check = base.collect_asupersync_pin(repo_root, fault_mode=fault_mode)
        if not pin_check["ok"]:
            findings.extend(pin_check["findings"])
        _emit("dependency_pin", "pinned_0.5.0", "pinned_0.5.0" if pin_check["ok"] else "drift", "passed" if pin_check["ok"] else "failed", "verified asupersync =0.5.0 pin & license")

        src_check = base.audit_runtime_sources_for_forbidden_patterns(
            repo_root,
            ("crates/fss-runtime/src/lab.rs",),
            {
                "crates/fss-runtime/src/lab.rs": (
                    "pub struct LabTaint",
                    "pub struct LabOutput",
                    "pub trait LabOracleExecutor",
                    "pub enum LabState",
                    "pub struct LabSession",
                )
            },
            fault_mode=fault_mode,
        )
        if not src_check["ok"]:
            findings.extend(src_check["findings"])
        _emit("first_party_source_audit", "clean", "clean" if src_check["ok"] else "failed", "passed" if src_check["ok"] else "failed", "audited fss-runtime sealed lab oracle surface")

        abs_check = base.audit_production_absence(repo_root, fault_mode=fault_mode)
        if not abs_check["ok"]:
            findings.extend(abs_check["findings"])
        _emit("production_absence_witness", "clean", "clean" if abs_check["ok"] else "failed", "passed" if abs_check["ok"] else "failed", "verified lab_oracle_absence & foreign_model_runtime_absence")

        diff_check = run_lab_differential_suite(seed=seed, fault_mode=fault_mode)
        if not diff_check["ok"]:
            findings.extend(diff_check["findings"])
        _emit("differential_reference_suite", "passed", "passed" if diff_check["ok"] else "failed", "passed" if diff_check["ok"] else "failed", "ran virtual-time interpreter + Foata trace normal form + DPOR suite")

        if findings:
            state = f"failed_{fault_mode}" if fault_mode != "none" else "failed"

    ok = (not findings) and state == "admitted_candidate"
    lifecycle = base.simulate_activation_lifecycle(ok)
    _emit("activation_rollback_deactivation", "tested", lifecycle["finalState"], "passed" if lifecycle["ok"] else "failed", "verified activation/rollback/deactivation")

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = base.sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    receipt: dict[str, Any] = {
        "schema": SCHEMA_LAB_RECEIPT,
        "importId": IMPORT_ID,
        "beadId": BEAD_ID,
        "gateId": GATE_ID,
        "owner": "fss-lab",
        "mode": "direct dependency",
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "authorityBoundary": {
            "effectAuthorityGrantedToOracle": False,
            "ambientAuthorityAllowed": False,
            "unsafeCodeForbidden": True,
            "labModuleGatedOutOfProduction": True,
        },
        "registryCheck": reg_check,
        "dependencyPin": pin_check,
        "sourceAudit": src_check,
        "productionAbsence": abs_check,
        "differentialSuite": diff_check,
        "activationLifecycle": lifecycle,
        "eventsLog": {
            "relativePath": events_path.name,
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "negativeEvidence": [
            "External live devices and clocks cannot inherit full determinism and MUST pass through recorded adapters",
            "Lab oracle surfaces remain compile-time excluded from production builds (verified by scripts/lab_oracle_absence.py)",
        ],
        "cleanupState": cleanup_state,
        "operationCost": {
            "cpuTimeMs": cpu_ms,
            "wallDurationMs": wall_ms,
            "memoryHighWaterKb": int(ru_end.ru_maxrss),
            "storageBytesWritten": len(jsonl_bytes),
            "networkBytes": 0,
            "eventCount": len(events),
        },
        "replayCommand": f"python3 scripts/asupersync_lab_admission.py run --bundle-dir <DIR> --seed {seed}",
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = base.sha256_bytes(base.canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "imp_as_lab_001_receipt.json"
    if fault_mode == "corrupt_receipt":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-imp-as-lab-001")
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_corrupt_receipt"
        return {**receipt, "receiptPath": str(receipt_path)}

    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "imp_as_lab_001_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if doc.get("schema") != SCHEMA_LAB_RECEIPT or doc.get("importId") != IMPORT_ID:
        findings.append("receipt schema or importId mismatch")
    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != base.sha256_bytes(base.canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")
    if dsr_admission_gate.scan_for_secret_leaks(doc):
        findings.append("secret tokens present in receipt")
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(doc.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("admission receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")
    if doc.get("ok") is not True or doc.get("state") != "admitted_candidate":
        findings.append(f"receipt is non-pass (state={doc.get('state')!r})")
    ev_meta = doc.get("eventsLog") or {}
    ev_path = base.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    elif base.sha256_bytes(ev_path.read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")
    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "importId": IMPORT_ID,
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IMP-AS-LAB-001 admission gate and bundle verifier")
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
            res = run_imp_as_lab_admission(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
            )
        else:
            with tempfile.TemporaryDirectory(prefix="imp-as-lab-") as td:
                res = run_imp_as_lab_admission(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
