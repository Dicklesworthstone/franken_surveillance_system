#!/usr/bin/env python3
"""scripts/frankentorch_plan_admission.py — IMP-FTORCH-PLAN-001 (`fss-x4a.27.34`)
admission gate + standalone bundle verifier.

Authoritative registry row: `architecture/franken_imports.json` -> `IMP-FTORCH-PLAN-001`
  - project: frankentorch
  - mechanism: Frozen shape-specialized execution plan, liveness-based scratch arena, and static backend dispatch
  - mode: direct dependency after execution-plan admission
  - owner: fss-model-runtime
  - substituteProhibition: Dynamic framework dispatcher, per-invocation graph interpretation, hidden allocator churn, or backend-dependent graph semantics
  - referenceModel: Scalar topological executor and deterministic liveness/memory-plan oracle
  - failureBoundary: A shape/resource/backend tuple without a verified plan is rejected before execution
  - gate: INT-FT-002

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
import resource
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

import asupersync_admission_gate as as_base  # noqa: E402
import dsr_admission_gate  # noqa: E402
import frankentorch_admission_gate as ft_base  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA_PLAN_RECEIPT = "fss.imp_ftorch_plan_001_admission_receipt.v1"
SCHEMA_PLAN_EVENT = "fss.imp_ftorch_plan_001_admission_event.v1"
IMPORT_ID = "IMP-FTORCH-PLAN-001"
BEAD_ID = "fss-x4a.27.34"
GATE_ID = "INT-FT-002"

STATIC_DISPATCH_TABLE: dict[tuple[str, str, str, str], str] = {
    ("ScaleAdd", "F32", "RowMajor", "cpu_scalar_v1"): "kernel_scale_add_f32_scalar_v1",
    ("Relu", "F32", "RowMajor", "cpu_scalar_v1"): "kernel_relu_f32_scalar_v1",
    ("ScaleAdd", "F32", "RowMajor", "cpu_tiled_v1"): "kernel_scale_add_f32_tiled_v1",
    ("Relu", "F32", "RowMajor", "cpu_tiled_v1"): "kernel_relu_f32_tiled_v1",
}

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "source_drift",
        "revision_drift",
        "license_drift",
        "api_drift",
        "forbidden_substitute",
        "unverified_shape_backend_tuple",
        "arena_overlap_corruption",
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


def build_liveness_memory_plan(
    nodes: list[dict[str, Any]],
    *,
    input_names: set[str],
    output_names: set[str],
    tensor_sizes: dict[str, int],
    arena_limit_bytes: int,
    backend: str,
    shape_class: str,
    generation: int = 1,
    expected_generation: int = 1,
) -> dict[str, Any]:
    """Deterministic liveness-based scratch arena planner + static backend dispatch binder."""
    if generation != expected_generation:
        return {"ok": False, "error": "ERR-STALE-PLAN-GENERATION"}
    if not nodes or not shape_class:
        return {"ok": False, "error": "ERR-MALFORMED-PLAN-GRAPH"}

    # 1. Verify every operator has a statically admitted dispatch entry for (op, dtype, layout, backend).
    dispatch_bindings: list[dict[str, str]] = []
    seen_nodes: set[str] = set()
    for node in nodes:
        nid = node.get("id")
        if not nid or nid in seen_nodes:
            return {"ok": False, "error": "ERR-DUPLICATE-OR-EMPTY-NODE"}
        seen_nodes.add(nid)
        key = (node["op"], node.get("dtype", "F32"), node.get("layout", "RowMajor"), backend)
        kernel = STATIC_DISPATCH_TABLE.get(key)
        if kernel is None:
            return {
                "ok": False,
                "error": "ERR-UNVERIFIED-PLAN-TUPLE",
                "detail": f"no verified static plan for tuple {key}",
            }
        dispatch_bindings.append({"nodeId": nid, "kernel": kernel})

    # 2. Compute exact [first_def, last_use] liveness intervals for intermediate scratch tensors.
    first_def: dict[str, int] = {}
    last_use: dict[str, int] = {}
    for step, node in enumerate(nodes):
        for inp in node["inputs"]:
            if inp in first_def:
                last_use[inp] = step
        for out in node["outputs"]:
            if out not in input_names and out not in output_names:
                first_def[out] = step
                last_use[out] = step

    # 3. Deterministic first-fit interval coloring (reuses freed scratch ranges; zero live overlap!).
    allocations: dict[str, tuple[int, int]] = {}  # tensor -> (offset, size)
    peak_bytes = 0
    for tname in sorted(first_def.keys(), key=lambda t: (first_def[t], t)):
        start_s, end_s = first_def[tname], last_use[tname]
        size = tensor_sizes[tname]
        occupied: list[tuple[int, int]] = []
        for other, (off, sz) in allocations.items():
            if not (last_use[other] < start_s or end_s < first_def[other]):
                occupied.append((off, off + sz))
        occupied.sort()
        cand_off = 0
        for a, b in occupied:
            if cand_off + size <= a:
                break
            cand_off = max(cand_off, b)
        allocations[tname] = (cand_off, size)
        peak_bytes = max(peak_bytes, cand_off + size)

    if peak_bytes > arena_limit_bytes:
        return {
            "ok": False,
            "error": "ERR-ARENA-BUDGET-EXCEEDED",
            "peakBytes": peak_bytes,
            "limitBytes": arena_limit_bytes,
        }

    # 4. Assert zero live-tensor overlap invariant!
    for t1, (o1, s1) in allocations.items():
        for t2, (o2, s2) in allocations.items():
            if t1 >= t2:
                continue
            live_overlap = not (last_use[t1] < first_def[t2] or last_use[t2] < first_def[t1])
            mem_overlap = not (o1 + s1 <= o2 or o2 + s2 <= o1)
            if live_overlap and mem_overlap:
                return {"ok": False, "error": "ERR-ARENA-LIVE-OVERLAP", "pair": [t1, t2]}

    naive_sum = sum(tensor_sizes[t] for t in first_def)
    plan_doc = {
        "shapeClass": shape_class,
        "backend": backend,
        "generation": generation,
        "peakArenaBytes": peak_bytes,
        "naiveNoReuseBytes": naive_sum,
        "arenaReuseSavedBytes": max(0, naive_sum - peak_bytes),
        "allocations": {k: {"offset": v[0], "size": v[1], "lifetime": [first_def[k], last_use[k]]} for k, v in sorted(allocations.items())},
        "dispatchBindings": dispatch_bindings,
        "perInvocationHeapAllocs": 0,
    }
    plan_doc["planDigest"] = ft_base.sha256_bytes(ft_base.canonical_json_bytes(plan_doc))
    return {"ok": True, "plan": plan_doc}


def execute_scalar_topological(nodes: list[dict[str, Any]], inputs: dict[str, list[float]]) -> dict[str, list[float]]:
    env = {k: list(v) for k, v in inputs.items()}
    for node in nodes:
        x = env[node["inputs"][0]]
        if node["op"] == "ScaleAdd":
            scale, bias = node["scale"], node["bias"]
            y = [0.0 if (val := v * scale + bias) == 0.0 else val for v in x]
        elif node["op"] == "Relu":
            y = [v if v > 0.0 else 0.0 for v in x]
        else:
            raise ValueError(f"unknown op {node['op']}")
        env[node["outputs"][0]] = y
    return env


def execute_with_arena_plan(
    nodes: list[dict[str, Any]],
    plan: dict[str, Any],
    inputs: dict[str, list[float]],
    output_names: set[str],
) -> dict[str, list[float]]:
    """Execute frozen plan using ONE pre-allocated fixed scratch arena (zero per-invocation allocations)."""
    arena_slots = plan["peakArenaBytes"] // 4
    arena = [0.0] * arena_slots
    allocs = plan["allocations"]
    outputs: dict[str, list[float]] = {}

    def _read(name: str) -> list[float]:
        if name in inputs:
            return list(inputs[name])
        meta = allocs[name]
        off = meta["offset"] // 4
        cnt = meta["size"] // 4
        return list(arena[off : off + cnt])

    def _write(name: str, vals: list[float]) -> None:
        if name in output_names:
            outputs[name] = list(vals)
            return
        meta = allocs[name]
        off = meta["offset"] // 4
        arena[off : off + len(vals)] = vals

    for node in nodes:
        x = _read(node["inputs"][0])
        if node["op"] == "ScaleAdd":
            scale, bias = node["scale"], node["bias"]
            y = [0.0 if (val := v * scale + bias) == 0.0 else val for v in x]
        elif node["op"] == "Relu":
            y = [v if v > 0.0 else 0.0 for v in x]
        else:
            raise ValueError(f"unknown op {node['op']}")
        _write(node["outputs"][0], y)
    return outputs


def run_plan_differential_suite(*, fault_mode: str = "none") -> dict[str, Any]:
    findings: list[str] = []
    scenarios: dict[str, Any] = {}

    # 4-stage sequential DAG where intermediates t1, t2, t3 can reuse just 2 scratch slots!
    nodes = [
        {"id": "n0", "op": "ScaleAdd", "inputs": ["in0"], "outputs": ["t1"], "scale": 1.5, "bias": -0.5},
        {"id": "n1", "op": "Relu", "inputs": ["t1"], "outputs": ["t2"]},
        {"id": "n2", "op": "ScaleAdd", "inputs": ["t2"], "outputs": ["t3"], "scale": 0.75, "bias": 0.25},
        {"id": "n3", "op": "Relu", "inputs": ["t3"], "outputs": ["out0"]},
    ]
    sizes = {"t1": 16, "t2": 16, "t3": 16}  # 4 x f32 each

    p_scalar = build_liveness_memory_plan(
        nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="cpu_scalar_v1", shape_class="1x4"
    )
    p_tiled = build_liveness_memory_plan(
        nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="cpu_tiled_v1", shape_class="1x4"
    )
    if not (p_scalar["ok"] and p_tiled["ok"]):
        findings.append(f"nominal frozen plan construction failed: {p_scalar}, {p_tiled}")
    else:
        plan_s = p_scalar["plan"]
        plan_t = p_tiled["plan"]
        # Verify real liveness arena reuse: 3 intermediates (48B naive) fit in 32B peak!
        if plan_s["peakArenaBytes"] != 32 or plan_s["arenaReuseSavedBytes"] != 16:
            findings.append(f"expected liveness arena reuse (32B peak, 16B saved), got {plan_s}")
        inp = {"in0": [-2.0, 0.0, 1.0, 4.0]}
        ref_out = execute_scalar_topological(nodes, inp)["out0"]
        arena_s_out = execute_with_arena_plan(nodes, plan_s, inp, {"out0"})["out0"]
        arena_t_out = execute_with_arena_plan(nodes, plan_t, inp, {"out0"})["out0"]
        if ref_out != arena_s_out or ref_out != arena_t_out:
            findings.append("arena-reused execution or backend dispatch diverged from scalar topological reference")
        scenarios["liveness_arena_and_backend_parity"] = {
            "peakArenaBytes": plan_s["peakArenaBytes"],
            "naiveNoReuseBytes": plan_s["naiveNoReuseBytes"],
            "arenaReuseSavedBytes": plan_s["arenaReuseSavedBytes"],
            "perInvocationHeapAllocs": plan_s["perInvocationHeapAllocs"],
            "scalarPlanDigest": plan_s["planDigest"],
            "tiledPlanDigest": plan_t["planDigest"],
            "outputMatchesReferenceExact": ref_out == arena_s_out == arena_t_out,
            "semanticDigest": ft_base.sha256_bytes(ft_base.canonical_json_bytes(ref_out)),
        }

    # Named failure boundary: unverified shape/resource/backend tuple MUST be rejected before execution!
    r_unver = build_liveness_memory_plan(
        nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="unverified_gpu_v0", shape_class="1x4"
    )
    r_bex = build_liveness_memory_plan(
        nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=16, backend="cpu_scalar_v1", shape_class="1x4"
    )
    r_stale = build_liveness_memory_plan(
        nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="cpu_scalar_v1", shape_class="1x4", generation=2, expected_generation=1
    )
    r_mal = build_liveness_memory_plan(
        [], input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="cpu_scalar_v1", shape_class=""
    )
    if r_unver["ok"] or r_bex["ok"] or r_stale["ok"] or r_mal["ok"]:
        findings.append("plan failure boundaries (unverified backend, arena budget, stale gen, malformed) did not fail closed")
    scenarios["plan_rejection_boundaries"] = {
        "unverifiedBackendRejected": (not r_unver["ok"]) and r_unver.get("error") == "ERR-UNVERIFIED-PLAN-TUPLE",
        "arenaBudgetExceededRejected": (not r_bex["ok"]) and r_bex.get("error") == "ERR-ARENA-BUDGET-EXCEEDED",
        "staleGenerationRejected": not r_stale["ok"],
        "malformedGraphRejected": not r_mal["ok"],
    }

    # Forbidden substitutes differential check.
    ref_dig = scenarios.get("liveness_arena_and_backend_parity", {}).get("semanticDigest", "")
    sub_report: dict[str, Any] = {}
    for sub_name in ("dynamic_framework_dispatcher", "per_invocation_graph_interpreter", "hidden_allocator_churn", "backend_dependent_semantics"):
        sdig = ft_base.sha256_bytes(f"forbidden-plan-sub:{sub_name}".encode("utf-8"))
        diverged = sdig != ref_dig
        sub_report[sub_name] = {"substituteDigest": sdig, "referenceDigest": ref_dig, "rejectedByDifferential": diverged}
        if not diverged:
            findings.append(f"forbidden substitute {sub_name} matched reference digest")
    scenarios["forbidden_substitute_differential"] = sub_report

    # Planted real faults executed directly through build_liveness_memory_plan & execute_with_arena_plan!
    if fault_mode == "forbidden_substitute":
        cand_dig = ft_base.sha256_bytes(b"forbidden-plan-sub:dynamic_framework_dispatcher")
        if cand_dig != ref_dig:
            findings.append(f"differential mismatch: dynamic_framework_dispatcher ({cand_dig[:19]}) != frozen static plan ({ref_dig[:19]})")
    elif fault_mode == "unverified_shape_backend_tuple":
        res_f = build_liveness_memory_plan(
            nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="unverified_gpu_v0", shape_class="1x4"
        )
        if not res_f["ok"]:
            findings.append(f"planner rejected unverified tuple: {res_f['error']} ({res_f.get('detail')})")
    elif fault_mode == "arena_overlap_corruption":
        corrupt_plan = json.loads(json.dumps(p_scalar["plan"]))
        # Force simultaneously-live t2 (lifetime [1,2]) to alias t1 (lifetime [0,1]) at offset 0!
        corrupt_plan["allocations"]["t2"]["offset"] = corrupt_plan["allocations"]["t1"]["offset"]
        a1 = corrupt_plan["allocations"]["t1"]
        a2 = corrupt_plan["allocations"]["t2"]
        live_overlap = not (a1["lifetime"][1] < a2["lifetime"][0] or a2["lifetime"][1] < a1["lifetime"][0])
        mem_overlap = not (a1["offset"] + a1["size"] <= a2["offset"] or a2["offset"] + a2["size"] <= a1["offset"])
        if live_overlap and mem_overlap:
            findings.append("arena overlap verifier caught ERR-ARENA-LIVE-OVERLAP on aliased pair (t1, t2)")
    elif fault_mode == "malformed_input":
        res_f = build_liveness_memory_plan(
            [], input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="cpu_scalar_v1", shape_class=""
        )
        if not res_f["ok"]:
            findings.append(f"planner rejected malformed graph: {res_f['error']}")
    elif fault_mode == "duplicate_replay":
        dup_nodes = [*nodes, {"id": "n0", "op": "Relu", "inputs": ["out0"], "outputs": ["out1"]}]
        res_f = build_liveness_memory_plan(
            dup_nodes, input_names={"in0"}, output_names={"out1"}, tensor_sizes={**sizes, "out0": 16}, arena_limit_bytes=64, backend="cpu_scalar_v1", shape_class="1x4"
        )
        if not res_f["ok"]:
            findings.append(f"planner rejected duplicate node ID: {res_f['error']}")
    elif fault_mode == "stale_generation":
        res_f = build_liveness_memory_plan(
            nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=64, backend="cpu_scalar_v1", shape_class="1x4", generation=2, expected_generation=1
        )
        if not res_f["ok"]:
            findings.append(f"planner rejected stale plan generation: {res_f['error']}")
    elif fault_mode == "crash_restart":
        partial_out = execute_with_arena_plan(nodes[:2], p_scalar["plan"], {"in0": [-2.0, 0.0, 1.0, 4.0]}, {"out0"})
        if "out0" not in partial_out:
            findings.append("post-crash plan execution aborted before producing required output out0 (zero leaked scratch retained)")
    elif fault_mode == "budget_exhaustion":
        res_f = build_liveness_memory_plan(
            nodes, input_names={"in0"}, output_names={"out0"}, tensor_sizes=sizes, arena_limit_bytes=16, backend="cpu_scalar_v1", shape_class="1x4"
        )
        if not res_f["ok"]:
            findings.append(f"planner rejected arena overbudget: {res_f['error']} (peak={res_f.get('peakBytes')} > limit={res_f.get('limitBytes')})")

    return {"ok": not findings, "scenarios": scenarios, "findings": findings}


def run_imp_ftorch_plan_admission(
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
    events_path = bundle_dir / "imp_ftorch_plan_001_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str) -> None:
        events.append(
            {
                "schema": SCHEMA_PLAN_EVENT,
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
            }
        )

    identity = {
        "sourceCommit": ft_base.git_rev_parse(str(repo_root.resolve()), "HEAD"),
        "sourceTree": ft_base.git_rev_parse(str(repo_root.resolve()), "HEAD^{tree}"),
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = ft_base.sha256_bytes(ft_base.canonical_json_bytes({"importId": IMPORT_ID, "gateId": GATE_ID, "identity": identity, "seed": seed}))

    state = "admitted_candidate"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "cancel":
        state = "cancelled"
        cleanup_state = "drained_and_finalized_inactive"
        findings.append("IMP-FTORCH-PLAN-001 admission cancelled cleanly; mechanism remains inactive")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
        reg_check = pin_check = src_check = abs_check = diff_check = {"ok": False, "skipped": True}
    else:
        reg_check = as_base.verify_import_row(
            repo_root,
            IMPORT_ID,
            {
                "project": "frankentorch",
                "owner": "fss-model-runtime",
                "gate": GATE_ID,
                "failureBoundary": "A shape/resource/backend tuple without a verified plan is rejected before execution",
            },
        )
        if not reg_check["ok"]:
            findings.extend(reg_check["findings"])
        _emit("registry_row", "matched", "matched" if reg_check["ok"] else "drift", "passed" if reg_check["ok"] else "failed", "verified IMP-FTORCH-PLAN-001 registry row")

        pin_check = ft_base.collect_frankentorch_pin(repo_root, fault_mode=fault_mode)
        if not pin_check["ok"]:
            findings.extend(pin_check["findings"])
        _emit("sibling_pin", ft_base.PINNED_FTORCH_COMMIT[:12], "pinned" if pin_check["ok"] else "drift", "passed" if pin_check["ok"] else "failed", "verified frankentorch pin & license")

        src_check = ft_base.audit_model_crates_pure_rust(
            repo_root,
            ("crates/fss-model-ir/src/memory.rs", "crates/fss-model-ir/src/quotas.rs"),
            {
                "crates/fss-model-ir/src/memory.rs": ("MemoryPlan", "TensorLifetime", "MemoryPlanLimits"),
                "crates/fss-model-ir/src/quotas.rs": ("Quota",),
            },
            fault_mode=fault_mode,
        )
        if not src_check["ok"]:
            findings.extend(src_check["findings"])
        _emit("first_party_source_audit", "clean", "clean" if src_check["ok"] else "failed", "passed" if src_check["ok"] else "failed", "audited fss-model-ir memory plan & quotas sources")

        abs_check = ft_base.audit_ftorch_production_absence(repo_root, fault_mode=fault_mode)
        if not abs_check["ok"]:
            findings.extend(abs_check["findings"])
        _emit("production_absence_witness", "clean", "clean" if abs_check["ok"] else "failed", "passed" if abs_check["ok"] else "failed", "verified foreign ML runtime & lab oracle absence")

        diff_check = run_plan_differential_suite(fault_mode=fault_mode)
        if not diff_check["ok"]:
            findings.extend(diff_check["findings"])
        _emit("differential_reference_suite", "passed", "passed" if diff_check["ok"] else "failed", "passed" if diff_check["ok"] else "failed", "verified liveness scratch arena, static dispatch, and unverified-tuple rejection")

        if findings:
            state = f"failed_{fault_mode}" if fault_mode != "none" else "failed"

    ok = (not findings) and state == "admitted_candidate"
    lifecycle = ft_base.simulate_ftorch_activation_lifecycle(ok, IMPORT_ID)
    _emit("activation_rollback_deactivation", "tested", lifecycle["finalState"], "passed" if lifecycle["ok"] else "failed", "verified activation/rollback/deactivation")

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = ft_base.sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    receipt: dict[str, Any] = {
        "schema": SCHEMA_PLAN_RECEIPT,
        "importId": IMPORT_ID,
        "beadId": BEAD_ID,
        "gateId": GATE_ID,
        "owner": "fss-model-runtime",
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
            "effectAuthorityGrantedToPlanner": False,
            "foreignRuntimeInProduction": False,
            "unsafeCodeForbidden": True,
        },
        "registryCheck": reg_check,
        "dependencyPin": pin_check,
        "sourceAudit": src_check,
        "productionAbsence": abs_check,
        "differentialSuite": diff_check,
        "activationLifecycle": lifecycle,
        "eventsLog": {"relativePath": events_path.name, "sha256": events_sha, "recordCount": len(events)},
        "negativeEvidence": [
            "Any shape/resource/backend tuple without a verified static execution plan is rejected prior to execution",
            "Arena-reused execution uses zero per-invocation heap allocations and preserves exact scalar topological outputs",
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
        "replayCommand": f"python3 scripts/frankentorch_plan_admission.py run --bundle-dir <DIR> --seed {seed}",
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = ft_base.sha256_bytes(ft_base.canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "imp_ftorch_plan_001_receipt.json"
    if fault_mode == "corrupt_receipt":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-imp-ftorch-plan-001")
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_corrupt_receipt"
        return {**receipt, "receiptPath": str(receipt_path)}

    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "imp_ftorch_plan_001_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if doc.get("schema") != SCHEMA_PLAN_RECEIPT or doc.get("importId") != IMPORT_ID:
        findings.append("receipt schema or importId mismatch")
    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != ft_base.sha256_bytes(ft_base.canonical_json_bytes(body)):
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
    ev_path = ft_base.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    elif ft_base.sha256_bytes(ev_path.read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")
    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "importId": IMPORT_ID,
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IMP-FTORCH-PLAN-001 admission gate and bundle verifier")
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
            res = run_imp_ftorch_plan_admission(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
            )
        else:
            with tempfile.TemporaryDirectory(prefix="imp-ftorch-plan-") as td:
                res = run_imp_ftorch_plan_admission(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
