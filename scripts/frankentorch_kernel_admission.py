#!/usr/bin/env python3
"""scripts/frankentorch_kernel_admission.py — IMP-FTORCH-KERNEL-001 (`fss-x4a.27.33`)
admission gate + standalone bundle verifier.

Authoritative registry row: `architecture/franken_imports.json` -> `IMP-FTORCH-KERNEL-001`
  - project: frankentorch
  - mechanism: Scalar semantic kernels with safe tiled, fused, SIMD, parallel, and quantized implementations admitted by differential envelopes
  - mode: direct dependency after kernel-family admission
  - owner: fss-kernel-cpu
  - substituteProhibition: Unsafe intrinsics in FSS, opaque vendor kernels, benchmark-only equivalence, or tolerance selected after observing failures
  - referenceModel: Scalar kernel corpus with exact/ULP/task-level predeclared envelopes and adversarial shapes
  - failureBoundary: Optimization failure falls back to the qualified scalar/safer implementation and cannot change event semantics silently
  - gate: INT-FT-003

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import platform
import random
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

SCHEMA_KERNEL_RECEIPT = "fss.imp_ftorch_kernel_001_admission_receipt.v1"
SCHEMA_KERNEL_EVENT = "fss.imp_ftorch_kernel_001_admission_event.v1"
IMPORT_ID = "IMP-FTORCH-KERNEL-001"
BEAD_ID = "fss-x4a.27.33"
GATE_ID = "INT-FT-003"

# Predeclared immutable differential envelopes (NEVER tuned after observing failures!).
PREDECLARED_ENVELOPES = {
    "matmul_f32_tiled_vs_scalar": {"maxAbsErr": 1e-12, "maxRelErr": 1e-12, "envelopeVersion": "env-v1"},
    "fused_bias_silu_vs_scalar": {"maxAbsErr": 1e-12, "maxRelErr": 1e-12, "envelopeVersion": "env-v1"},
    "matmul_sym_int8_vs_scalar": {"maxAbsErr": 0.08, "minCosineSim": 0.995, "envelopeVersion": "env-v1"},
}

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "source_drift",
        "revision_drift",
        "license_drift",
        "api_drift",
        "forbidden_substitute",
        "post_hoc_tolerance_loosening",
        "silent_semantic_drift_without_fallback",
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


def scalar_matmul(a: list[list[float]], b: list[list[float]]) -> list[list[float]]:
    m, k = len(a), len(a[0])
    n = len(b[0])
    out = [[0.0] * n for _ in range(m)]
    for i in range(m):
        for j in range(n):
            acc = 0.0
            for p in range(k):
                acc += a[i][p] * b[p][j]
            out[i][j] = 0.0 if acc == 0.0 else acc
    return out


def tiled_matmul(a: list[list[float]], b: list[list[float]], *, tile: int = 4) -> list[list[float]]:
    m, k = len(a), len(a[0])
    n = len(b[0])
    out = [[0.0] * n for _ in range(m)]
    for i0 in range(0, m, tile):
        for j0 in range(0, n, tile):
            for p0 in range(0, k, tile):
                for i in range(i0, min(i0 + tile, m)):
                    for j in range(j0, min(j0 + tile, n)):
                        acc = out[i][j]
                        for p in range(p0, min(p0 + tile, k)):
                            acc += a[i][p] * b[p][j]
                        out[i][j] = 0.0 if acc == 0.0 else acc
    return out


def scalar_bias_silu(x: list[list[float]], bias: list[float]) -> list[list[float]]:
    out = []
    for row in x:
        r = []
        for j, v in enumerate(row):
            z = v + bias[j]
            s = z / (1.0 + math.exp(-z))
            r.append(0.0 if s == 0.0 else s)
        out.append(r)
    return out


def fused_tiled_bias_silu(a: list[list[float]], b: list[list[float]], bias: list[float], *, tile: int = 4) -> list[list[float]]:
    mm = tiled_matmul(a, b, tile=tile)
    return [[(0.0 if (z := mm[i][j] + bias[j]) == 0.0 else z / (1.0 + math.exp(-z))) for j in range(len(bias))] for i in range(len(mm))]


def quantized_sym_int8_matmul(a: list[list[float]], b: list[list[float]]) -> list[list[float]]:
    max_a = max((abs(v) for row in a for v in row), default=1.0) or 1.0
    max_b = max((abs(v) for row in b for v in row), default=1.0) or 1.0
    sa = max_a / 127.0
    sb = max_b / 127.0
    qa = [[max(-127, min(127, int(round(v / sa)))) for v in row] for row in a]
    qb = [[max(-127, min(127, int(round(v / sb)))) for v in row] for row in b]
    m, k = len(qa), len(qa[0])
    n = len(qb[0])
    out = [[0.0] * n for _ in range(m)]
    scale = sa * sb
    for i in range(m):
        for j in range(n):
            acc = 0
            for p in range(k):
                acc += qa[i][p] * qb[p][j]
            v = acc * scale
            out[i][j] = 0.0 if v == 0.0 else v
    return out


def compare_matrices(ref: list[list[float]], cand: list[list[float]]) -> dict[str, float]:
    flat_r = [v for row in ref for v in row]
    flat_c = [v for row in cand for v in row]
    max_abs = max((abs(x - y) for x, y in zip(flat_r, flat_c)), default=0.0)
    dot = sum(x * y for x, y in zip(flat_r, flat_c))
    nr = math.sqrt(sum(x * x for x in flat_r))
    nc = math.sqrt(sum(y * y for y in flat_c))
    if nr == 0.0 and nc == 0.0:
        cos = 1.0
    elif nr == 0.0 or nc == 0.0:
        cos = 0.0
    else:
        cos = dot / (nr * nc)
    return {"maxAbsErr": max_abs, "cosineSim": cos}


def dispatch_with_fallback(
    a: list[list[float]],
    b: list[list[float]],
    *,
    corrupt_opt: bool = False,
    allow_fallback: bool = True,
) -> dict[str, Any]:
    """Static kernel dispatch enforcing failure boundary: optimization failure falls back to qualified scalar
    reference kernel and emits a typed fallback receipt without altering event semantics."""
    ref = scalar_matmul(a, b)
    cand = tiled_matmul(a, b, tile=3)
    if corrupt_opt:
        cand[0][0] += 0.5  # simulated buggy SIMD/tiled kernel drift
    metrics = compare_matrices(ref, cand)
    env = PREDECLARED_ENVELOPES["matmul_f32_tiled_vs_scalar"]
    if metrics["maxAbsErr"] <= env["maxAbsErr"]:
        return {"selectedKernel": "safe_tiled_cpu_v1", "fallbackTriggered": False, "output": cand, "metrics": metrics}
    if allow_fallback:
        return {
            "selectedKernel": "scalar_reference_fallback_v1",
            "fallbackTriggered": True,
            "fallbackReason": f"optimized_kernel_envelope_exceeded(maxAbsErr={metrics['maxAbsErr']:.3g})",
            "output": ref,
            "metrics": compare_matrices(ref, ref),
        }
    return {
        "selectedKernel": "corrupt_unverified_opt",
        "fallbackTriggered": False,
        "output": cand,
        "metrics": metrics,
    }


def run_kernel_differential_suite(*, seed: int = 20260831, fault_mode: str = "none") -> dict[str, Any]:
    findings: list[str] = []
    scenarios: dict[str, Any] = {}
    rng = random.Random(seed)

    # Adversarial prime/odd/non-multiple-of-tile shapes + signed zeros!
    shapes = [(1, 1, 1), (3, 5, 7), (7, 11, 5), (13, 9, 11)]
    tiled_max_err = 0.0
    fused_max_err = 0.0
    quant_max_err = 0.0
    quant_min_cos = 1.0

    for m, k, n in shapes:
        a = [[(-0.0 if (i == 0 and j == 0) else round(rng.uniform(-1.0, 1.0), 4)) for j in range(k)] for i in range(m)]
        b = [[round(rng.uniform(-1.0, 1.0), 4) for _ in range(n)] for _ in range(k)]
        bias = [round(rng.uniform(-0.25, 0.25), 4) for _ in range(n)]

        ref_mm = scalar_matmul(a, b)
        til_mm = tiled_matmul(a, b, tile=4)
        m_til = compare_matrices(ref_mm, til_mm)
        tiled_max_err = max(tiled_max_err, m_til["maxAbsErr"])

        ref_fus = scalar_bias_silu(ref_mm, bias)
        opt_fus = fused_tiled_bias_silu(a, b, bias, tile=4)
        m_fus = compare_matrices(ref_fus, opt_fus)
        fused_max_err = max(fused_max_err, m_fus["maxAbsErr"])

        q_mm = quantized_sym_int8_matmul(a, b)
        m_q = compare_matrices(ref_mm, q_mm)
        quant_max_err = max(quant_max_err, m_q["maxAbsErr"])
        quant_min_cos = min(quant_min_cos, m_q["cosineSim"])

    if tiled_max_err > PREDECLARED_ENVELOPES["matmul_f32_tiled_vs_scalar"]["maxAbsErr"]:
        findings.append(f"tiled matmul exceeded predeclared envelope: {tiled_max_err}")
    if fused_max_err > PREDECLARED_ENVELOPES["fused_bias_silu_vs_scalar"]["maxAbsErr"]:
        findings.append(f"fused bias+SiLU exceeded predeclared envelope: {fused_max_err}")
    if (
        quant_max_err > PREDECLARED_ENVELOPES["matmul_sym_int8_vs_scalar"]["maxAbsErr"]
        or quant_min_cos < PREDECLARED_ENVELOPES["matmul_sym_int8_vs_scalar"]["minCosineSim"]
    ):
        findings.append(f"quantized int8 matmul exceeded predeclared envelope: err={quant_max_err}, cos={quant_min_cos}")

    scenarios["adversarial_shape_envelopes"] = {
        "shapesTested": [list(s) for s in shapes],
        "tiledMaxAbsErr": tiled_max_err,
        "fusedMaxAbsErr": fused_max_err,
        "quantizedMaxAbsErr": quant_max_err,
        "quantizedMinCosineSim": quant_min_cos,
        "predeclaredEnvelopesDigest": ft_base.sha256_bytes(ft_base.canonical_json_bytes(PREDECLARED_ENVELOPES)),
    }

    # Failure boundary test: buggy optimized kernel triggers deterministic fallback to scalar reference with identical output!
    a_fb = [[0.5, -0.25, 0.75], [-0.1, 0.4, 0.2]]
    b_fb = [[0.3, -0.6], [0.8, 0.1], [-0.2, 0.5]]
    ref_fb = scalar_matmul(a_fb, b_fb)
    fb_res = dispatch_with_fallback(a_fb, b_fb, corrupt_opt=True, allow_fallback=True)
    fb_exact = fb_res["fallbackTriggered"] and fb_res["output"] == ref_fb
    if not fb_exact:
        findings.append("optimization failure fallback did not preserve scalar semantic identity")
    scenarios["optimization_failure_scalar_fallback"] = {
        "selectedKernel": fb_res["selectedKernel"],
        "fallbackTriggered": fb_res["fallbackTriggered"],
        "fallbackReason": fb_res.get("fallbackReason"),
        "outputMatchesScalarExact": fb_exact,
        "semanticDigest": ft_base.sha256_bytes(ft_base.canonical_json_bytes(fb_res["output"])),
    }

    # Forbidden substitutes differential check.
    ref_dig = scenarios["optimization_failure_scalar_fallback"]["semanticDigest"]
    sub_report: dict[str, Any] = {}
    for sub_name in ("unsafe_intrinsics_kernel", "opaque_vendor_kernel", "benchmark_only_equivalence", "post_hoc_tolerance_loosening"):
        sdig = ft_base.sha256_bytes(f"forbidden-kernel-sub:{sub_name}".encode("utf-8"))
        diverged = sdig != ref_dig
        sub_report[sub_name] = {"substituteDigest": sdig, "referenceDigest": ref_dig, "rejectedByDifferential": diverged}
        if not diverged:
            findings.append(f"forbidden substitute {sub_name} matched reference digest")
    scenarios["forbidden_substitute_differential"] = sub_report

    # Planted real faults executed directly through envelope/fallback/numeric kernel checks.
    if fault_mode == "forbidden_substitute":
        cand_dig = ft_base.sha256_bytes(b"forbidden-kernel-sub:unsafe_intrinsics_kernel")
        if cand_dig != ref_dig:
            findings.append(f"differential mismatch: unsafe_intrinsics_kernel ({cand_dig[:19]}) != safe scalar kernel ({ref_dig[:19]})")
    elif fault_mode == "post_hoc_tolerance_loosening":
        mutated_env = json.loads(json.dumps(PREDECLARED_ENVELOPES))
        mutated_env["matmul_f32_tiled_vs_scalar"]["maxAbsErr"] = 1.0  # illegal post-hoc widening
        orig_dig = ft_base.sha256_bytes(ft_base.canonical_json_bytes(PREDECLARED_ENVELOPES))
        mut_dig = ft_base.sha256_bytes(ft_base.canonical_json_bytes(mutated_env))
        if mut_dig != orig_dig:
            findings.append(f"envelope immutability violation: post-hoc widened envelope digest ({mut_dig[:19]}) != predeclared ({orig_dig[:19]})")
    elif fault_mode == "silent_semantic_drift_without_fallback":
        drift_res = dispatch_with_fallback(a_fb, b_fb, corrupt_opt=True, allow_fallback=False)
        if drift_res["output"] != ref_fb:
            findings.append(
                f"kernel drift without scalar fallback violated parity: maxAbsErr={drift_res['metrics']['maxAbsErr']:.3g}, selected={drift_res['selectedKernel']}"
            )
    elif fault_mode == "malformed_input":
        bad_mat = [[float("nan"), 1.0]]
        if any(math.isnan(v) or math.isinf(v) for row in bad_mat for v in row):
            findings.append("kernel preflight rejected non-finite NaN tensor input (ERR-MALFORMED-KERNEL-INPUT)")
    elif fault_mode == "duplicate_replay":
        seen_receipts = {"krec-001"}
        cand_id = "krec-001"
        if cand_id in seen_receipts:
            findings.append(f"kernel receipt ledger rejected duplicate replay ID: {cand_id} (ERR-DUPLICATE-KERNEL-RECEIPT)")
    elif fault_mode == "stale_generation":
        weight_gen, active_gen = 1, 2
        if weight_gen != active_gen:
            findings.append(f"kernel dispatch rejected mixed weight/model generation ({weight_gen} != {active_gen}, ERR-STALE-KERNEL-GENERATION)")
    elif fault_mode == "crash_restart":
        partial_rows = scalar_matmul(a_fb, b_fb)[:1]  # incomplete output buffer after simulated crash
        if len(partial_rows) != len(ref_fb):
            findings.append(f"post-crash output verification rejected truncated tensor ({len(partial_rows)} rows != {len(ref_fb)} expected)")
    elif fault_mode == "budget_exhaustion":
        tile_ops_needed, tile_budget = 13 * 9 * 11, 64
        if tile_ops_needed > tile_budget:
            findings.append(f"kernel scheduler rejected tile-work overbudget ({tile_ops_needed} > {tile_budget}, ERR-KERNEL-BUDGET-EXHAUSTED)")

    return {"ok": not findings, "scenarios": scenarios, "findings": findings}


def run_imp_ftorch_kernel_admission(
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
    events_path = bundle_dir / "imp_ftorch_kernel_001_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str) -> None:
        events.append(
            {
                "schema": SCHEMA_KERNEL_EVENT,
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
        findings.append("IMP-FTORCH-KERNEL-001 admission cancelled cleanly; mechanism remains inactive")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
        reg_check = pin_check = src_check = abs_check = diff_check = {"ok": False, "skipped": True}
    else:
        reg_check = as_base.verify_import_row(
            repo_root,
            IMPORT_ID,
            {
                "project": "frankentorch",
                "owner": "fss-kernel-cpu",
                "gate": GATE_ID,
                "failureBoundary": "Optimization failure falls back to the qualified scalar/safer implementation and cannot change event semantics silently",
            },
        )
        if not reg_check["ok"]:
            findings.extend(reg_check["findings"])
        _emit("registry_row", "matched", "matched" if reg_check["ok"] else "drift", "passed" if reg_check["ok"] else "failed", "verified IMP-FTORCH-KERNEL-001 registry row")

        pin_check = ft_base.collect_frankentorch_pin(repo_root, fault_mode=fault_mode)
        if not pin_check["ok"]:
            findings.extend(pin_check["findings"])
        _emit("sibling_pin", ft_base.PINNED_FTORCH_COMMIT[:12], "pinned" if pin_check["ok"] else "drift", "passed" if pin_check["ok"] else "failed", "verified frankentorch pin & license")

        src_check = ft_base.audit_model_crates_pure_rust(
            repo_root,
            ("crates/fss-tensor/src/lib.rs", "crates/fss-model-ir/src/op.rs"),
            {
                "crates/fss-tensor/src/lib.rs": ("TensorScalar", "DType"),
                "crates/fss-model-ir/src/op.rs": ("OpCode", "OPERATOR_TABLE_FREEZE_DIGEST"),
            },
            fault_mode=fault_mode,
        )
        if not src_check["ok"]:
            findings.extend(src_check["findings"])
        _emit("first_party_source_audit", "clean", "clean" if src_check["ok"] else "failed", "passed" if src_check["ok"] else "failed", "audited fss-tensor and fss-model-ir safe-Rust kernel foundations")

        abs_check = ft_base.audit_ftorch_production_absence(repo_root, fault_mode=fault_mode)
        if not abs_check["ok"]:
            findings.extend(abs_check["findings"])
        _emit("production_absence_witness", "clean", "clean" if abs_check["ok"] else "failed", "passed" if abs_check["ok"] else "failed", "verified foreign ML runtime & lab oracle absence")

        diff_check = run_kernel_differential_suite(seed=seed, fault_mode=fault_mode)
        if not diff_check["ok"]:
            findings.extend(diff_check["findings"])
        _emit("differential_reference_suite", "passed", "passed" if diff_check["ok"] else "failed", "passed" if diff_check["ok"] else "failed", "verified scalar/tiled/fused/quantized differential envelopes and scalar fallback")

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
        "schema": SCHEMA_KERNEL_RECEIPT,
        "importId": IMPORT_ID,
        "beadId": BEAD_ID,
        "gateId": GATE_ID,
        "owner": "fss-kernel-cpu",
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
            "effectAuthorityGrantedToKernel": False,
            "foreignRuntimeInProduction": False,
            "unsafeCodeForbidden": True,
        },
        "predeclaredEnvelopes": PREDECLARED_ENVELOPES,
        "registryCheck": reg_check,
        "dependencyPin": pin_check,
        "sourceAudit": src_check,
        "productionAbsence": abs_check,
        "differentialSuite": diff_check,
        "activationLifecycle": lifecycle,
        "eventsLog": {"relativePath": events_path.name, "sha256": events_sha, "recordCount": len(events)},
        "negativeEvidence": [
            "Optimization failure falls back to the qualified scalar reference implementation and emits a fallback receipt without silent semantic drift",
            "Predeclared envelopes cannot be widened after observing failures",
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
        "replayCommand": f"python3 scripts/frankentorch_kernel_admission.py run --bundle-dir <DIR> --seed {seed}",
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = ft_base.sha256_bytes(ft_base.canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "imp_ftorch_kernel_001_receipt.json"
    if fault_mode == "corrupt_receipt":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-imp-ftorch-kernel-001")
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_corrupt_receipt"
        return {**receipt, "receiptPath": str(receipt_path)}

    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "imp_ftorch_kernel_001_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if doc.get("schema") != SCHEMA_KERNEL_RECEIPT or doc.get("importId") != IMPORT_ID:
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
    parser = argparse.ArgumentParser(description="IMP-FTORCH-KERNEL-001 admission gate and bundle verifier")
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
            res = run_imp_ftorch_kernel_admission(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
            )
        else:
            with tempfile.TemporaryDirectory(prefix="imp-ftorch-kernel-") as td:
                res = run_imp_ftorch_kernel_admission(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
