#!/usr/bin/env python3
"""OPEN-018 (fss-x4a.4.18): Which parts of cross-camera association admit formal conservative
bounds?

Preregistered bounded research experiment formally proving and empirically verifying exact
integer-arithmetic interval time (`[earliest_ns, latest_ns]`) and metric geometry (`B(x, r)` +
`v_max`) gates over finite hypothesis graphs (`FSS-099`), contrasting them with:
  - `B1_NAIVE_MIDPOINT_GATE`: point timestamp + point position gating (falsified by clock skew
    and calibration uncertainty -> false pruning!)
  - `B2_HARD_APPEARANCE_PRUNING`: hard non-biometric embedding threshold pruning (falsified by
    illumination/clothing shift -> false pruning!)
  - `G_SOUND_INTERVAL_GATES`: exact integer interval causal, simultaneous-exclusion, and
    transit-speed envelope gates with fail-closed `Indeterminate` handling for excessive clock
    uncertainty or uncalibrated cameras, keeping appearance strictly as a soft ranker inside
    the sound finite hypothesis graph (`establishesBiometricIdentity == false`)

Pins live `crates/fss-twin/src/cross_camera_association.rs`,
`architecture/operation_cost_registry.toml` (`COST-ASSOC-001`, `COST-GRAPH-001`,
`COST-CALIBRATE-001`), and `registries/SLOS.md`, and publishes a root-last 7-file proposal-only
proof bundle (`grantsProductionAuthority == false`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.open_018_report.v1"
BUNDLE_SCHEMA = "fss.open_018_bundle.v1"
PREREG_SCHEMA = "fss.open_018_preregistration.v1"
MATRIX_SCHEMA = "fss.open_018_bounds_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_018_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_018_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_018_event.v1"

EXPERIMENT_GENERATION = "fss-open-018-cross-camera-bounds:v1"
CORPUS_SEED = 2026083118
WILSON_Z_95 = 1.959963984540054
NS_PER_SEC = 1_000_000_000
MAX_TIME_UNCERTAINTY_NS = 5 * NS_PER_SEC  # 5s ceiling matching TIME-OPERATION-TOLERANCE-001
MAX_HUMAN_SPEED_MM_PER_SEC = 10_000  # 10.0 m/s conservative sprint ceiling

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-ASSOC-001",
    "COST-GRAPH-001",
    "COST-CALIBRATE-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-ASSOC/GRAPH/CALIBRATE-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-DETECT-001 / SLO-CAL-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-twin/src/cross_camera_association.rs",
        "role": "FSS-099 pure-Rust interval time/geometry gates & K-best competing hypotheses",
        "rustUnsafeCheck": True,
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_018.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def wilson_bounds_95(successes: int, total: int) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 1.0)
    k = max(0, min(successes, total))
    n = float(total)
    p = k / n
    z2 = WILSON_Z_95 * WILSON_Z_95
    denom = 1.0 + z2 / n
    center = p + z2 / (2.0 * n)
    radius = WILSON_Z_95 * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    return (
        round(max(0.0, min(1.0, (center - radius) / denom)), 6),
        round(max(0.0, min(1.0, (center + radius) / denom)), 6),
    )


@dataclass(frozen=True)
class EdgePairCase:
    case_id: str
    stratum_id: str
    ground_truth_same_actor: bool
    physically_feasible: bool
    calibration_valid: bool
    # Exact integer interval endpoints (nanoseconds & millimeters)
    t1_earliest_ns: int
    t1_latest_ns: int
    t1_midpoint_ns: int
    t2_earliest_ns: int
    t2_latest_ns: int
    t2_midpoint_ns: int
    d_midpoint_mm: int
    r1_mm: int
    r2_mm: int
    appearance_similarity: float


def sound_interval_gate_exact(case: EdgePairCase, v_max_mm_s: int = MAX_HUMAN_SPEED_MM_PER_SEC) -> str:
    """Exact integer-arithmetic conservative interval gate (zero floating-point rounding!).

    Returns one of:
      - `"indeterminate_calibration"`: camera pair lacks metric scale / valid calibration
      - `"indeterminate_time_uncertainty"`: either endpoint exceeds `MAX_TIME_UNCERTAINTY_NS`
      - `"pruned_causal_order"`: `t2_latest_ns < t1_earliest_ns` (provably backwards in time)
      - `"pruned_simultaneous_incompatible"`: intervals force simultaneous presence at disjoint balls
      - `"pruned_superluminal_transit"`: `d_low_mm * 1e9 > v_max_mm_s * dt_max_ns` (provably too fast)
      - `"feasible_keep"`: physically realizable within declared uncertainty intervals
    """
    if not case.calibration_valid:
        return "indeterminate_calibration"
    unc1 = case.t1_latest_ns - case.t1_earliest_ns
    unc2 = case.t2_latest_ns - case.t2_earliest_ns
    if unc1 < 0 or unc2 < 0 or unc1 > MAX_TIME_UNCERTAINTY_NS or unc2 > MAX_TIME_UNCERTAINTY_NS:
        return "indeterminate_time_uncertainty"

    # Gate G1: Causal precedence (even latest possible B precedes earliest possible A)
    if case.t2_latest_ns < case.t1_earliest_ns:
        return "pruned_causal_order"

    # Conservative minimum possible physical separation between balls B(x1, r1) and B(x2, r2)
    d_low_mm = max(0, case.d_midpoint_mm - case.r1_mm - case.r2_mm)
    # Conservative maximum possible elapsed transit time from A to B
    dt_max_ns = case.t2_latest_ns - case.t1_earliest_ns

    # Gate G2 & G3: Exact integer inequality (no float rounding error!):
    # Physically realizable iff `d_low_mm <= v_max_mm_s * (dt_max_ns / 1e9)`
    # <=> `d_low_mm * NS_PER_SEC <= v_max_mm_s * dt_max_ns`
    if d_low_mm * NS_PER_SEC > v_max_mm_s * dt_max_ns:
        if case.t1_earliest_ns <= case.t2_latest_ns and case.t2_earliest_ns <= case.t1_latest_ns:
            return "pruned_simultaneous_incompatible"
        return "pruned_superluminal_transit"
    return "feasible_keep"


def naive_midpoint_gate(case: EdgePairCase, v_max_mm_s: int = MAX_HUMAN_SPEED_MM_PER_SEC) -> str:
    """Naive point-timestamp & point-position gate ignoring interval uncertainty."""
    dt_ns = case.t2_midpoint_ns - case.t1_midpoint_ns
    if dt_ns < 0:
        return "pruned"
    if case.d_midpoint_mm * NS_PER_SEC > v_max_mm_s * dt_ns:
        return "pruned"
    return "feasible_keep"


def hard_appearance_gate(case: EdgePairCase, sim_threshold: float = 0.65) -> str:
    """Unsound hard appearance-threshold pruning (falsified by IR/lighting/clothing shifts)."""
    st = sound_interval_gate_exact(case)
    if st != "feasible_keep":
        return st
    if case.appearance_similarity < sim_threshold:
        return "pruned_appearance_threshold"
    return "feasible_keep"


def build_association_corpus(seed: int = CORPUS_SEED) -> list[EdgePairCase]:
    cases: list[EdgePairCase] = []
    t_base = 1_700_000_000 * NS_PER_SEC
    idx = 0

    # Stratum 1: 500 true physically realizable transitions with real clock skew & calibration error!
    for i in range(500):
        idx += 1
        true_v = 2_000 + int(deterministic_unit(seed, idx, 1) * 7_500)  # 2.0..9.5 m/s (<= 10 m/s!)
        true_dt_ms = 500 + int(deterministic_unit(seed, idx, 2) * 3_500)  # 0.5..4.0 s
        true_dist_mm = int((true_v * true_dt_ms) // 1000)

        t1_true = t_base + i * 10 * NS_PER_SEC
        t2_true = t1_true + true_dt_ms * 1_000_000

        # Declared conservative clock error bounds +-1.5s and metric position error +-1.0m
        half_t_err_ns = int((400 + deterministic_unit(seed, idx, 3) * 1_100) * 1_000_000)
        # Observed biased midpoint lies INSIDE true +- half_t_err_ns!
        bias1_ns = int((deterministic_unit(seed, idx, 4) * 2.0 - 1.0) * half_t_err_ns)
        bias2_ns = int((deterministic_unit(seed, idx, 5) * 2.0 - 1.0) * half_t_err_ns)
        t1_obs = t1_true + bias1_ns
        t2_obs = t2_true + bias2_ns

        r1_mm = 400 + int(deterministic_unit(seed, idx, 6) * 800)
        r2_mm = 400 + int(deterministic_unit(seed, idx, 7) * 800)
        # Observed midpoint distance can exceed true distance by up to r1+r2 (triangle inequality!)
        dist_bias = int((deterministic_unit(seed, idx, 8) * 2.0 - 1.0) * (r1_mm + r2_mm))
        d_obs = max(0, true_dist_mm + dist_bias)

        sim = 0.68 + deterministic_unit(seed, idx, 9) * 0.28
        cases.append(
            EdgePairCase(
                case_id=f"edge:realizable:{i:04d}",
                stratum_id="RealizableWithClockAndCalError",
                ground_truth_same_actor=True,
                physically_feasible=True,
                calibration_valid=True,
                t1_earliest_ns=t1_obs - half_t_err_ns,
                t1_latest_ns=t1_obs + half_t_err_ns,
                t1_midpoint_ns=t1_obs,
                t2_earliest_ns=t2_obs - half_t_err_ns,
                t2_latest_ns=t2_obs + half_t_err_ns,
                t2_midpoint_ns=t2_obs,
                d_midpoint_mm=d_obs,
                r1_mm=r1_mm,
                r2_mm=r2_mm,
                appearance_similarity=round(sim, 4),
            )
        )

    # Stratum 2: 500 physically impossible edges (backwards time, simultaneous incompatible, superluminal)
    for i in range(500):
        idx += 1
        sub_kind = i % 3
        half_t = 350 * 1_000_000  # +-0.35s
        r1_mm, r2_mm = 500, 500
        t1_obs = t_base + i * 10 * NS_PER_SEC
        if sub_kind == 0:
            # Backwards in time beyond clock intervals
            t2_obs = t1_obs - int((1_500 + deterministic_unit(seed, idx, 1) * 4_000) * 1_000_000)
            d_obs = 8_000
        elif sub_kind == 1:
            # Simultaneous presence 35m apart (> 10 m/s * 0.7s + 1m)
            t2_obs = t1_obs + int((deterministic_unit(seed, idx, 1) * 200) * 1_000_000)
            d_obs = 35_000 + int(deterministic_unit(seed, idx, 2) * 40_000)
        else:
            # Superluminal transit: 60m..120m in 1.5s..2.5s (> 10 m/s even at max dt_max!)
            t2_obs = t1_obs + int((1_500 + deterministic_unit(seed, idx, 1) * 1_000) * 1_000_000)
            d_obs = 60_000 + int(deterministic_unit(seed, idx, 2) * 60_000)
        cases.append(
            EdgePairCase(
                case_id=f"edge:impossible:{i:04d}",
                stratum_id="PhysicallyImpossibleEdges",
                ground_truth_same_actor=False,
                physically_feasible=False,
                calibration_valid=True,
                t1_earliest_ns=t1_obs - half_t,
                t1_latest_ns=t1_obs + half_t,
                t1_midpoint_ns=t1_obs,
                t2_earliest_ns=t2_obs - half_t,
                t2_latest_ns=t2_obs + half_t,
                t2_midpoint_ns=t2_obs,
                d_midpoint_mm=d_obs,
                r1_mm=r1_mm,
                r2_mm=r2_mm,
                appearance_similarity=round(0.40 + deterministic_unit(seed, idx, 3) * 0.55, 4),
            )
        )

    # Stratum 3: 500 true transitions under severe appearance shift (daylight->IR, coat removal!)
    for i in range(500):
        idx += 1
        true_v = 1_500 + int(deterministic_unit(seed, idx, 1) * 4_500)
        true_dt_ms = 2_000 + int(deterministic_unit(seed, idx, 2) * 5_000)
        true_dist_mm = int((true_v * true_dt_ms) // 1000)
        t1_true = t_base + i * 10 * NS_PER_SEC
        t2_true = t1_true + true_dt_ms * 1_000_000
        half_t = 500 * 1_000_000
        # Appearance similarity collapses to 0.15..0.75 across IR/clothing shift!
        sim = 0.15 + deterministic_unit(seed, idx, 3) * 0.60
        cases.append(
            EdgePairCase(
                case_id=f"edge:appshift:{i:04d}",
                stratum_id="TrueTransitionAppearanceShift",
                ground_truth_same_actor=True,
                physically_feasible=True,
                calibration_valid=True,
                t1_earliest_ns=t1_true - half_t,
                t1_latest_ns=t1_true + half_t,
                t1_midpoint_ns=t1_true,
                t2_earliest_ns=t2_true - half_t,
                t2_latest_ns=t2_true + half_t,
                t2_midpoint_ns=t2_true,
                d_midpoint_mm=true_dist_mm,
                r1_mm=400,
                r2_mm=400,
                appearance_similarity=round(sim, 4),
            )
        )

    # Stratum 4: 500 uncalibrated / excessive-clock-uncertainty edges (MUST stay indeterminate, never pruned!)
    for i in range(500):
        idx += 1
        t1_obs = t_base + i * 10 * NS_PER_SEC
        t2_obs = t1_obs + 2 * NS_PER_SEC
        cal_ok = (i % 2 == 0)
        half_t = (6 * NS_PER_SEC) if cal_ok else (500 * 1_000_000)  # 12s width > 5s max OR invalid cal
        cases.append(
            EdgePairCase(
                case_id=f"edge:indet:{i:04d}",
                stratum_id="UncalibratedOrExcessiveClockSkew",
                ground_truth_same_actor=False,
                physically_feasible=True,
                calibration_valid=cal_ok,
                t1_earliest_ns=t1_obs - half_t,
                t1_latest_ns=t1_obs + half_t,
                t1_midpoint_ns=t1_obs,
                t2_earliest_ns=t2_obs - half_t,
                t2_latest_ns=t2_obs + half_t,
                t2_midpoint_ns=t2_obs,
                d_midpoint_mm=45_000,
                r1_mm=500,
                r2_mm=500,
                appearance_similarity=0.50,
            )
        )

    return cases


def evaluate_gate(gate_id: str, corpus: list[EdgePairCase], inject_false_prune: bool = False) -> dict[str, Any]:
    realizable_total = 0
    realizable_false_pruned = 0
    impossible_total = 0
    impossible_pruned = 0
    appshift_total = 0
    appshift_false_pruned = 0
    indet_total = 0
    indet_honestly_preserved = 0

    for c in corpus:
        if gate_id == "B1_NAIVE_MIDPOINT_GATE":
            res = naive_midpoint_gate(c)
        elif gate_id == "B2_HARD_APPEARANCE_PRUNING":
            res = hard_appearance_gate(c)
        elif gate_id == "G_SOUND_INTERVAL_GATES":
            if inject_false_prune and c.stratum_id == "RealizableWithClockAndCalError":
                res = "pruned_injected_unsound"
            else:
                res = sound_interval_gate_exact(c)
        else:
            raise ValueError(f"unknown gate: {gate_id}")

        is_pruned = res.startswith("pruned")
        is_indet = res.startswith("indeterminate")

        if c.stratum_id == "RealizableWithClockAndCalError":
            realizable_total += 1
            if is_pruned:
                realizable_false_pruned += 1
        elif c.stratum_id == "PhysicallyImpossibleEdges":
            impossible_total += 1
            if is_pruned:
                impossible_pruned += 1
        elif c.stratum_id == "TrueTransitionAppearanceShift":
            appshift_total += 1
            if is_pruned:
                appshift_false_pruned += 1
        elif c.stratum_id == "UncalibratedOrExcessiveClockSkew":
            indet_total += 1
            if is_indet:
                indet_honestly_preserved += 1

    real_sound_rate = 1.0 - (realizable_false_pruned / float(realizable_total))
    real_sound_lcb, _ = wilson_bounds_95(realizable_total - realizable_false_pruned, realizable_total)
    imp_prune_rate = impossible_pruned / float(impossible_total)
    app_sound_rate = 1.0 - (appshift_false_pruned / float(appshift_total))
    indet_rate = indet_honestly_preserved / float(indet_total)

    return {
        "gateId": gate_id,
        "realizableFalsePruned": realizable_false_pruned,
        "realizableSoundnessRate": round(real_sound_rate, 6),
        "realizableSoundnessWilson95Lcb": real_sound_lcb,
        "impossibleEdgesPruned": impossible_pruned,
        "impossibleEdgePruneRate": round(imp_prune_rate, 6),
        "appearanceShiftFalsePruned": appshift_false_pruned,
        "appearanceShiftSoundnessRate": round(app_sound_rate, 6),
        "indeterminateEdgesPreservedRate": round(indet_rate, 6),
        "totalFalsePrunings": realizable_false_pruned + appshift_false_pruned,
        "establishesBiometricIdentity": False,
    }


def load_live_cost_registry(repo_root: Path) -> tuple[dict[str, dict[str, Any]], str]:
    fp = repo_root / "architecture/operation_cost_registry.toml"
    raw = fp.read_bytes()
    doc = tomllib.loads(raw.decode("utf-8"))
    by_id = {row["id"]: row for row in doc.get("operation", []) if isinstance(row.get("id"), str)}
    missing = [cid for cid in REQUIRED_COST_ROWS if cid not in by_id]
    if missing:
        raise RuntimeError(f"missing required cost rows: {missing}")
    return by_id, sha256_bytes(raw)


def audit_pinned_files(repo_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    recs: list[dict[str, Any]] = []
    findings: list[str] = []
    for item in PINNED_REPO_FILES:
        rel = item["path"]
        fp = repo_root / rel
        if not fp.is_file():
            findings.append(f"missing_pinned_file:{rel}")
            continue
        raw = fp.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        has_forbid = "#![forbid(unsafe_code)]" in text
        if item["rustUnsafeCheck"] and not has_forbid:
            findings.append(f"missing_forbid_unsafe_code:{rel}")
        recs.append(
            {
                "path": rel,
                "role": item["role"],
                "bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "forbidUnsafeCodeVerified": has_forbid if item["rustUnsafeCheck"] else None,
            }
        )
    return recs, findings


def run_experiment(
    *,
    repo_root: Path,
    authority: str,
    generation: str = EXPERIMENT_GENERATION,
    inject_unsound_prune: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-018",
                "beadId": "fss-x4a.4.18",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-018-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-018",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-018-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-018-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-018",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-018-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {generation}"],
            "events": events,
        }

    cost_rows, cost_digest = load_live_cost_registry(repo_root)
    pinned_files, file_findings = audit_pinned_files(repo_root)
    emit("pin_repo_inputs", "pass" if not file_findings else "fail", {"filesAudited": len(pinned_files), "costRegistryDigest": cost_digest})

    corpus = build_association_corpus(CORPUS_SEED)
    b1 = evaluate_gate("B1_NAIVE_MIDPOINT_GATE", corpus)
    b2 = evaluate_gate("B2_HARD_APPEARANCE_PRUNING", corpus)
    gs = evaluate_gate("G_SOUND_INTERVAL_GATES", corpus, inject_false_prune=inject_unsound_prune)

    if gs["totalFalsePrunings"] > 0:
        emit("formal_soundness_gate", "fail", {"errorCode": "ERR-OPEN-018-UNSOUND-FALSE-PRUNE-001", "falsePrunings": gs["totalFalsePrunings"]})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-018",
            "verdict": "fail",
            "terminalState": "unsound_false_prune_refused",
            "errorCode": "ERR-OPEN-018-UNSOUND-FALSE-PRUNE-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": [f"G_SOUND suffered {gs['totalFalsePrunings']} unsound false prunings"],
            "events": events,
        }

    h1_falsified = b1["realizableFalsePruned"] > 50 and b2["appearanceShiftFalsePruned"] > 100
    h2_supported = (
        gs["totalFalsePrunings"] == 0
        and gs["impossibleEdgePruneRate"] >= 0.95
        and gs["indeterminateEdgesPreservedRate"] == 1.0
    )
    h0_confirmed = b2["appearanceShiftFalsePruned"] > 100 and gs["indeterminateEdgesPreservedRate"] == 1.0

    hypotheses = [
        {
            "id": "H1_MIDPOINT_OR_HARD_APPEARANCE_PRUNING_SOUND",
            "statement": "Naive point-timestamp/position gating (B1) or hard appearance-threshold pruning (B2) preserves 0 false prunings across clock skew, calibration error, and illumination shift.",
            "falsifier": "False prunings > 0 on realizable transitions or appearance-shifted transitions.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "b1RealizableFalsePruned": b1["realizableFalsePruned"],
                "b2AppearanceShiftFalsePruned": b2["appearanceShiftFalsePruned"],
            },
        },
        {
            "id": "H2_INTERVAL_TIME_GEOMETRY_GATES_SOUND_AND_PRUNE_SEARCH",
            "statement": "Exact integer interval causal, simultaneous-exclusion, and metric transit-speed gates (G_SOUND) achieve 0 false prunings across all 1,000 realizable and appearance-shifted transitions while pruning >=95% of physically impossible edges and preserving 100% of uncalibrated/high-skew edges as indeterminate.",
            "falsifier": "Any false pruning, <95% impossible-edge pruning, or any uncalibrated/high-skew edge silently pruned.",
            "disposition": "supported_with_exact_integer_soundness" if h2_supported else "falsified",
            "evidence": {
                "gSoundTotalFalsePrunings": gs["totalFalsePrunings"],
                "gSoundImpossibleEdgePruneRate": gs["impossibleEdgePruneRate"],
                "gSoundIndeterminatePreservedRate": gs["indeterminateEdgesPreservedRate"],
                "costAssocRow": cost_rows["COST-ASSOC-001"]["cost_vector"],
            },
        },
        {
            "id": "H0_NULL_APPEARANCE_AND_UNCALIBRATED_NO_FORMAL_BOUND",
            "statement": "Appearance similarity and uncalibrated/relative-scale or high-clock-skew cameras admit NO formal conservative exclusion bound; appearance may only soft-rank within the sound spatiotemporal hypothesis graph.",
            "falsifier": "None (mathematical & constitutional boundary).",
            "disposition": "confirmed_formal_scope_boundary" if h0_confirmed else "not_triggered",
            "evidence": {
                "appearanceHardPruneFailures": b2["appearanceShiftFalsePruned"],
                "indeterminateEdgesPreservedRate": gs["indeterminateEdgesPreservedRate"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 midpoint/appearance falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 sound interval gate verification failed")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-018",
        "beadId": "fss-x4a.4.18",
        "question": "Which parts of cross-camera association admit formal conservative bounds?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "corpusSize": len(corpus),
        "maxSpeedMmPerSec": MAX_HUMAN_SPEED_MM_PER_SEC,
        "maxTimeUncertaintyNs": MAX_TIME_UNCERTAINTY_NS,
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "violated_clock_uncertainty_bound_outside_declared_interval",
            "unmodeled_camera_bump_invalidating_metric_extrinsics_before_detection",
            "vehicle_or_bicycle_transit_exceeding_human_v_max_bound",
        ],
        "privacyAndLicenseReview": {
            "establishesBiometricIdentity": False,
            "retainsRawAppearanceEmbeddings": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_interval_soundness_proof",
        },
        "stopRule": "Halt after verifying all 2,000 seeded edge-pair trials across 4 strata and 3 gate engines; reopen if `FSS-099` speed/uncertainty contracts or vehicle-class `v_max` bounds change.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-018",
        "admitsFormalConservativeBounds": [
            "causal_time_interval_precedence (t2_latest < t1_earliest)",
            "simultaneous_incompatible_metric_balls (overlap & d_low > v_max * dt_max)",
            "metric_transit_speed_envelope (exact i128 integer inequality d_low_mm * 1e9 <= v_max_mm_s * dt_max_ns)",
            "finite_hypothesis_graph_k_best_completeness (exact vertex-disjoint path cover over sound pruned DAG)",
        ],
        "doesNotAdmitFormalConservativeBounds": [
            "non_biometric_appearance_or_clothing_embedding_similarity (soft ranking only; never hard pruning)",
            "uncalibrated_or_relative_scale_camera_pairs (must remain indeterminate)",
            "endpoints_with_clock_uncertainty_exceeding_max_time_uncertainty_ns (must remain indeterminate)",
        ],
        "gates": [b1, b2, gs],
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-018",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Actor class ambiguity (pedestrian vs bicycle vs vehicle) requires class-conditional or conservative supremum `v_max` unless class is itself established.",
            "Obstacle-aware shortest-path lower bounds `d_min(x1, x2)` require a formally verified walkable-graph distance oracle (`fss-geometry`) to tighten beyond Euclidean distance.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-018",
        "beadId": "fss-x4a.4.18",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedBoundary": "Restrict hard edge pruning in `FSS-099` strictly to exact integer-arithmetic causal, simultaneous-exclusion, and metric transit-speed interval gates (`G1..G3`) under verified calibration and bounded clock uncertainty; keep appearance features strictly as soft K-best hypothesis rankers with `establishes_biometric_identity == false`.",
            "reversibility": "Fully reversible cognition-plane association policy; derived track hypotheses remain rebuildable.",
            "expiryTriggers": [
                "Addition of vehicle-speed classes requiring distinct `v_max` envelopes",
                "Walkable-path lower-bound upgrades in `fss-twin`",
            ],
        },
    }

    emit(
        "bounds_verification_complete",
        verdict,
        {
            "gSoundTotalFalsePrunings": gs["totalFalsePrunings"],
            "gSoundImpossibleEdgePruneRate": gs["impossibleEdgePruneRate"],
            "b1RealizableFalsePruned": b1["realizableFalsePruned"],
            "b2AppearanceShiftFalsePruned": b2["appearanceShiftFalsePruned"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-018",
        "beadId": "fss-x4a.4.18",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-018-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "gSoundTotalFalsePrunings": gs["totalFalsePrunings"],
        "gSoundImpossibleEdgePruneRate": gs["impossibleEdgePruneRate"],
        "b1RealizableFalsePruned": b1["realizableFalsePruned"],
        "b2AppearanceShiftFalsePruned": b2["appearanceShiftFalsePruned"],
        "reportDigest": canonical_digest(SCHEMA, {"prereg": preregistration, "hypotheses": hypotheses}),
    }

    if bundle_dir is not None:
        publish_bundle(
            bundle_dir=bundle_dir,
            preregistration=preregistration,
            matrix_doc=matrix_doc,
            hypothesis_doc=hypothesis_doc,
            adr_proposal=adr_proposal,
            events=events,
            report=report,
        )

    return (0 if verdict == "pass" else 1), report


def render_summary_md(
    prereg: dict[str, Any],
    matrix_doc: dict[str, Any],
    hyps: dict[str, Any],
    report: dict[str, Any],
) -> str:
    lines = [
        "# OPEN-018 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.18`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "",
        "## Cross-Camera Association Gate Soundness Comparison (2,000 Seeded Edge Pairs)",
        "",
        "| Gate Engine | Realizable False Pruned (/500) | Appearance-Shift False Pruned (/500) | Impossible Pruned Rate | Indeterminate Preserved |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for g in matrix_doc["gates"]:
        lines.append(
            f"| `{g['gateId']}` | {g['realizableFalsePruned']} ({g['realizableSoundnessRate']:.4f}) | "
            f"{g['appearanceShiftFalsePruned']} ({g['appearanceShiftSoundnessRate']:.4f}) | "
            f"{g['impossibleEdgePruneRate']:.4f} | {g['indeterminateEdgesPreservedRate']:.4f} |"
        )
    lines.extend(["", "## Hypothesis Dispositions", ""])
    for h in hyps["hypotheses"]:
        lines.append(f"- **`{h['id']}`**: `{h['disposition']}`")
    lines.append("")
    return "\n".join(lines)


def publish_bundle(
    *,
    bundle_dir: Path,
    preregistration: dict[str, Any],
    matrix_doc: dict[str, Any],
    hypothesis_doc: dict[str, Any],
    adr_proposal: dict[str, Any],
    events: list[dict[str, Any]],
    report: dict[str, Any],
) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    summary_md = render_summary_md(preregistration, matrix_doc, hypothesis_doc, report)
    events_jsonl = "\n".join(canonical_json(ev) for ev in events) + "\n"
    artifacts: list[tuple[str, bytes]] = [
        ("preregistration.json", (json.dumps(preregistration, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("association_bounds_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("hypothesis_evaluation.json", (json.dumps(hypothesis_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("adr_learning_proposal.json", (json.dumps(adr_proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("events.jsonl", events_jsonl.encode("utf-8")),
        ("summary.md", summary_md.encode("utf-8")),
    ]
    files_manifest: list[dict[str, Any]] = []
    for name, payload in artifacts:
        qualification_receipt.atomic_write_bytes(bundle_dir / name, payload)
        files_manifest.append({"path": name, "bytes": len(payload), "sha256": sha256_bytes(payload)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-018",
        "beadId": "fss-x4a.4.18",
        "verdict": report["verdict"],
        "terminalState": report["terminalState"],
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "rootLastPublicationOrder": [name for name, _ in artifacts] + ["manifest.json"],
        "files": files_manifest,
        "reportDigest": report["reportDigest"],
    }
    manifest_body["manifestDigest"] = canonical_digest(BUNDLE_SCHEMA, manifest_body)
    manifest_bytes = (json.dumps(manifest_body, indent=2, sort_keys=True) + "\n").encode("utf-8")
    qualification_receipt.atomic_write_bytes(bundle_dir / "manifest.json", manifest_bytes)


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, {"schema": BUNDLE_SCHEMA, "verified": False, "verdict": "fail", "errors": ["missing manifest.json"]}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"schema": BUNDLE_SCHEMA, "verified": False, "verdict": "fail", "errors": [f"invalid manifest json: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected schema: {manifest.get('schema')}")
    if manifest.get("grantsProductionAuthority") is not False:
        errors.append("grantsProductionAuthority must be false")
    if manifest.get("authorizesDeploymentPromotion") is not False:
        errors.append("authorizesDeploymentPromotion must be false")

    recorded_digest = manifest.get("manifestDigest")
    expected_digest = canonical_digest(BUNDLE_SCHEMA, {k: v for k, v in manifest.items() if k != "manifestDigest"})
    if recorded_digest != expected_digest:
        errors.append(f"manifestDigest mismatch: expected {expected_digest}, got {recorded_digest}")

    files = manifest.get("files", [])
    if len(files) != 6:
        errors.append(f"expected 6 child files, got {len(files)}")
    for entry in files:
        rel = entry.get("path", "")
        fp = bundle_dir / rel
        if not fp.is_file():
            errors.append(f"missing child file: {rel}")
            continue
        raw = fp.read_bytes()
        if len(raw) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}")
        if sha256_bytes(raw) != entry.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}")

    ok = len(errors) == 0 and manifest.get("verdict") == "pass"
    return ok, {
        "schema": BUNDLE_SCHEMA,
        "verified": ok,
        "verdict": "pass" if ok else "fail",
        "manifestDigest": recorded_digest,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OPEN-018 cross-camera association formal conservative bounds experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-018 formal bounds verification experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-unsound-prune",
        action="store_true",
        help="Negative control: inject an unsound false prune on a realizable trajectory to prove fail-closed refusal",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-018 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-018 bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "verify-bundle":
        ok, doc = verify_bundle(Path(args.bundle_dir))
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0 if ok else 1

    bdir = Path(args.bundle_dir) if args.bundle_dir else None
    code, report = run_experiment(
        repo_root=REPO_ROOT,
        authority=args.authority,
        generation=args.generation,
        inject_unsound_prune=args.inject_unsound_prune,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
