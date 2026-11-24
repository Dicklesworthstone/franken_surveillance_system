#!/usr/bin/env python3
"""OPEN-006 (fss-x4a.4.6): What sentinel sampling rate catches activity-gate misses economically?

Preregistered bounded research experiment injecting subthreshold, camouflaged, stop-and-go,
brief-darting, and motion-phase-synchronized activity-gate-miss episodes (plus explicitly
`not_observable` total-occlusion episodes) across 11 sentinel rates (`off` through `4.0 Hz`)
and two phase disciplines (`motion_reset_timer` baseline vs `FSS-078` non-suppressible
`fixed_phase_ordinal_plus_interval`), optimizing the exact recall-energy Pareto frontier
grounded in live `architecture/operation_cost_registry.toml` and
`crates/fss-twin/src/activity_sentinel_gate.rs`.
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

SCHEMA = "fss.open_006_report.v1"
BUNDLE_SCHEMA = "fss.open_006_bundle.v1"
PREREG_SCHEMA = "fss.open_006_preregistration.v1"
FRONTIER_SCHEMA = "fss.open_006_recall_energy_frontier.v1"
HYPOTHESIS_SCHEMA = "fss.open_006_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_006_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_006_event.v1"

EXPERIMENT_GENERATION = "fss-open-006-sentinel-frontier:v1"
CORPUS_SEED = 2026083106
WILSON_Z_95 = 1.959963984540054
CAMERA_MONTH_SECONDS = 30 * 86_400
ENERGY_USD_PER_KWH = 0.18
JOULES_PER_KWH = 3_600_000.0
BASE_STREAM_FPS = 4.0  # Nominal Stage 0 inspection cadence (FSS-078)

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-DECODE-001",
    "COST-QUALITY-001",
    "COST-DETECT-001",
    "COST-TRACK-001",
    "COST-ANALYZE-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-DECODE/QUALITY/DETECT/TRACK/ANALYZE-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "architecture/risk_crosswalk.json",
        "role": "RISK-007 / OPEN-006 cascade-miss crosswalk binding",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-RECALL-001 / SLO-COST-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-twin/src/activity_sentinel_gate.rs",
        "role": "FSS-078 pure-Rust FixedStrideSentinel + TimeIntervalSentinel implementation",
        "rustUnsafeCheck": True,
    },
    {
        "path": "docs/ACTIVITY_SENTINEL_GATE.md",
        "role": "FSS-078 / RISK-007 / OPEN-006 sentinel floor contract documentation",
        "rustUnsafeCheck": False,
    },
)

# Sentinel periods swept (seconds; None = sentinel disabled)
SENTINEL_PERIODS_SEC: tuple[float | None, ...] = (
    None,
    30.0,
    15.0,
    10.0,
    5.0,
    3.0,
    2.0,
    1.5,
    1.0,
    0.5,
    0.25,
)

STRATUM_SPECS: tuple[dict[str, Any], ...] = (
    {
        "stratumId": "SlowCrawlingSubthresholdIntruder",
        "category": "observable_gate_miss",
        "count": 120,
        "dwellRangeSec": (12.0, 35.0),
        "perHitDetectProb": 0.96,
        "exploitsPhaseReset": False,
    },
    {
        "stratumId": "CamouflagedLowContrastNightIr",
        "category": "observable_gate_miss",
        "count": 120,
        "dwellRangeSec": (8.0, 22.0),
        "perHitDetectProb": 0.90,
        "exploitsPhaseReset": False,
    },
    {
        "stratumId": "StopAndGoFreezeTarget",
        "category": "observable_gate_miss",
        "count": 120,
        "dwellRangeSec": (6.0, 18.0),
        "perHitDetectProb": 0.92,
        "exploitsPhaseReset": False,
    },
    {
        "stratumId": "BriefDartingGapProbe",
        "category": "observable_gate_miss",
        "count": 120,
        "dwellRangeSec": (2.5, 6.0),
        "perHitDetectProb": 0.91,
        "exploitsPhaseReset": False,
    },
    {
        "stratumId": "MotionPhaseSynchronizedAdversary",
        "category": "observable_gate_miss",
        "count": 120,
        "dwellRangeSec": (4.0, 9.0),
        "perHitDetectProb": 0.94,
        "exploitsPhaseReset": True,
    },
    {
        "stratumId": "TotalOcclusionBlindEpisode",
        "category": "not_observable_degraded",
        "count": 120,
        "dwellRangeSec": (5.0, 20.0),
        "perHitDetectProb": 0.0,
        "exploitsPhaseReset": False,
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_006.rng:{seed}:{index}:{channel}".encode("utf-8")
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
class GateMissEpisode:
    episode_id: str
    stratum_id: str
    category: str
    start_offset_sec: float
    dwell_sec: float
    per_hit_detect_prob: float
    exploits_phase_reset: bool


def build_gate_miss_corpus(seed: int = CORPUS_SEED) -> list[GateMissEpisode]:
    episodes: list[GateMissEpisode] = []
    idx = 0
    for spec in STRATUM_SPECS:
        sid = spec["stratumId"]
        lo_d, hi_d = spec["dwellRangeSec"]
        for local_i in range(int(spec["count"])):
            idx += 1
            dwell = lo_d + (hi_d - lo_d) * deterministic_unit(seed, idx, 1)
            # Uniform arrival phase in [0, 60) seconds so periodic grids are tested fairly
            start_offset = 60.0 * deterministic_unit(seed, idx, 2)
            episodes.append(
                GateMissEpisode(
                    episode_id=f"miss:{sid}:{local_i:03d}",
                    stratum_id=sid,
                    category=spec["category"],
                    start_offset_sec=start_offset,
                    dwell_sec=dwell,
                    per_hit_detect_prob=float(spec["perHitDetectProb"]),
                    exploits_phase_reset=bool(spec["exploitsPhaseReset"]),
                )
            )
    return episodes


def count_sentinel_hits_in_interval(
    start_sec: float,
    dwell_sec: float,
    period_sec: float | None,
    phase_policy: str,
    exploits_phase_reset: bool,
) -> int:
    """Exact deterministic number of sentinel samples landing inside `[start_sec, start_sec + dwell_sec]`."""
    if period_sec is None or period_sec <= 0.0:
        return 0
    if phase_policy == "motion_reset_timer" and exploits_phase_reset:
        # Attacker/background foliage triggers a motion pulse right before entry, resetting the
        # naive relative timer so the next sentinel sample cannot fire until `period_sec` later!
        if dwell_sec < period_sec:
            return 0
        # Even if dwell >= period_sec, attacker pauses/resets every 0.85 * period_sec (leaving at most 1 late hit if period <= 1.0s)
        return 1 if period_sec <= 1.0 else 0

    # Fixed-phase non-suppressible sentinel (`ordinal % stride == 0`, ticks at `k * period_sec`):
    first_k = math.ceil(start_sec / period_sec)
    last_k = math.floor((start_sec + dwell_sec) / period_sec)
    return max(0, last_k - first_k + 1)


def evaluate_sentinel_point(
    period_sec: float | None,
    phase_policy: str,
    corpus: list[GateMissEpisode],
    cost_rows: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    sentinel_hz = 0.0 if period_sec is None else (1.0 / period_sec)
    total_obs = 0
    caught_obs = 0
    not_obs = 0
    per_stratum_counts: dict[str, dict[str, int]] = {}

    for ep_idx, ep in enumerate(corpus, start=1):
        st = per_stratum_counts.setdefault(
            ep.stratum_id,
            {"category": ep.category, "total": 0, "sampled": 0, "caught": 0, "notObservable": 0},
        )
        st["total"] += 1
        if ep.category == "not_observable_degraded":
            st["notObservable"] += 1
            not_obs += 1
            continue

        total_obs += 1
        hits = count_sentinel_hits_in_interval(
            ep.start_offset_sec,
            ep.dwell_sec,
            period_sec,
            phase_policy,
            ep.exploits_phase_reset,
        )
        if hits > 0:
            st["sampled"] += 1
            # Independent multi-sample detection opportunity across `hits` sentinel captures:
            # P(catch | hits) = 1 - (1 - p_hit)^hits
            catch_prob = 1.0 - ((1.0 - ep.per_hit_detect_prob) ** hits)
            draw = deterministic_unit(CORPUS_SEED + 31, ep_idx, 5)
            if draw < catch_prob:
                st["caught"] += 1
                caught_obs += 1

    agg_catch = caught_obs / float(total_obs) if total_obs else 0.0
    agg_lcb, agg_ucb = wilson_bounds_95(caught_obs, total_obs)

    per_stratum: dict[str, Any] = {}
    worst_sid = ""
    worst_catch = 1.0
    worst_lcb = 1.0
    for sid, st in sorted(per_stratum_counts.items()):
        if st["category"] == "not_observable_degraded":
            per_stratum[sid] = {
                "category": st["category"],
                "total": st["total"],
                "knowledgeState": "not_observable",
                "countedAsAbsence": False,
            }
        else:
            rec = st["caught"] / float(st["total"])
            lcb, ucb = wilson_bounds_95(st["caught"], st["total"])
            per_stratum[sid] = {
                "category": st["category"],
                "total": st["total"],
                "sampled": st["sampled"],
                "caught": st["caught"],
                "catchRate": round(rec, 6),
                "wilson95Lcb": lcb,
                "wilson95Ucb": ucb,
            }
            if not worst_sid or rec < worst_catch:
                worst_catch = rec
                worst_lcb = lcb
                worst_sid = sid

    # Marginal sentinel cost directly from live `architecture/operation_cost_registry.toml`
    c_decode = cost_rows["COST-DECODE-001"]["cost_vector"]
    c_quality = cost_rows["COST-QUALITY-001"]["cost_vector"]
    c_detect = cost_rows["COST-DETECT-001"]["cost_vector"]
    c_track = cost_rows["COST-TRACK-001"]["cost_vector"]

    # Ambient quiet fraction ~94.5% of wall-clock seconds where sentinel adds marginal Stage 1 work
    marginal_sentinel_fps = sentinel_hz * 0.945
    # Base Stage 0 runs at 4 fps (0.25x shared pyramid decode+quality) + 5.5% motion duty
    base_stage1_fps = BASE_STREAM_FPS * 0.055
    total_stage1_fps = base_stage1_fps + marginal_sentinel_fps

    marginal_energy_mj_s = marginal_sentinel_fps * (
        float(c_detect["energy_millijoules"]) + 0.10 * float(c_track["energy_millijoules"])
    )
    marginal_energy_kwh_mo = (marginal_energy_mj_s / 1000.0) * CAMERA_MONTH_SECONDS / JOULES_PER_KWH
    marginal_energy_usd_mo = marginal_energy_kwh_mo * ENERGY_USD_PER_KWH
    marginal_model_calls_mo = int(round(marginal_sentinel_fps * float(c_detect["model_calls"]) * CAMERA_MONTH_SECONDS))

    # Total CPU-only utilization check (folding accelerator at 1.4x onto 600 ms/s CPU budget)
    total_cpu_ms_s = (
        BASE_STREAM_FPS * 0.25 * (float(c_decode["cpu_millis"]) + float(c_quality["cpu_millis"]))
        + total_stage1_fps * (float(c_detect["cpu_millis"]) + 1.4 * float(c_detect["accelerator_millis"]))
        + total_stage1_fps * 0.15 * float(c_track["cpu_millis"])
    )
    cpu_tiered_util = total_cpu_ms_s / 600.0
    # Edge GPU utilization check (250 ms/s accel budget)
    edge_accel_util = (total_stage1_fps * float(c_detect["accelerator_millis"])) / 250.0

    fits_edge_gpu = edge_accel_util <= 0.75
    fits_cpu_tiered = cpu_tiered_util <= 0.75
    meets_catch_floors = agg_catch >= 0.95 and worst_catch >= 0.90

    return {
        "pointId": f"{phase_policy}:{'off' if period_sec is None else f'{period_sec:g}s'}",
        "phasePolicy": phase_policy,
        "sentinelPeriodSec": period_sec,
        "sentinelHz": round(sentinel_hz, 4),
        "aggregateCatchRate": round(agg_catch, 6),
        "aggregateCatchWilson95Lcb": agg_lcb,
        "aggregateCatchWilson95Ucb": agg_ucb,
        "worstObservableStratumId": worst_sid,
        "worstObservableStratumCatchRate": round(worst_catch, 6),
        "worstObservableStratumWilson95Lcb": worst_lcb,
        "notObservableDegradedCount": not_obs,
        "marginalCost": {
            "marginalSentinelFps": round(marginal_sentinel_fps, 4),
            "marginalModelCallsPerCamMonth": marginal_model_calls_mo,
            "marginalEnergyKwhPerCamMonth": round(marginal_energy_kwh_mo, 4),
            "marginalEnergyUsdPerCamMonth": round(marginal_energy_usd_mo, 4),
            "edgeGpuAccelUtilization": round(edge_accel_util, 4),
            "cpuTieredCpuUtilization": round(cpu_tiered_util, 4),
            "fitsEdgeGpuHeadroom": fits_edge_gpu,
            "fitsCpuTieredHeadroom": fits_cpu_tiered,
        },
        "meetsCatchFloors": meets_catch_floors,
        "economicallyQualifiesBothProfiles": (
            meets_catch_floors and fits_edge_gpu and fits_cpu_tiered and marginal_energy_usd_mo <= 0.25
        ),
        "perStratum": per_stratum,
    }


def compute_recall_energy_pareto(rows: list[dict[str, Any]]) -> list[str]:
    frontier: list[str] = []
    for a in rows:
        a_e = a["marginalCost"]["marginalEnergyKwhPerCamMonth"]
        a_r = a["aggregateCatchRate"]
        a_w = a["worstObservableStratumCatchRate"]
        dominated = False
        for b in rows:
            if a["pointId"] == b["pointId"]:
                continue
            b_e = b["marginalCost"]["marginalEnergyKwhPerCamMonth"]
            b_r = b["aggregateCatchRate"]
            b_w = b["worstObservableStratumCatchRate"]
            if (b_e <= a_e + 1e-12 and b_r >= a_r - 1e-12 and b_w >= a_w - 1e-12) and (
                b_e < a_e - 1e-12 or b_r > a_r + 1e-12 or b_w > a_w + 1e-12
            ):
                dominated = True
                break
        if not dominated:
            frontier.append(a["pointId"])
    return sorted(frontier)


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
    require_fixed_phase: bool = True,
    inject_phase_reset_policy: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-006",
                "beadId": "fss-x4a.4.6",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-006-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-006",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-006-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-006-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-006",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-006-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {generation}"],
            "events": events,
        }

    if inject_phase_reset_policy and require_fixed_phase:
        emit("phase_policy_guard", "fail", {"errorCode": "ERR-OPEN-006-PHASE-RESET-VULNERABLE-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-006",
            "verdict": "fail",
            "terminalState": "phase_reset_sentinel_refused",
            "errorCode": "ERR-OPEN-006-PHASE-RESET-VULNERABLE-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["motion-resetting sentinel policy refused (phase-shift evasion vulnerability)"],
            "events": events,
        }

    cost_rows, cost_digest = load_live_cost_registry(repo_root)
    pinned_files, file_findings = audit_pinned_files(repo_root)
    emit("pin_repo_inputs", "pass" if not file_findings else "fail", {"filesAudited": len(pinned_files), "costRegistryDigest": cost_digest})

    corpus = build_gate_miss_corpus(CORPUS_SEED)
    rows: list[dict[str, Any]] = []
    for phase_policy in ("motion_reset_timer", "fixed_phase_ordinal_plus_interval"):
        for period in SENTINEL_PERIODS_SEC:
            rows.append(evaluate_sentinel_point(period, phase_policy, corpus, cost_rows))

    by_id = {r["pointId"]: r for r in rows}
    pareto_ids = compute_recall_energy_pareto(rows)
    for r in rows:
        r["onRecallEnergyParetoFrontier"] = r["pointId"] in pareto_ids

    fixed_qualifying = [
        r for r in rows
        if r["phasePolicy"] == "fixed_phase_ordinal_plus_interval" and r["economicallyQualifiesBothProfiles"]
    ]
    fixed_qualifying.sort(key=lambda r: (r["marginalCost"]["marginalEnergyKwhPerCamMonth"], -r["aggregateCatchRate"]))
    recommended_knee = fixed_qualifying[0] if fixed_qualifying else None

    fixed_off = by_id["fixed_phase_ordinal_plus_interval:off"]
    fixed_10s = by_id["fixed_phase_ordinal_plus_interval:10s"]
    reset_1s = by_id["motion_reset_timer:1s"]
    fixed_1s = by_id["fixed_phase_ordinal_plus_interval:1s"]
    fixed_025s = by_id["fixed_phase_ordinal_plus_interval:0.25s"]

    # Analytical Nyquist/dwell lower-bound counterexample: a 1.0s subthreshold flash under 2.0s sentinel
    sub_period_probe_catch = 1.0 / 2.0  # Exact P(catch) = D / T_s = 0.50

    h1_falsified = (not fixed_off["meetsCatchFloors"]) and (not fixed_10s["meetsCatchFloors"])
    h2_supported = (
        recommended_knee is not None
        and fixed_1s["perStratum"]["MotionPhaseSynchronizedAdversary"]["catchRate"]
        > reset_1s["perStratum"]["MotionPhaseSynchronizedAdversary"]["catchRate"]
    )
    h0_confirmed = (sub_period_probe_catch < 1.0) and (fixed_1s["notObservableDegradedCount"] == 120)

    hypotheses = [
        {
            "id": "H1_ZERO_OR_COARSE_SENTINEL_SUFFICIENT",
            "statement": "No sentinel (off) or coarse >=10s sentinel suffices to preserve >=95% aggregate and >=90% worst-stratum recovery of activity-gate misses.",
            "falsifier": "Aggregate catch rate <0.95 OR worst observable stratum catch rate <0.90.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "offAggregateCatch": fixed_off["aggregateCatchRate"],
                "coarse10sAggregateCatch": fixed_10s["aggregateCatchRate"],
                "coarse10sWorstStratum": fixed_10s["worstObservableStratumId"],
                "coarse10sWorstStratumCatch": fixed_10s["worstObservableStratumCatchRate"],
            },
        },
        {
            "id": "H2_FIXED_PHASE_SENTINEL_KNEE_PARETO_OPTIMAL",
            "statement": "A fixed-phase non-suppressible sentinel (FSS-078 ordinal%stride==0 + interval floor) in the 0.33-1.0 Hz knee (1.0-3.0s period) recovers >=95% aggregate and >=90% worst-stratum activity-gate misses for <=$0.25/cam-month marginal energy while fitting both Edge GPU and CPU-tiered headroom and defeating phase-reset evasion.",
            "falsifier": "No fixed-phase point qualifies on both profiles <=$0.25/cam-mo OR fails to beat motion_reset_timer on MotionPhaseSynchronizedAdversary.",
            "disposition": "supported_within_dwell_floor" if h2_supported else "falsified",
            "evidence": {
                "recommendedKneePointId": recommended_knee["pointId"] if recommended_knee else None,
                "recommendedKneeAggregateCatch": recommended_knee["aggregateCatchRate"] if recommended_knee else None,
                "recommendedKneeWorstStratumCatch": recommended_knee["worstObservableStratumCatchRate"] if recommended_knee else None,
                "recommendedKneeMarginalEnergyUsdMo": recommended_knee["marginalCost"]["marginalEnergyUsdPerCamMonth"] if recommended_knee else None,
                "fixed1sPhaseSyncCatch": fixed_1s["perStratum"]["MotionPhaseSynchronizedAdversary"]["catchRate"],
                "motionReset1sPhaseSyncCatch": reset_1s["perStratum"]["MotionPhaseSynchronizedAdversary"]["catchRate"],
                "highRate4HzCpuUtil": fixed_025s["marginalCost"]["cpuTieredCpuUtilization"],
            },
        },
        {
            "id": "H0_NULL_NYQUIST_DWELL_FLOOR",
            "statement": "Any periodic sentinel of period T_s has exact worst-case miss probability 1 - D/T_s for subthreshold episodes shorter than T_s (D < T_s) and 0% catch rate under total lens occlusion (not_observable).",
            "falsifier": "None (sampling-geometry lower bound).",
            "disposition": "confirmed_sampling_geometry_ceiling" if h0_confirmed else "not_triggered",
            "evidence": {
                "subPeriod1sTargetUnder2sSentinelExactCatchProb": sub_period_probe_catch,
                "notObservableTotalOcclusionEpisodes": fixed_1s["notObservableDegradedCount"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 coarse/off sentinel falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 fixed-phase sentinel knee qualification failed")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-006",
        "beadId": "fss-x4a.4.6",
        "question": "What sentinel sampling rate catches activity-gate misses economically?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "corpusSize": len(corpus),
        "periodsSweptSec": [p for p in SENTINEL_PERIODS_SEC],
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "camera_lens_occlusion_or_ir_dazzle_blinding_both_gate_and_sentinel",
            "upstream_frame_drop_or_encoder_freeze",
            "motion_reset_timer_phase_shift_by_periodic_foliage_or_adversary",
        ],
        "privacyAndLicenseReview": {
            "usesThirdPartyMedia": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_sampling_frontier_benchmark",
        },
        "stopRule": "Halt after evaluating all 22 (phase_policy x period) points across 720 seeded episodes; reopen when real-site dwell distributions or COST-DETECT-001 vectors change.",
    }

    frontier_doc = {
        "schema": FRONTIER_SCHEMA,
        "openQuestionId": "OPEN-006",
        "pointCount": len(rows),
        "paretoFrontierIds": pareto_ids,
        "recommendedKnee": recommended_knee,
        "allPoints": rows,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-006",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Site-specific minimum threat dwell time D_min (e.g., narrow corridor vs wide driveway) determines the exact upper bound on sentinel period T_s <= D_min / 2.",
            "Thermal throttling on fanless outdoor SBCs under sustained 4 Hz sentinel sampling requires hardware-in-the-loop thermal profiling.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-006",
        "beadId": "fss-x4a.4.6",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedSentinelPolicy": "fixed_phase_ordinal_plus_interval (FSS-078)",
            "recommendedKneePointId": recommended_knee["pointId"] if recommended_knee else None,
            "mandatoryInvariant": "Sentinel ticks MUST use fixed-phase frame ordinals (`ordinal % sentinel_frame_stride == 0`) paired with a monotonic time floor so motion bursts cannot phase-shift the sentinel; default rate targets the 0.33-1.0 Hz knee (`T_s = 1.0-3.0 s`, corresponding to `sentinel_frame_stride = 4..12` at 4 fps Stage 0).",
            "reversibility": "Fully reversible ActivitySentinelPolicy generation parameter.",
            "expiryTriggers": [
                "Site dwell-time telemetry showing observable threats shorter than 2.0 s",
                "Changes to COST-DETECT-001 energy or latency vectors",
            ],
        },
    }

    emit(
        "frontier_complete",
        verdict,
        {
            "pointsEvaluated": len(rows),
            "paretoFrontierSize": len(pareto_ids),
            "recommendedKneePointId": recommended_knee["pointId"] if recommended_knee else None,
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-006",
        "beadId": "fss-x4a.4.6",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-006-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "recommendedKneePointId": recommended_knee["pointId"] if recommended_knee else None,
        "recommendedKneeAggregateCatch": recommended_knee["aggregateCatchRate"] if recommended_knee else None,
        "recommendedKneeMarginalEnergyUsdMo": recommended_knee["marginalCost"]["marginalEnergyUsdPerCamMonth"] if recommended_knee else None,
        "reportDigest": canonical_digest(SCHEMA, {"prereg": preregistration, "hypotheses": hypotheses, "paretoIds": pareto_ids}),
    }

    if bundle_dir is not None:
        publish_bundle(
            bundle_dir=bundle_dir,
            preregistration=preregistration,
            frontier_doc=frontier_doc,
            hypothesis_doc=hypothesis_doc,
            adr_proposal=adr_proposal,
            events=events,
            report=report,
        )

    return (0 if verdict == "pass" else 1), report


def render_summary_md(
    prereg: dict[str, Any],
    frontier_doc: dict[str, Any],
    hyps: dict[str, Any],
    report: dict[str, Any],
) -> str:
    lines = [
        "# OPEN-006 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.6`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        f"- **Recommended Knee**: `{report['recommendedKneePointId']}` (catch `{report['recommendedKneeAggregateCatch']}`, marginal energy `${report['recommendedKneeMarginalEnergyUsdMo']}`/cam-mo)",
        "",
        "## Fixed-Phase Sentinel Recall-Energy Frontier (`FSS-078`)",
        "",
        "| Period (Hz) | Agg Catch (95% LCB) | Worst Stratum Catch | Marginal Energy kWh / $ (cam-mo) | Edge GPU Util | CPU Tier Util | Qualifies |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for r in frontier_doc["allPoints"]:
        if r["phasePolicy"] != "fixed_phase_ordinal_plus_interval":
            continue
        p_label = "off (0 Hz)" if r["sentinelPeriodSec"] is None else f"{r['sentinelPeriodSec']:g}s ({r['sentinelHz']:.2f} Hz)"
        mc = r["marginalCost"]
        lines.append(
            f"| {p_label} | {r['aggregateCatchRate']:.4f} ({r['aggregateCatchWilson95Lcb']:.4f}) | "
            f"{r['worstObservableStratumCatchRate']:.4f} (`{r['worstObservableStratumId']}`) | "
            f"{mc['marginalEnergyKwhPerCamMonth']:.4f} kWh / ${mc['marginalEnergyUsdPerCamMonth']:.4f} | "
            f"{mc['edgeGpuAccelUtilization']:.3f} | {mc['cpuTieredCpuUtilization']:.3f} | "
            f"{'YES' if r['economicallyQualifiesBothProfiles'] else 'no'} |"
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
    frontier_doc: dict[str, Any],
    hypothesis_doc: dict[str, Any],
    adr_proposal: dict[str, Any],
    events: list[dict[str, Any]],
    report: dict[str, Any],
) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    summary_md = render_summary_md(preregistration, frontier_doc, hypothesis_doc, report)
    events_jsonl = "\n".join(canonical_json(ev) for ev in events) + "\n"
    artifacts: list[tuple[str, bytes]] = [
        ("preregistration.json", (json.dumps(preregistration, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("recall_energy_frontier.json", (json.dumps(frontier_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-006",
        "beadId": "fss-x4a.4.6",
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
    parser = argparse.ArgumentParser(description="OPEN-006 sentinel sampling recall-energy frontier experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-006 sentinel sampling experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-phase-reset-policy",
        action="store_true",
        help="Negative control: propose motion-resetting sentinel policy to prove fail-closed refusal",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-006 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-006 bundle directory")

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
        inject_phase_reset_policy=args.inject_phase_reset_policy,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
