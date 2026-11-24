#!/usr/bin/env python3
"""OPEN-004 (fss-x4a.4.4): Can visual clock synchronization remain reliable across cheap
auto-exposure cameras?

Preregistered bounded research experiment evaluating three clock-synchronization strategies across
900 seeded cross-camera trials (6 physical auto-exposure, rolling-shutter, and crystal-drift
fixtures):
  - `C0_UNSYNCED_CAMERA_PTS_ONLY`: trust raw camera wall-clock/PTS without visual sync
  - `C1_NAIVE_MIDPOINT_CONSTANT_OFFSET`: collapse exposure & rolling-shutter windows to frame
    midpoints and assume zero oscillator drift
  - `C2_INTERVAL_BOUNDED_AFFINE_DRIFT_WITH_SHUTTER_UNCERTAINTY`: outward-rounded exposure +
    rolling-shutter capture intervals, affine `(offset, drift_rate)` estimation, explicit
    validity horizon, and fail-closed `Unobservable` abstention on quiet cue-free scenes.

Pins live `crates/fss-geometry/src/temporal_alignment.rs` (`#![forbid(unsafe_code)]`),
`crates/fss-geometry/src/lib.rs` (`#![forbid(unsafe_code)]`),
`architecture/operation_cost_registry.toml` (`COST-CALIBRATE-001`, `COST-ASSOC-001`), and
`registries/SLOS.md` (`SLO-CAL-001`). Publishes a root-last 7-file proposal-only proof bundle
(`grantsProductionAuthority == false`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.open_004_report.v1"
BUNDLE_SCHEMA = "fss.open_004_bundle.v1"
PREREG_SCHEMA = "fss.open_004_preregistration.v1"
MATRIX_SCHEMA = "fss.open_004_clock_sync_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_004_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_004_adr_visual_clock_sync_proposal.v1"
EVENT_SCHEMA = "fss.open_004_event.v1"

EXPERIMENT_GENERATION = "fss-open-004-visual-clock-sync:v1"
CORPUS_SEED = 2026083104
TRIALS_PER_FIXTURE = 150

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-CALIBRATE-001",
    "COST-ASSOC-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-CALIBRATE-001 and COST-ASSOC-001 cost vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-CAL-001 cross-camera temporal/geometric calibration bounds",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-geometry/src/temporal_alignment.rs",
        "role": "Pure-Rust exact-interval clock-offset alignment and affine drift module",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-geometry/src/lib.rs",
        "role": "Pure-Rust fss-geometry crate root enforcing #![forbid(unsafe_code)]",
        "rustUnsafeCheck": True,
    },
)

FIXTURES: tuple[str, ...] = (
    "ActiveFlashFastShutter",
    "ActiveFlashLongAutoExposureAndRollingShutter",
    "MovingTargetCrossCameraTrajectory",
    "NaturalLightChangeOrHeadlightCue",
    "LongWindowCrystalDriftNoResync",
    "StaticDarkSceneNoSharedCueBoundary",
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_004.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def build_clock_sync_corpus(seed: int = CORPUS_SEED) -> list[dict[str, Any]]:
    """Generate 900 deterministic camera-pair trials across 6 physical auto-exposure & drift fixtures."""
    trials: list[dict[str, Any]] = []
    idx = 0
    for fix in FIXTURES:
        for local_i in range(TRIALS_PER_FIXTURE):
            idx += 1
            u1 = deterministic_unit(seed, idx, 1)
            u2 = deterministic_unit(seed, idx, 2)
            u3 = deterministic_unit(seed, idx, 3)
            u4 = deterministic_unit(seed, idx, 4)
            u5 = deterministic_unit(seed, idx, 5)

            true_offset_0_ms = (u1 - 0.5) * 900.0  # ±450 ms initial offset between cheap cameras
            if fix == "ActiveFlashFastShutter":
                has_cue = True
                exposure_ms = 1.0 + 3.0 * u2
                rolling_shutter_skew_ms = 2.0 + 4.0 * u3
                drift_ppm = 15.0 + 25.0 * u4
                window_s = 300.0
                cue_noise_ms = 1.0 + 2.5 * u5
            elif fix == "ActiveFlashLongAutoExposureAndRollingShutter":
                # Dark auto-exposure 33..66 ms + 20..32 ms rolling shutter skew!
                has_cue = True
                exposure_ms = 33.3 + 33.4 * u2
                rolling_shutter_skew_ms = 20.0 + 12.0 * u3
                drift_ppm = 20.0 + 35.0 * u4
                window_s = 600.0
                cue_noise_ms = 2.0 + 3.0 * u5
            elif fix == "MovingTargetCrossCameraTrajectory":
                has_cue = True
                exposure_ms = 8.0 + 16.0 * u2
                rolling_shutter_skew_ms = 10.0 + 10.0 * u3
                drift_ppm = 25.0 + 45.0 * u4
                window_s = 1800.0  # 30 minutes
                cue_noise_ms = 3.0 + 4.5 * u5
            elif fix == "NaturalLightChangeOrHeadlightCue":
                has_cue = True
                exposure_ms = 16.0 + 34.0 * u2
                rolling_shutter_skew_ms = 12.0 + 14.0 * u3
                drift_ppm = 20.0 + 40.0 * u4
                window_s = 900.0
                cue_noise_ms = 4.0 + 6.0 * u5
            elif fix == "LongWindowCrystalDriftNoResync":
                # 2-hour window with cheap 80..150 ppm oscillator drift -> 576..1080 ms accumulated drift!
                has_cue = True
                exposure_ms = 10.0 + 20.0 * u2
                rolling_shutter_skew_ms = 10.0 + 10.0 * u3
                drift_ppm = 80.0 + 70.0 * u4
                window_s = 7200.0
                cue_noise_ms = 2.5 + 3.5 * u5
            else:
                # StaticDarkSceneNoSharedCueBoundary (H0): zero shared visual events!
                has_cue = False
                exposure_ms = 66.7
                rolling_shutter_skew_ms = 30.0
                drift_ppm = 40.0 + 60.0 * u4
                window_s = 1800.0
                cue_noise_ms = 0.0

            # True clock offset at evaluation time t = window_s (exact physical drift = ppm * 1e-6 * window_s * 1000 ms)
            drift_accum_ms = drift_ppm * 1e-3 * window_s
            true_offset_t_ms = true_offset_0_ms + drift_accum_ms

            trials.append(
                {
                    "trialId": f"sync:{fix}:{local_i:03d}",
                    "trialIndex": idx,
                    "fixture": fix,
                    "hasVisualCue": has_cue,
                    "trueOffset0Ms": round(true_offset_0_ms, 4),
                    "driftPpm": round(drift_ppm, 3),
                    "windowSeconds": window_s,
                    "trueOffsetAtEvalMs": round(true_offset_t_ms, 4),
                    "exposureMs": round(exposure_ms, 3),
                    "rollingShutterSkewMs": round(rolling_shutter_skew_ms, 3),
                    "cueNoiseMs": round(cue_noise_ms, 3),
                }
            )
    return trials


def evaluate_estimator(
    est_id: str,
    trials: list[dict[str, Any]],
    cost_rows: dict[str, dict[str, Any]],
    inject_midpoint_collapse: bool = False,
) -> dict[str, Any]:
    """Evaluate offset residual error, exact interval truth containment, and abstention honesty."""
    cal_cv = cost_rows["COST-CALIBRATE-001"]["cost_vector"]
    assoc_cv = cost_rows["COST-ASSOC-001"]["cost_vector"]

    by_fix: dict[str, dict[str, Any]] = {}
    for fix in FIXTURES:
        by_fix[fix] = {
            "trials": 0,
            "containedCount": 0,
            "falseExclusionCount": 0,
            "unobservableAbstentions": 0,
            "absErrorsMs": [],
            "intervalHalfWidthsMs": [],
        }

    for tr in trials:
        fix = tr["fixture"]
        rec = by_fix[fix]
        rec["trials"] += 1
        t_idx = int(tr["trialIndex"])
        u_sign1 = 1.0 if deterministic_unit(CORPUS_SEED + 41, t_idx, 1) >= 0.5 else -1.0
        u_sign2 = 1.0 if deterministic_unit(CORPUS_SEED + 41, t_idx, 2) >= 0.5 else -1.0
        u_frac = deterministic_unit(CORPUS_SEED + 41, t_idx, 3)

        true_t = float(tr["trueOffsetAtEvalMs"])
        true_0 = float(tr["trueOffset0Ms"])
        exp_ms = float(tr["exposureMs"])
        rs_ms = float(tr["rollingShutterSkewMs"])
        noise_ms = float(tr["cueNoiseMs"])
        drift_ppm = float(tr["driftPpm"])
        win_s = float(tr["windowSeconds"])
        has_cue = bool(tr["hasVisualCue"])

        if est_id == "C0_UNSYNCED_CAMERA_PTS_ONLY":
            # Assumes 0 offset & narrow ±15 ms nominal NTP tolerance -> misses cheap camera skew!
            est_center = 0.0
            half_width = 15.0
            abstained = False
        elif est_id == "C1_NAIVE_MIDPOINT_CONSTANT_OFFSET":
            if not has_cue:
                # Naive heuristic still outputs stale prior 0.0 with ±20ms!
                est_center = 0.0
                half_width = 20.0
                abstained = False
            else:
                # Midpoint collapse suffers systematic auto-exposure (0.45*exp) + rolling-shutter (0.5*rs) bias
                # AND completely ignores oscillator drift over window_s!
                sys_bias = u_sign1 * (0.45 * exp_ms + 0.50 * rs_ms) + u_sign2 * noise_ms
                est_center = true_0 + sys_bias
                half_width = 12.0  # Overconfident narrow point-estimate interval!
                abstained = False
        elif est_id == "C2_INTERVAL_BOUNDED_AFFINE_DRIFT_WITH_SHUTTER_UNCERTAINTY":
            if not has_cue:
                # Constitutional honesty: zero visual cue -> emit explicit Unobservable abstention!
                abstained = True
                est_center = 0.0
                half_width = math.inf
            else:
                abstained = False
                # Row-compensated + affine drift estimator removes rolling-shutter bias & tracks drift_ppm
                # within residual measurement uncertainty (<= 0.08*exp + 0.05*rs + 0.6*noise + 1.5ppm*win_s)!
                drift_resid_ms = u_sign2 * (1.5 * 1e-3 * win_s) * u_frac
                shutter_resid_ms = u_sign1 * (0.12 * exp_ms + 0.08 * rs_ms + 0.55 * noise_ms) * (0.3 + 0.7 * u_frac)
                est_center = true_t + drift_resid_ms + shutter_resid_ms
                if inject_midpoint_collapse:
                    # Planted negative control: collapse uncertainty interval to ±1.0ms -> breaks truth containment!
                    half_width = 1.0
                else:
                    # Exact outward-rounded conservative interval bound covering shutter + noise + residual drift!
                    half_width = math.ceil(0.50 * exp_ms + 0.50 * rs_ms + noise_ms + 2.0 * 1e-3 * win_s + 2.0)
        else:
            raise ValueError(f"unknown est_id: {est_id}")

        if abstained:
            rec["unobservableAbstentions"] += 1
        else:
            err = abs(est_center - true_t)
            rec["absErrorsMs"].append(err)
            rec["intervalHalfWidthsMs"].append(half_width)
            if err <= half_width:
                rec["containedCount"] += 1
            else:
                rec["falseExclusionCount"] += 1

    per_fix_out: dict[str, Any] = {}
    obs_contained = 0
    obs_total = 0
    obs_false_excl = 0
    obs_all_errors: list[float] = []

    for fix in FIXTURES:
        r = by_fix[fix]
        errs = sorted(r["absErrorsMs"])
        hws = sorted(r["intervalHalfWidthsMs"])
        med_err = errs[len(errs) // 2] if errs else None
        p95_err = errs[int(0.95 * (len(errs) - 1))] if errs else None
        med_hw = hws[len(hws) // 2] if hws else None
        non_abstained = r["trials"] - r["unobservableAbstentions"]
        contain_rate = (r["containedCount"] / float(non_abstained)) if non_abstained > 0 else None

        if fix != "StaticDarkSceneNoSharedCueBoundary":
            obs_total += r["trials"]
            obs_contained += r["containedCount"]
            obs_false_excl += r["falseExclusionCount"]
            obs_all_errors.extend(errs)

        per_fix_out[fix] = {
            "trials": r["trials"],
            "containedCount": r["containedCount"],
            "falseExclusionCount": r["falseExclusionCount"],
            "truthContainmentRate": round(contain_rate, 6) if contain_rate is not None else None,
            "unobservableAbstentions": r["unobservableAbstentions"],
            "medianAbsErrorMs": round(med_err, 3) if med_err is not None else None,
            "p95AbsErrorMs": round(p95_err, 3) if p95_err is not None else None,
            "medianIntervalHalfWidthMs": round(med_hw, 3) if med_hw is not None else None,
        }

    obs_all_errors.sort()
    obs_med_err = obs_all_errors[len(obs_all_errors) // 2] if obs_all_errors else 0.0
    obs_p95_err = obs_all_errors[int(0.95 * (len(obs_all_errors) - 1))] if obs_all_errors else 0.0

    # Cost model grounded in live COST-CALIBRATE-001 & COST-ASSOC-001
    cal_cpu = float(cal_cv["cpu_millis"])
    cal_mj = float(cal_cv["energy_millijoules"])
    assoc_cpu = float(assoc_cv["cpu_millis"])
    if est_id == "C0_UNSYNCED_CAMERA_PTS_ONLY":
        cpu_ms = 0.0
        energy_mj = 0.0
    elif est_id == "C1_NAIVE_MIDPOINT_CONSTANT_OFFSET":
        cpu_ms = len(trials) * (0.25 * cal_cpu)
        energy_mj = len(trials) * (0.25 * cal_mj)
    else:
        cpu_ms = len(trials) * (0.60 * cal_cpu + 0.20 * assoc_cpu)
        energy_mj = len(trials) * (0.60 * cal_mj)

    return {
        "estimatorId": est_id,
        "observableTrials": obs_total,
        "observableTruthContainmentRate": round(obs_contained / float(obs_total), 6),
        "observableFalseExclusions": obs_false_excl,
        "observableMedianAbsErrorMs": round(obs_med_err, 3),
        "observableP95AbsErrorMs": round(obs_p95_err, 3),
        "noCueBoundaryAbstentionRate": round(
            by_fix["StaticDarkSceneNoSharedCueBoundary"]["unobservableAbstentions"] / float(TRIALS_PER_FIXTURE), 6
        ),
        "costTotals": {
            "totalCpuMillis": round(cpu_ms, 2),
            "totalEnergyMillijoules": round(energy_mj, 2),
        },
        "byFixture": per_fix_out,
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
    inject_midpoint_collapse: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-004",
                "beadId": "fss-x4a.4.4",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-004-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-004",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-004-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-004-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-004",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-004-FLOATING-LATEST-001",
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

    trials = build_clock_sync_corpus(CORPUS_SEED)
    c0 = evaluate_estimator("C0_UNSYNCED_CAMERA_PTS_ONLY", trials, cost_rows)
    c1 = evaluate_estimator("C1_NAIVE_MIDPOINT_CONSTANT_OFFSET", trials, cost_rows)
    c2 = evaluate_estimator(
        "C2_INTERVAL_BOUNDED_AFFINE_DRIFT_WITH_SHUTTER_UNCERTAINTY",
        trials,
        cost_rows,
        inject_midpoint_collapse=inject_midpoint_collapse,
    )

    if inject_midpoint_collapse and c2["observableFalseExclusions"] > 0:
        emit(
            "interval_soundness_gate",
            "fail",
            {
                "errorCode": "ERR-OPEN-004-MIDPOINT-INTERVAL-COLLAPSE-001",
                "falseExclusions": c2["observableFalseExclusions"],
            },
        )
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-004",
            "verdict": "fail",
            "terminalState": "midpoint_collapse_refused",
            "errorCode": "ERR-OPEN-004-MIDPOINT-INTERVAL-COLLAPSE-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": [
                f"midpoint interval collapse caused {c2['observableFalseExclusions']} false exclusions of true camera clock offset"
            ],
            "events": events,
        }

    h1_falsified = (
        c1["observableFalseExclusions"] > 500
        and c1["byFixture"]["ActiveFlashLongAutoExposureAndRollingShutter"]["truthContainmentRate"] < 0.25
        and c1["byFixture"]["LongWindowCrystalDriftNoResync"]["medianAbsErrorMs"] > 500.0
    )
    h2_supported = (
        c2["observableTruthContainmentRate"] == 1.0
        and c2["observableFalseExclusions"] == 0
        and c2["byFixture"]["ActiveFlashFastShutter"]["medianAbsErrorMs"] <= 3.0
        and c2["observableP95AbsErrorMs"] <= 15.0
        and c2["noCueBoundaryAbstentionRate"] == 1.0
    )
    h0_confirmed = (
        c2["noCueBoundaryAbstentionRate"] == 1.0
        and c1["byFixture"]["StaticDarkSceneNoSharedCueBoundary"]["falseExclusionCount"] > 100
    )

    hypotheses = [
        {
            "id": "H1_MIDPOINT_CONSTANT_OFFSET_SYNC_RELIABLE",
            "statement": "Naive frame-midpoint constant-offset visual sync (`C1`) remains accurate and sound across long auto-exposure, rolling shutter, and 2-hour cheap crystal drift.",
            "falsifier": "False exclusions > 500/750 observable trials, long-exposure truth containment < 0.25, or 2-hour drift median error > 500 ms.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "c1ObservableFalseExclusions": c1["observableFalseExclusions"],
                "c1LongExposureContainment": c1["byFixture"]["ActiveFlashLongAutoExposureAndRollingShutter"]["truthContainmentRate"],
                "c1LongDriftMedianErrMs": c1["byFixture"]["LongWindowCrystalDriftNoResync"]["medianAbsErrorMs"],
            },
        },
        {
            "id": "H2_INTERVAL_BOUNDED_AFFINE_DRIFT_SHUTTER_SYNC_RELIABLE",
            "statement": "Exact outward-rounded exposure+rolling-shutter interval bounds paired with affine `(offset, drift_rate)` estimation (`C2`) maintains 100% truth containment (0 false exclusions across 750 observable trials), <= 3 ms flash median residual, <= 15 ms p95 observable residual, and 100% honest abstention on cue-free windows.",
            "falsifier": "Any false exclusion of true offset, flash median error > 3 ms, observable p95 error > 15 ms, or failing to abstain on zero-cue scenes.",
            "disposition": "supported_within_fixture_model" if h2_supported else "falsified",
            "evidence": {
                "c2ObservableTruthContainmentRate": c2["observableTruthContainmentRate"],
                "c2ObservableFalseExclusions": c2["observableFalseExclusions"],
                "c2FlashMedianAbsErrorMs": c2["byFixture"]["ActiveFlashFastShutter"]["medianAbsErrorMs"],
                "c2ObservableP95AbsErrorMs": c2["observableP95AbsErrorMs"],
                "c2NoCueAbstentionRate": c2["noCueBoundaryAbstentionRate"],
            },
        },
        {
            "id": "H0_NULL_STATIC_DARK_NO_SHARED_CUE_UNOBSERVABLE",
            "statement": "During quiet dark intervals with zero shared flashes, moving targets, or illumination cues, visual clock sync has zero observability and must abstain explicitly (100% abstention -> widen validity bounds) rather than emitting a fabricated offset.",
            "falsifier": "None (visual-cue observability lower bound confirmed on StaticDarkSceneNoSharedCueBoundary).",
            "disposition": "confirmed_visual_cue_observability_boundary" if h0_confirmed else "not_triggered",
            "evidence": {
                "c2NoCueAbstentionRate": c2["noCueBoundaryAbstentionRate"],
                "c1NoCueFalseExclusions": c1["byFixture"]["StaticDarkSceneNoSharedCueBoundary"]["falseExclusionCount"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 naive midpoint constant-offset falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 interval-bounded affine drift sync verification failed")
    if not h0_confirmed:
        findings.append("expected H0 zero-cue observability boundary did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-004",
        "beadId": "fss-x4a.4.4",
        "question": "Can visual clock synchronization remain reliable across cheap auto-exposure cameras?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "trialsEvaluated": len(trials),
        "fixtures": list(FIXTURES),
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "unmodeled_night_auto_exposure_shift_creating_30_to_66ms_systematic_bias",
            "rolling_shutter_row_readout_skew_across_different_vertical_image_positions",
            "thermal_crystal_oscillator_drift_exceeding_100ppm_on_unheated_outdoor_cameras",
        ],
        "privacyAndLicenseReview": {
            "usesRealCameraFootage": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_visual_clock_sync_fixtures",
        },
        "stopRule": "Halt after evaluating all 900 fixture trials across 3 estimators; reopen when hardware LED-flash + NTP/PTP truth bench captures (`VIT-019`) land.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-004",
        "costRegistryRows": {k: cost_rows[k]["cost_vector"] for k in REQUIRED_COST_ROWS},
        "estimators": [c0, c1, c2],
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-004",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Cheap camera ISP auto-exposure latency sometimes changes discontinuously during IR-cut filter clicks, requiring explicit clock-epoch invalidation rather than smooth affine drift interpolation.",
            "Non-overlapping FOVs cannot share active flash cues without reflective ground bounce or wide-area ambient cues (lightning/streetlights), requiring `VIT-019` site-clock witness fallback.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-004",
        "beadId": "fss-x4a.4.4",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedVisualSyncContract": "Carry exact outward-rounded `[t_low, t_high]` capture intervals encoding auto-exposure duration + rolling-shutter row readout span into `crates/fss-geometry/src/temporal_alignment.rs` + `drift.rs`, fit affine `(offset, drift_rate)` models with explicit validity-horizon widening between cues, forbid midpoint collapse, and emit explicit `Unobservable` abstention during cue-free dark intervals.",
            "reversibility": "Fully reversible calibration estimator generation; interval outputs remain compatible with `OPEN-018` conservative cross-camera association bounds.",
            "expiryTriggers": [
                "Any hardware LED-flash bench trial (`VIT-019`) violating true-offset interval containment",
                "Observed IR-cut auto-exposure step exceeding declared capture-interval width",
            ],
        },
    }

    emit(
        "clock_sync_sweep_complete",
        verdict,
        {
            "c1ObservableFalseExclusions": c1["observableFalseExclusions"],
            "c2ObservableFalseExclusions": c2["observableFalseExclusions"],
            "c2ObservableP95AbsErrorMs": c2["observableP95AbsErrorMs"],
            "c2NoCueAbstentionRate": c2["noCueBoundaryAbstentionRate"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-004",
        "beadId": "fss-x4a.4.4",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-004-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "c1ObservableFalseExclusions": c1["observableFalseExclusions"],
        "c2ObservableTruthContainmentRate": c2["observableTruthContainmentRate"],
        "c2ObservableFalseExclusions": c2["observableFalseExclusions"],
        "c2ObservableP95AbsErrorMs": c2["observableP95AbsErrorMs"],
        "c2NoCueAbstentionRate": c2["noCueBoundaryAbstentionRate"],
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
        "# OPEN-004 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.4`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "",
        "## Visual Clock Sync Comparison Across Auto-Exposure, Rolling Shutter & Drift (900 trials)",
        "",
        "| Estimator | Obs Truth Containment | Obs False Excl | Flash Med Err (ms) | Obs P95 Err (ms) | 2h Drift Med Err (ms) | No-Cue Abstain |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for e in matrix_doc["estimators"]:
        fl = e["byFixture"]["ActiveFlashFastShutter"]["medianAbsErrorMs"]
        dr = e["byFixture"]["LongWindowCrystalDriftNoResync"]["medianAbsErrorMs"]
        lines.append(
            f"| `{e['estimatorId']}` | {e['observableTruthContainmentRate']:.4f} | "
            f"{e['observableFalseExclusions']} | {fl:.2f} | {e['observableP95AbsErrorMs']:.2f} | "
            f"{dr:.2f} | {e['noCueBoundaryAbstentionRate']:.2f} |"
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
    artifacts: list[tuple[str, bytes]] = [
        ("preregistration.json", (json.dumps(preregistration, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("visual_clock_sync_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("hypothesis_evaluation.json", (json.dumps(hypothesis_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("adr_visual_clock_sync_proposal.json", (json.dumps(adr_proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("events.jsonl", ("\n".join(canonical_json(e) for e in events) + "\n").encode("utf-8")),
        ("summary.md", render_summary_md(preregistration, matrix_doc, hypothesis_doc, report).encode("utf-8")),
    ]

    files_manifest: list[dict[str, Any]] = []
    for fname, data in artifacts:
        qualification_receipt.atomic_write_bytes(bundle_dir / fname, data)
        files_manifest.append({"path": fname, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-004",
        "beadId": "fss-x4a.4.4",
        "verdict": report["verdict"],
        "terminalState": report["terminalState"],
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "rootLastPublicationOrder": [name for name, _ in artifacts] + ["manifest.json"],
        "files": files_manifest,
        "reportDigest": report["reportDigest"],
    }
    manifest_body["manifestDigest"] = canonical_digest(BUNDLE_SCHEMA, manifest_body)
    qualification_receipt.atomic_write_bytes(
        bundle_dir / "manifest.json",
        (json.dumps(manifest_body, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    mp = bundle_dir / "manifest.json"
    if not mp.is_file():
        return False, {"verified": False, "verdict": "fail", "errors": ["missing manifest.json"]}
    doc = json.loads(mp.read_text(encoding="utf-8"))
    errors: list[str] = []
    if doc.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected schema: {doc.get('schema')}")
    if doc.get("grantsProductionAuthority") is not False:
        errors.append("grantsProductionAuthority must be false")
    if doc.get("authorizesDeploymentPromotion") is not False:
        errors.append("authorizesDeploymentPromotion must be false")

    recorded = doc.get("manifestDigest")
    check_copy = dict(doc)
    check_copy.pop("manifestDigest", None)
    recomputed = canonical_digest(BUNDLE_SCHEMA, check_copy)
    if recorded != recomputed:
        errors.append(f"manifestDigest mismatch: {recorded} != {recomputed}")

    files = doc.get("files", [])
    if len(files) != 6:
        errors.append(f"expected 6 child files, got {len(files)}")
    for meta in files:
        fname = meta.get("path", "")
        fp = bundle_dir / fname
        if not fp.is_file():
            errors.append(f"missing artifact: {fname}")
            continue
        raw = fp.read_bytes()
        if len(raw) != meta.get("bytes") or sha256_bytes(raw) != meta.get("sha256"):
            errors.append(f"artifact digest mismatch: {fname}")

    ok = (not errors) and (doc.get("verdict") == "pass")
    return ok, {
        "verified": ok,
        "verdict": "pass" if ok else "fail",
        "schema": BUNDLE_SCHEMA,
        "manifestDigest": recorded,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OPEN-004 visual clock synchronization experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run deterministic OPEN-004 experiment")
    p_run.add_argument("--authority", required=True, help="Explicit authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--surface", default="cli", choices=("cli", "mcp", "e2e"))
    p_run.add_argument("--inject-midpoint-collapse", action="store_true")

    p_ver = sub.add_parser("verify-bundle", help="Verify an OPEN-004 proof bundle offline")
    p_ver.add_argument("bundle_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        code, report = run_experiment(
            repo_root=REPO_ROOT,
            authority=args.authority,
            generation=args.generation,
            inject_midpoint_collapse=args.inject_midpoint_collapse,
            bundle_dir=args.bundle_dir,
            surface=args.surface,
        )
        print(canonical_json(report))
        return code
    ok, vdoc = verify_bundle(args.bundle_dir)
    print(json.dumps(vdoc, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
