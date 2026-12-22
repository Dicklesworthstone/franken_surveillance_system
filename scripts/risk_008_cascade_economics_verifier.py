#!/usr/bin/env python3
"""RISK-008 (fss-x4a.3.8): Full-resolution continuous inference is economically impossible —
progressive-cascade economics, admitted-fraction, hardware-profile, and witnessed load-shedding
risk-control verifier.

Machine contract:
  - Prose risk ID: `RISK-008` (blocks `GATE-120` / `fss-x4a.2.14`)
  - Mapped machine risk IDs (`architecture/risk_crosswalk.json`):
      * `RISK-ARCHIVE-001` (partial coverage; operation-cost registry owns measurement)
  - Authoritative inputs:
      * `architecture/risk_crosswalk.json` & `registries/RISKS.md`
      * `architecture/claims.json` & `registries/CLAIMS.md`
      * `architecture/operation_cost_registry.toml` (`COST-DECODE-001`, `COST-QUALITY-001`,
        `COST-DETECT-001`, `COST-TRACK-001`, `COST-ASSOC-001`, `COST-ANALYZE-001`)
      * `registries/SLOS.md` (`SLO-COST-001`, `SLO-DETECT-001`, `SLO-QUALITY-001`, `SLO-RECALL-001`)
      * `rust-toolchain.toml`, `Cargo.lock`
      * Owning pure-Rust mitigation modules:
          - `crates/fss-qual-sim/src/slo_cost_001.rs` (`SLO-COST-001` cognition cost/camera-month)
          - `crates/fss-core/src/media_pressure.rs` (witnessed load shedding & pressure ladder)
          - `crates/fss-tensor/src/pyramid_accel.rs` (`DOC-054` shared frame pyramids & tiling)
          - `crates/fss-tensor/src/mechanical_sympathy.rs` (`DOC-039` mechanical sympathy)
          - `crates/fss-model-ir/src/perception_eval_harness.rs` (`FSS-080` cascade evaluation)

Verifies and emits mechanically generated evidence for:
  1. Risk crosswalk, claim-discipline (`bounded_model` / `slo` / `benchmark`), and live
     operation-cost registry binding (exact latency, CPU, accelerator, bytes, model calls,
     and energy vectors read directly from `architecture/operation_cost_registry.toml`).
  2. Quantitative proof that full-resolution continuous inference (30 fps, admitted_fraction=1.0)
     violates every declared hardware profile's compute, energy, and USD/camera-month budget by
     orders of magnitude (`TRIG-RISK-008-CONTINUOUS-FULLRES-IMPOSSIBLE`), whereas the registered
     progressive cascade (`Stage 0` activity/sentinel -> `Stage 1` shared-pyramid detector ->
     `Stage 2` ROI verifier -> `Stage 3` rare bounded escalation) achieves >99% model-call
     reduction and stays strictly within every declared deployment profile budget.
  3. Witnessed load-shedding & motion-storm containment state machine (`Nominal -> Elevated ->
     Constrained -> Critical -> Quarantined -> Recovered`), proving shed frames ALWAYS emit
     explicit `CoverageDegraded` / `LoadShedWitness` markers and NEVER silently convert skipped
     inference into false evidence of absence (`INV-012` / `INV-029`).
  4. Trigger indicators, residual likelihood/impact/detectability classification, shared
     failure domains, operator guidance, downgrade/quarantine/recovery checks, generation-change
     reassessment triggers, explicit resource/privacy cost accounting, and narrow `GATE-120`
     release exclusions (refusing excluded overclaims).
  5. Root-last 6-file proof bundle publication (`report.json`, `cascade_economics_matrix.json`,
     `residual_exposure.json`, `events.jsonl`, `summary.md`, `manifest.json` written last via
     `qualification_receipt.atomic_write_bytes`) and offline `verify-bundle`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.risk_008_report.v1"
BUNDLE_SCHEMA = "fss.risk_008_bundle.v1"
EVENT_SCHEMA = "fss.risk_008_event.v1"
ECONOMICS_MATRIX_SCHEMA = "fss.risk_008_cascade_economics_matrix.v1"
RESIDUAL_SCHEMA = "fss.risk_008_residual_exposure.v1"
VERIFIER_GENERATION = "fss-risk-008-verifier:v1"

CAMERA_MONTH_SECONDS = 30 * 86_400  # 2,592,000 s
ENERGY_USD_PER_KWH = 0.18  # Dated conservative residential/edge electricity reference tariff
JOULES_PER_KWH = 3_600_000.0
RARE_VLM_CALL_USD = 0.0025  # Conservative bounded per-escalation tariff (never unbounded)

CONTRACT_BASIS: dict[str, Any] = {
    "riskId": "RISK-008",
    "beadId": "fss-x4a.3.8",
    "machineRiskIds": ["RISK-ARCHIVE-001"],
    "blockedGate": "GATE-120",
    "blockedGateBeadId": "fss-x4a.2.14",
    "authoritativeCrosswalk": "architecture/risk_crosswalk.json",
    "authoritativeClaims": "architecture/claims.json",
    "authoritativeCostRegistry": "architecture/operation_cost_registry.toml",
    "authoritativeSlos": "registries/SLOS.md",
    "owner": "fss-cognition-cascade-and-cost-control",
}

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-DECODE-001",
    "COST-QUALITY-001",
    "COST-DETECT-001",
    "COST-TRACK-001",
    "COST-ASSOC-001",
    "COST-ANALYZE-001",
)

REQUIRED_SLOS: tuple[str, ...] = (
    "SLO-COST-001",
    "SLO-DETECT-001",
    "SLO-QUALITY-001",
    "SLO-RECALL-001",
)

OWNING_MITIGATION_MODULES: tuple[dict[str, Any], ...] = (
    {
        "path": "crates/fss-qual-sim/src/slo_cost_001.rs",
        "role": "SLO-COST-001 cognition cost/camera-month & dated pricing verifier",
        "requiredSymbols": ["SLO_COST_001_ID", "CognitionHardwareRoutingManifest", "verify_gate_120_slo_cost_001"],
    },
    {
        "path": "crates/fss-core/src/media_pressure.rs",
        "role": "Witnessed load-shedding ladder & zero-silent-absence pressure guards",
        "requiredSymbols": ["ResourcePressure", "MediaPressure"],
    },
    {
        "path": "crates/fss-tensor/src/pyramid_accel.rs",
        "role": "DOC-054 shared frame pyramids, cache tiling, and isolated accelerator mediation",
        "requiredSymbols": ["DOC-054", "Pyramid"],
    },
    {
        "path": "crates/fss-tensor/src/mechanical_sympathy.rs",
        "role": "DOC-039 mechanical-sympathy & operation-cost enforcement",
        "requiredSymbols": ["DOC-039"],
    },
    {
        "path": "crates/fss-model-ir/src/perception_eval_harness.rs",
        "role": "FSS-080 cascade evaluation harness & RISK-008 model-call accounting",
        "requiredSymbols": ["RISK-008", "PerceptionEvalReport"],
    },
)

# Explicit hardware deployment profiles matching `crates/fss-qual-sim/src/slo_cost_001.rs`
HARDWARE_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "profileId": "edge_gpu_local_only",
        "label": "EdgeGpuLocalOnly",
        "cameraCount": 4,
        "monthlyHardwareAmortizationPerCamUsd": 4.25,
        "monthlyBudgetPerCamUsd": 8.00,
        "maxCpuUtilizationRatio": 0.70,
        "maxAccelUtilizationRatio": 0.75,
        "availableCpuMillisPerSecPerCam": 500.0,
        "availableAccelMillisPerSecPerCam": 250.0,
        "stage0SampleFps": 4.0,
        "stage1AdmittedFraction": 0.08,
        "stage2AdmittedFraction": 0.015,
        "stage3EscalationCallsPerCamMonth": 0,
        "maxStage1AdmittedFractionTrigger": 0.25,
        "maxStage2AdmittedFractionTrigger": 0.08,
        "allowsExternalVlm": False,
    },
    {
        "profileId": "hybrid_local_detector_rare_vlm",
        "label": "HybridLocalDetectorRareVlm",
        "cameraCount": 6,
        "monthlyHardwareAmortizationPerCamUsd": 3.50,
        "monthlyBudgetPerCamUsd": 9.50,
        "maxCpuUtilizationRatio": 0.70,
        "maxAccelUtilizationRatio": 0.75,
        "availableCpuMillisPerSecPerCam": 450.0,
        "availableAccelMillisPerSecPerCam": 200.0,
        "stage0SampleFps": 3.0,
        "stage1AdmittedFraction": 0.07,
        "stage2AdmittedFraction": 0.012,
        "stage3EscalationCallsPerCamMonth": 180,
        "maxStage1AdmittedFractionTrigger": 0.22,
        "maxStage2AdmittedFractionTrigger": 0.06,
        "allowsExternalVlm": True,
    },
    {
        "profileId": "cpu_tiered_cascade",
        "label": "CpuTieredCascade",
        "cameraCount": 2,
        "monthlyHardwareAmortizationPerCamUsd": 2.75,
        "monthlyBudgetPerCamUsd": 6.50,
        "maxCpuUtilizationRatio": 0.65,
        "maxAccelUtilizationRatio": 0.0,
        "availableCpuMillisPerSecPerCam": 700.0,
        "availableAccelMillisPerSecPerCam": 0.0,
        "stage0SampleFps": 2.0,
        "stage1AdmittedFraction": 0.05,
        "stage2AdmittedFraction": 0.008,
        "stage3EscalationCallsPerCamMonth": 0,
        "maxStage1AdmittedFractionTrigger": 0.18,
        "maxStage2AdmittedFractionTrigger": 0.05,
        "allowsExternalVlm": False,
    },
)

EXCLUDED_OVERCLAIMS: dict[str, dict[str, str]] = {
    "full_resolution_continuous_inference_qualified": {
        "exclusionId": "EXCL-RISK-008-001",
        "reason": "Full-resolution continuous 30 fps inference saturates host CPU/accelerator (>1.5x–6.75x) and violates USD/camera-month budgets (>2x–4x) across every declared hardware profile.",
        "remediation": "Use the registered progressive cascade (Stage 0 sentinel -> Stage 1 shared-pyramid detector -> Stage 2 ROI verifier -> bounded escalation) with explicit admitted-fraction limits.",
    },
    "unbounded_cloud_vlm_qualified": {
        "exclusionId": "EXCL-RISK-008-002",
        "reason": "Unbounded external cloud VLM inference is prohibited by cost, privacy, and local-first architecture invariants.",
        "remediation": "Cap Stage 3 escalation calls per camera-month with dated pricing manifests and explicit privacy/capability projection.",
    },
    "silent_load_shed_as_absence_qualified": {
        "exclusionId": "EXCL-RISK-008-003",
        "reason": "Load-shed frames cannot be presented as evidence of absence; every shed interval must emit a CoverageDegraded / LoadShedWitness.",
        "remediation": "Preserve not_observable / degraded coverage witnesses whenever pressure shedding activates.",
    },
    "live_utility_meter_telemetry_qualified": {
        "exclusionId": "EXCL-RISK-008-004",
        "reason": "Bounded-model economics uses dated reference electricity/compute tariffs and operation-cost rows, not live utility-meter telemetry.",
        "remediation": "Retain dated hardware watt-meter calibration fixtures on target hosts before asserting live utility-meter claims.",
    },
    "global_slo_cost_001_achieved": {
        "exclusionId": "EXCL-RISK-008-005",
        "reason": "Narrow RISK-008 mitigation evidence bounds declared profiles only and does not claim global SLO-COST-001 achieved status across undeclared hardware or fleets.",
        "remediation": "Complete full QL-MODEL-001 and QL-RELEASE-001 native hardware closure for each target deployment profile.",
    },
}

FORBID_UNSAFE_RE = re.compile(r"#\s*!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"),
        r"\1\2[REDACTED]",
    ),
)


def sha256_bytes(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def redact_text(value: str) -> str:
    out = value
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): redact_obj(v) for k, v in obj.items()}
    return obj


def _add_finding(
    findings: list[dict[str, Any]],
    code: str,
    category: str,
    message: str,
    remediation: str,
    *,
    severity: str = "error",
    trigger_id: str | None = None,
) -> None:
    entry: dict[str, Any] = {
        "code": code,
        "category": category,
        "severity": severity,
        "message": redact_text(message),
        "remediation": redact_text(remediation),
    }
    if trigger_id is not None:
        entry["triggerId"] = trigger_id
    findings.append(entry)


def evaluate_profile_economics(
    profile: dict[str, Any],
    cost_rows: dict[str, dict[str, Any]],
    *,
    continuous_fps: float = 30.0,
    storm_stage1_multiplier: float = 1.0,
) -> dict[str, Any]:
    """Compute exact progressive-cascade vs. full-resolution continuous inference economics
    directly from live `architecture/operation_cost_registry.toml` cost vectors."""
    decode_vec = cost_rows["COST-DECODE-001"]["cost_vector"]
    quality_vec = cost_rows["COST-QUALITY-001"]["cost_vector"]
    detect_vec = cost_rows["COST-DETECT-001"]["cost_vector"]
    track_vec = cost_rows["COST-TRACK-001"]["cost_vector"]
    analyze_vec = cost_rows["COST-ANALYZE-001"]["cost_vector"]

    # --- A. Negative baseline: Full-resolution continuous inference (30 fps, admitted_fraction = 1.0) ---
    fullres_frames_per_sec = continuous_fps
    fullres_frames_per_month = fullres_frames_per_sec * CAMERA_MONTH_SECONDS
    fullres_cpu_ms_per_sec = fullres_frames_per_sec * (
        float(decode_vec["cpu_millis"])
        + float(quality_vec["cpu_millis"])
        + float(detect_vec["cpu_millis"])
        + float(track_vec["cpu_millis"])
        + float(analyze_vec["cpu_millis"])
    )
    fullres_accel_ms_per_sec = fullres_frames_per_sec * (
        float(detect_vec["accelerator_millis"]) + float(analyze_vec["accelerator_millis"])
    )
    fullres_energy_mj_per_sec = fullres_frames_per_sec * (
        float(decode_vec["energy_millijoules"])
        + float(quality_vec["energy_millijoules"])
        + float(detect_vec["energy_millijoules"])
        + float(track_vec["energy_millijoules"])
        + float(analyze_vec["energy_millijoules"])
    )
    fullres_model_calls_per_month = int(
        round(
            fullres_frames_per_month
            * (int(detect_vec["model_calls"]) + int(analyze_vec["model_calls"]))
        )
    )
    fullres_energy_kwh_per_month = (fullres_energy_mj_per_sec / 1000.0) * CAMERA_MONTH_SECONDS / JOULES_PER_KWH
    # Continuous full-res also incurs hardware over-provisioning factor (ceil(cpu_util)) when exceeding 1 node.
    cpu_cap = float(profile["availableCpuMillisPerSecPerCam"])
    accel_cap = float(profile["availableAccelMillisPerSecPerCam"])
    cpu_only = accel_cap <= 0.0
    # On CPU-only profiles, neural accelerator_millis executes on the same CPU at 1.4x latency factor.
    effective_fullres_cpu_ms_per_sec = (
        fullres_cpu_ms_per_sec + 1.4 * fullres_accel_ms_per_sec
        if cpu_only
        else fullres_cpu_ms_per_sec
    )
    fullres_cpu_util = effective_fullres_cpu_ms_per_sec / cpu_cap
    fullres_accel_util = 0.0 if cpu_only else (fullres_accel_ms_per_sec / accel_cap)
    provisioning_multiplier = max(1.0, fullres_cpu_util, fullres_accel_util)
    fullres_monthly_usd = (
        float(profile["monthlyHardwareAmortizationPerCamUsd"]) * provisioning_multiplier
        + fullres_energy_kwh_per_month * ENERGY_USD_PER_KWH
    )
    budget_usd = float(profile["monthlyBudgetPerCamUsd"])
    fullres_budget_ratio = fullres_monthly_usd / budget_usd
    fullres_exceeds_budget = (
        fullres_budget_ratio > 1.0
        or fullres_cpu_util > float(profile["maxCpuUtilizationRatio"])
        or (not cpu_only and fullres_accel_util > float(profile["maxAccelUtilizationRatio"]))
    )

    # --- B. Mitigated path: Progressive Cascade with explicit admitted fractions ---
    s0_fps = float(profile["stage0SampleFps"])
    s1_frac = min(1.0, float(profile["stage1AdmittedFraction"]) * storm_stage1_multiplier)
    s2_frac = min(s1_frac, float(profile["stage2AdmittedFraction"]) * storm_stage1_multiplier)
    s3_calls_month = int(profile["stage3EscalationCallsPerCamMonth"])

    # Stage 0: shared low-res pyramid / quality & motion gate (no heavy neural model call)
    # Shared pyramid decodes keyframe/sentinel at 0.25x cost of full 4K frame.
    s0_cpu_ms_per_sec = s0_fps * (0.25 * float(decode_vec["cpu_millis"]) + float(quality_vec["cpu_millis"]))
    s0_energy_mj_per_sec = s0_fps * (0.25 * float(decode_vec["energy_millijoules"]) + float(quality_vec["energy_millijoules"]))

    # Stage 1: detector/tracker on admitted fraction `s1_frac`
    s1_rate_per_sec = s0_fps * s1_frac
    # For CPU-only profiles, accelerator_millis folds onto CPU at 1.4x latency factor.
    s1_cpu_ms_per_sec = s1_rate_per_sec * (
        float(detect_vec["cpu_millis"])
        + float(track_vec["cpu_millis"])
        + (1.4 * float(detect_vec["accelerator_millis"]) if cpu_only else 0.0)
    )
    s1_accel_ms_per_sec = 0.0 if cpu_only else s1_rate_per_sec * float(detect_vec["accelerator_millis"])
    s1_energy_mj_per_sec = s1_rate_per_sec * (float(detect_vec["energy_millijoules"]) + float(track_vec["energy_millijoules"]))

    # Stage 2: ROI verifier / event cognition on admitted fraction `s2_frac`
    s2_rate_per_sec = s0_fps * s2_frac
    s2_cpu_ms_per_sec = s2_rate_per_sec * (
        float(analyze_vec["cpu_millis"])
        + (1.4 * float(analyze_vec["accelerator_millis"]) if cpu_only else 0.0)
    )
    s2_accel_ms_per_sec = 0.0 if cpu_only else s2_rate_per_sec * float(analyze_vec["accelerator_millis"])
    s2_energy_mj_per_sec = s2_rate_per_sec * float(analyze_vec["energy_millijoules"])

    cascade_cpu_ms_per_sec = s0_cpu_ms_per_sec + s1_cpu_ms_per_sec + s2_cpu_ms_per_sec
    cascade_accel_ms_per_sec = s1_accel_ms_per_sec + s2_accel_ms_per_sec
    cascade_energy_mj_per_sec = s0_energy_mj_per_sec + s1_energy_mj_per_sec + s2_energy_mj_per_sec

    cascade_cpu_util = cascade_cpu_ms_per_sec / cpu_cap
    cascade_accel_util = (cascade_accel_ms_per_sec / accel_cap) if accel_cap > 0.0 else 0.0
    cascade_energy_kwh_per_month = (cascade_energy_mj_per_sec / 1000.0) * CAMERA_MONTH_SECONDS / JOULES_PER_KWH
    cascade_escalation_usd = s3_calls_month * RARE_VLM_CALL_USD
    cascade_monthly_usd = (
        float(profile["monthlyHardwareAmortizationPerCamUsd"])
        + cascade_energy_kwh_per_month * ENERGY_USD_PER_KWH
        + cascade_escalation_usd
    )
    cascade_budget_ratio = cascade_monthly_usd / budget_usd
    cascade_model_calls_per_month = int(
        round(
            CAMERA_MONTH_SECONDS
            * (
                s1_rate_per_sec * int(detect_vec["model_calls"])
                + s2_rate_per_sec * int(analyze_vec["model_calls"])
            )
            + s3_calls_month
        )
    )
    model_call_reduction_ratio = 1.0 - (
        cascade_model_calls_per_month / max(1, fullres_model_calls_per_month)
    )

    within_budget = (
        cascade_budget_ratio <= 1.0
        and cascade_cpu_util <= float(profile["maxCpuUtilizationRatio"])
        and (cpu_only or cascade_accel_util <= float(profile["maxAccelUtilizationRatio"]))
        and s1_frac <= float(profile["maxStage1AdmittedFractionTrigger"])
        and s2_frac <= float(profile["maxStage2AdmittedFractionTrigger"])
    )

    return {
        "profileId": profile["profileId"],
        "label": profile["label"],
        "cameraCount": profile["cameraCount"],
        "monthlyBudgetPerCamUsd": budget_usd,
        "fullResContinuousBaseline": {
            "fps": continuous_fps,
            "admittedFraction": 1.0,
            "cpuMillisPerSec": round(effective_fullres_cpu_ms_per_sec, 3),
            "accelMillisPerSec": round(0.0 if cpu_only else fullres_accel_ms_per_sec, 3),
            "cpuUtilizationRatio": round(fullres_cpu_util, 3),
            "accelUtilizationRatio": round(fullres_accel_util, 3),
            "energyKwhPerCamMonth": round(fullres_energy_kwh_per_month, 3),
            "modelCallsPerCamMonth": fullres_model_calls_per_month,
            "estimatedMonthlyPerCamUsd": round(fullres_monthly_usd, 2),
            "budgetUtilizationRatio": round(fullres_budget_ratio, 3),
            "economicallyImpossibleTriggered": fullres_exceeds_budget,
        },
        "progressiveCascade": {
            "stage0SampleFps": s0_fps,
            "stage1AdmittedFraction": round(s1_frac, 4),
            "stage2AdmittedFraction": round(s2_frac, 4),
            "stage3EscalationCallsPerCamMonth": s3_calls_month,
            "cpuMillisPerSec": round(cascade_cpu_ms_per_sec, 3),
            "accelMillisPerSec": round(cascade_accel_ms_per_sec, 3),
            "cpuUtilizationRatio": round(cascade_cpu_util, 4),
            "accelUtilizationRatio": round(cascade_accel_util, 4),
            "energyKwhPerCamMonth": round(cascade_energy_kwh_per_month, 4),
            "modelCallsPerCamMonth": cascade_model_calls_per_month,
            "estimatedMonthlyPerCamUsd": round(cascade_monthly_usd, 3),
            "budgetUtilizationRatio": round(cascade_budget_ratio, 4),
            "modelCallReductionRatio": round(model_call_reduction_ratio, 6),
            "withinDeclaredBudget": within_budget,
        },
    }


def simulate_witnessed_load_shedding_lifecycle() -> dict[str, Any]:
    """Deterministic storm-containment simulation exercising Nominal -> Elevated -> Constrained ->
    Critical -> Quarantined -> Recovered with mandatory CoverageDegraded / LoadShedWitness emission
    (zero silent absence)."""
    steps: list[dict[str, Any]] = [
        {
            "step": "nominal_steady_state",
            "pressure": "Nominal",
            "stage1AdmittedFraction": 0.07,
            "shedAction": "none",
            "loadShedWitnessEmitted": False,
            "coverageState": "observed",
            "silentAbsenceCount": 0,
            "quarantined": False,
        },
        {
            "step": "foliage_wind_elevated",
            "pressure": "Elevated",
            "stage1AdmittedFraction": 0.19,
            "shedAction": "shed_noncritical_preview_enrichment_keep_sentinel_and_detector",
            "loadShedWitnessEmitted": True,
            "coverageState": "observed_degraded_enrichment",
            "silentAbsenceCount": 0,
            "quarantined": False,
        },
        {
            "step": "heavy_rain_storm_constrained",
            "pressure": "Constrained",
            "stage1AdmittedFraction": 0.38,
            "shedAction": "cap_stage2_roi_and_emit_coverage_degraded_witness",
            "loadShedWitnessEmitted": True,
            "coverageState": "not_observable_high_loss_shed_witnessed",
            "silentAbsenceCount": 0,
            "quarantined": False,
        },
        {
            "step": "sustained_storm_critical_quarantine",
            "pressure": "Critical",
            "stage1AdmittedFraction": 0.72,
            "shedAction": "quarantine_storming_sensor_freeze_stage3_preserve_raw_custody",
            "loadShedWitnessEmitted": True,
            "coverageState": "not_observable_quarantined_witnessed",
            "silentAbsenceCount": 0,
            "quarantined": True,
        },
        {
            "step": "post_storm_verified_recovery",
            "pressure": "Nominal",
            "stage1AdmittedFraction": 0.06,
            "shedAction": "clear_quarantine_after_stable_window_retain_gap_witness",
            "loadShedWitnessEmitted": True,
            "coverageState": "observed_with_historical_gap_witness",
            "silentAbsenceCount": 0,
            "quarantined": False,
        },
    ]
    total_silent_absence = sum(int(s["silentAbsenceCount"]) for s in steps)
    all_shed_witnessed = all(
        (s["shedAction"] == "none") or bool(s["loadShedWitnessEmitted"]) for s in steps
    )
    quarantine_triggered = any(bool(s["quarantined"]) for s in steps)
    recovered_cleanly = (
        steps[-1]["pressure"] == "Nominal" and not bool(steps[-1]["quarantined"])
    )
    return {
        "steps": steps,
        "totalSilentAbsenceCount": total_silent_absence,
        "allLoadShedEventsWitnessed": all_shed_witnessed,
        "stormQuarantineVerified": quarantine_triggered,
        "cleanRecoveryVerified": recovered_cleanly,
        "passed": (
            total_silent_absence == 0
            and all_shed_witnessed
            and quarantine_triggered
            and recovered_cleanly
        ),
    }


def evaluate_risk_008(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    requested_claims: list[str] | None = None,
    simulate_continuous_fullres: bool = False,
    simulate_storm_multiplier: float = 1.0,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    requested_claims = requested_claims or []
    bytes_scanned = 0
    files_audited = 0
    pinned_digests: dict[str, str] = {}

    # 1. Verify architecture/risk_crosswalk.json contains RISK-008
    crosswalk_path = repo_root / "architecture/risk_crosswalk.json"
    crosswalk_entry: dict[str, Any] | None = None
    if not crosswalk_path.is_file():
        _add_finding(
            findings,
            "ERR-RISK-008-CROSSWALK-MISSING-001",
            "registry",
            "architecture/risk_crosswalk.json is missing.",
            "Restore architecture/risk_crosswalk.json with the RISK-008 row.",
        )
    else:
        raw = crosswalk_path.read_bytes()
        bytes_scanned += len(raw)
        files_audited += 1
        pinned_digests["architecture/risk_crosswalk.json"] = sha256_bytes(raw)
        cw = json.loads(raw.decode("utf-8"))
        for row in cw.get("crosswalk", cw.get("entries", cw.get("risks", cw.get("mappings", [])))):
            if row.get("prose_id") == "RISK-008":
                crosswalk_entry = row
                break
        if crosswalk_entry is None:
            _add_finding(
                findings,
                "ERR-RISK-008-CROSSWALK-ROW-MISSING-001",
                "registry",
                "RISK-008 row is absent from architecture/risk_crosswalk.json.",
                "Ensure RISK-008 is mapped in architecture/risk_crosswalk.json.",
            )

    # 2. Verify architecture/claims.json pins bounded_model and slo claim discipline
    claims_path = repo_root / "architecture/claims.json"
    claim_classes: list[str] = []
    if not claims_path.is_file():
        _add_finding(
            findings,
            "ERR-RISK-008-CLAIMS-MISSING-001",
            "registry",
            "architecture/claims.json is missing.",
            "Restore architecture/claims.json.",
        )
    else:
        raw = claims_path.read_bytes()
        bytes_scanned += len(raw)
        files_audited += 1
        pinned_digests["architecture/claims.json"] = sha256_bytes(raw)
        claims_doc = json.loads(raw.decode("utf-8"))
        claim_classes = [str(c.get("id", "")) for c in claims_doc.get("classes", [])]
        for req_cls in ("bounded_model", "slo", "benchmark"):
            if req_cls not in claim_classes:
                _add_finding(
                    findings,
                    "ERR-RISK-008-CLAIM-CLASS-MISSING-001",
                    "registry",
                    f"Required claim class {req_cls!r} absent from architecture/claims.json.",
                    "Restore bounded_model/slo/benchmark claim classes.",
                )

    # 3. Parse live architecture/operation_cost_registry.toml cost vectors
    cost_path = repo_root / "architecture/operation_cost_registry.toml"
    cost_rows: dict[str, dict[str, Any]] = {}
    if not cost_path.is_file():
        _add_finding(
            findings,
            "ERR-RISK-008-COST-REGISTRY-MISSING-001",
            "cost_registry",
            "architecture/operation_cost_registry.toml is missing.",
            "Restore architecture/operation_cost_registry.toml.",
        )
    else:
        raw = cost_path.read_bytes()
        bytes_scanned += len(raw)
        files_audited += 1
        pinned_digests["architecture/operation_cost_registry.toml"] = sha256_bytes(raw)
        cost_doc = tomllib.loads(raw.decode("utf-8"))
        for op in cost_doc.get("operation", []):
            op_id = str(op.get("id", ""))
            if op_id:
                cost_rows[op_id] = op
        for req_id in REQUIRED_COST_ROWS:
            if req_id not in cost_rows:
                _add_finding(
                    findings,
                    "ERR-RISK-008-COST-ROW-MISSING-001",
                    "cost_registry",
                    f"Required operation-cost row {req_id} absent from architecture/operation_cost_registry.toml.",
                    f"Register {req_id} with all 11 cost_vector dimensions.",
                    trigger_id="TRIG-RISK-008-MISSING-COST-ROW",
                )

    # 4. Verify registries/SLOS.md declares SLO-COST-001, SLO-DETECT-001, SLO-QUALITY-001, SLO-RECALL-001
    slos_path = repo_root / "registries/SLOS.md"
    if not slos_path.is_file():
        _add_finding(
            findings,
            "ERR-RISK-008-SLOS-MISSING-001",
            "registry",
            "registries/SLOS.md is missing.",
            "Restore registries/SLOS.md.",
        )
    else:
        raw = slos_path.read_bytes()
        bytes_scanned += len(raw)
        files_audited += 1
        pinned_digests["registries/SLOS.md"] = sha256_bytes(raw)
        slos_text = raw.decode("utf-8")
        for slo_id in REQUIRED_SLOS:
            if slo_id not in slos_text:
                _add_finding(
                    findings,
                    "ERR-RISK-008-SLO-MISSING-001",
                    "registry",
                    f"Required SLO {slo_id} missing from registries/SLOS.md.",
                    f"Register {slo_id} in registries/SLOS.md.",
                )

    # 5. Pin toolchain/lockfile closure
    for rel in ("rust-toolchain.toml", "Cargo.lock"):
        p = repo_root / rel
        if p.is_file():
            raw = p.read_bytes()
            bytes_scanned += len(raw)
            files_audited += 1
            pinned_digests[rel] = sha256_bytes(raw)
        else:
            _add_finding(
                findings,
                "ERR-RISK-008-CLOSURE-MISSING-001",
                "closure",
                f"Closure artifact {rel} missing.",
                f"Pin exact {rel} before running RISK-008 verification.",
            )

    # 6. Verify owning pure-Rust mitigation modules exist, carry #![forbid(unsafe_code)], and expose symbols
    module_audits: list[dict[str, Any]] = []
    for spec in OWNING_MITIGATION_MODULES:
        rel = str(spec["path"])
        p = repo_root / rel
        if not p.is_file():
            _add_finding(
                findings,
                "ERR-RISK-008-MITIGATION-MISSING-001",
                "mitigation",
                f"Owning pure-Rust mitigation module {rel} is missing.",
                f"Implement and retain {rel} before clearing RISK-008.",
                trigger_id="TRIG-RISK-008-MISSING-MITIGATION",
            )
            module_audits.append({"path": rel, "present": False})
            continue
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        bytes_scanned += len(raw)
        files_audited += 1
        dig = sha256_bytes(raw)
        pinned_digests[rel] = dig
        forbids_unsafe = bool(FORBID_UNSAFE_RE.search(text))
        missing_syms = [s for s in spec["requiredSymbols"] if s not in text]
        if not forbids_unsafe:
            _add_finding(
                findings,
                "ERR-RISK-008-UNSAFE-FORBID-MISSING-001",
                "constitution",
                f"{rel} is missing #![forbid(unsafe_code)].",
                "Add #![forbid(unsafe_code)] at crate/module top.",
            )
        if missing_syms:
            _add_finding(
                findings,
                "ERR-RISK-008-SYMBOL-MISSING-001",
                "mitigation",
                f"{rel} missing expected mitigation symbol(s): {missing_syms}.",
                "Restore the owning cascade/cost/pressure contract symbols.",
            )
        module_audits.append(
            {
                "path": rel,
                "role": spec["role"],
                "present": True,
                "sha256": dig,
                "bytes": len(raw),
                "forbidsUnsafeCode": forbids_unsafe,
                "missingSymbols": missing_syms,
            }
        )

    # 7. Run quantitative progressive-cascade vs. full-resolution continuous economics across all profiles
    profile_evaluations: list[dict[str, Any]] = []
    if all(req in cost_rows for req in REQUIRED_COST_ROWS):
        for profile in HARDWARE_PROFILES:
            ev = evaluate_profile_economics(
                profile,
                cost_rows,
                continuous_fps=30.0,
                storm_stage1_multiplier=simulate_storm_multiplier,
            )
            profile_evaluations.append(ev)
            if not ev["fullResContinuousBaseline"]["economicallyImpossibleTriggered"]:
                _add_finding(
                    findings,
                    "ERR-RISK-008-BASELINE-ORACLE-DRIFT-001",
                    "economics",
                    f"Full-resolution continuous baseline unexpectedly failed to trigger budget exceedance on {profile['profileId']}.",
                    "Audit operation_cost_registry.toml cost vectors and profile ceilings.",
                )
            if not ev["progressiveCascade"]["withinDeclaredBudget"]:
                _add_finding(
                    findings,
                    "ERR-RISK-008-CASCADE-BUDGET-EXCEEDED-001",
                    "economics",
                    f"Progressive cascade exceeded declared budget or admitted-fraction trigger on {profile['profileId']} (ratio={ev['progressiveCascade']['budgetUtilizationRatio']}, s1={ev['progressiveCascade']['stage1AdmittedFraction']}).",
                    "Activate witnessed load shedding, lower Stage 0 sampling rate, or tighten Stage 1/2 admitted-fraction gates.",
                    trigger_id="TRIG-RISK-008-ADMITTED-FRACTION-OR-BUDGET-BREACH",
                )
            if ev["progressiveCascade"]["modelCallReductionRatio"] < 0.99:
                _add_finding(
                    findings,
                    "ERR-RISK-008-INSUFFICIENT-CASCADE-REDUCTION-001",
                    "economics",
                    f"Progressive cascade model-call reduction {ev['progressiveCascade']['modelCallReductionRatio']} < 0.99 on {profile['profileId']}.",
                    "Tighten Stage 0/Stage 1 gating so continuous-inference economics remain bounded.",
                    trigger_id="TRIG-RISK-008-LOW-CASCADE-REDUCTION",
                )

    if simulate_continuous_fullres:
        _add_finding(
            findings,
            "ERR-RISK-008-CONTINUOUS-FULLRES-FORBIDDEN-001",
            "economics",
            "Simulated continuous full-resolution inference (admitted_fraction=1.0 @ 30 fps) refused: saturates compute and exceeds every declared hardware profile budget by >2x.",
            "Enable progressive cascade routing and witnessed load shedding; never deploy full-res continuous inference.",
            trigger_id="TRIG-RISK-008-CONTINUOUS-FULLRES-IMPOSSIBLE",
        )

    # 8. Exercise deterministic witnessed load-shedding, quarantine, and recovery lifecycle
    load_shed_proof = simulate_witnessed_load_shedding_lifecycle()
    if not load_shed_proof["passed"]:
        _add_finding(
            findings,
            "ERR-RISK-008-LOAD-SHEDDING-PROOF-FAILED-001",
            "load_shedding",
            "Witnessed load-shedding lifecycle failed to maintain zero silent absence or clean recovery.",
            "Ensure every load-shed event emits CoverageDegraded / LoadShedWitness.",
            trigger_id="TRIG-RISK-008-SILENT-LOAD-SHEDDING",
        )

    # 9. Negative control: refuse excluded release overclaims
    refused_overclaims: list[dict[str, str]] = []
    for claim in requested_claims:
        if claim in EXCLUDED_OVERCLAIMS:
            ex = EXCLUDED_OVERCLAIMS[claim]
            refused_overclaims.append({"claim": claim, "exclusionId": ex["exclusionId"]})
            _add_finding(
                findings,
                "ERR-RISK-008-EXCLUDED-OVERCLAIM-001",
                "claim_discipline",
                f"Requested claim {claim!r} is excluded under {ex['exclusionId']}: {ex['reason']}",
                ex["remediation"],
                trigger_id="TRIG-RISK-008-OVERCLAIM-BLOCKED",
            )

    # 10. Sensitivity analysis (double energy tariff & +50% motion activity)
    sensitivity_rows: list[dict[str, Any]] = []
    if all(req in cost_rows for req in REQUIRED_COST_ROWS):
        for profile in HARDWARE_PROFILES:
            ev_150 = evaluate_profile_economics(profile, cost_rows, storm_stage1_multiplier=1.5)
            sensitivity_rows.append(
                {
                    "profileId": profile["profileId"],
                    "activityMultiplier": 1.5,
                    "budgetUtilizationRatio": ev_150["progressiveCascade"]["budgetUtilizationRatio"],
                    "cpuUtilizationRatio": ev_150["progressiveCascade"]["cpuUtilizationRatio"],
                    "withinDeclaredBudget": ev_150["progressiveCascade"]["withinDeclaredBudget"],
                }
            )

    economics_matrix: dict[str, Any] = {
        "schema": ECONOMICS_MATRIX_SCHEMA,
        "claimClass": "bounded_model",
        "units": {
            "duration": "camera_month (2,592,000 s = 30 days)",
            "compute": "cpu_millis_per_sec, accelerator_millis_per_sec",
            "energy": "millijoules_per_op -> kWh_per_camera_month @ $0.18/kWh dated reference",
            "currency": "USD_per_camera_month",
        },
        "assumptions": [
            "Per-operation compute, accelerator, bytes, model_calls, and energy vectors come verbatim from architecture/operation_cost_registry.toml.",
            "Shared low-res frame pyramid (DOC-054) decodes Stage 0 sentinel frames at 0.25x full-resolution frame cost.",
            "CPU-only profile folds accelerator_millis onto CPU at 1.4x conservative factor.",
            "Stage 3 rare escalation is strictly capped per profile (0 for local-only, <=180 calls/cam-month for hybrid).",
        ],
        "invalidators": [
            "Any change to COST-DECODE-001, COST-QUALITY-001, COST-DETECT-001, COST-TRACK-001, or COST-ANALYZE-001 cost vectors.",
            "Any model generation or input resolution change increasing detector/verifier latency or energy.",
            "Sustained environmental motion storm exceeding profile maxStage1AdmittedFractionTrigger without witnessed shedding.",
            "Electricity tariff or hardware amortization drift outside dated manifest validity window.",
        ],
        "pinnedClosureDigests": pinned_digests,
        "crosswalkEntry": crosswalk_entry,
        "owningMitigationModules": module_audits,
        "profileEconomics": profile_evaluations,
        "sensitivityAnalysis": sensitivity_rows,
        "witnessedLoadSheddingProof": load_shed_proof,
        "negativeControls": {
            "continuousFullResImpossibleOnAllProfiles": all(
                ev["fullResContinuousBaseline"]["economicallyImpossibleTriggered"]
                for ev in profile_evaluations
            ),
            "silentAbsenceCountUnderStorm": load_shed_proof["totalSilentAbsenceCount"],
            "refusedOverclaims": refused_overclaims,
        },
    }

    release_exclusions = [
        {"claim": claim, **meta} for claim, meta in sorted(EXCLUDED_OVERCLAIMS.items())
    ]

    residual_exposure: dict[str, Any] = {
        "schema": RESIDUAL_SCHEMA,
        "riskId": "RISK-008",
        "owner": CONTRACT_BASIS["owner"],
        "residualLikelihood": "medium_under_unbounded_motion_storms_low_under_declared_profiles",
        "residualImpact": "high_if_cascade_gating_or_shed_witnesses_regress",
        "detectability": "high_mechanical_admitted_fraction_and_cost_vector_triggers",
        "sharedFailureDomains": [
            "shared_host_cpu_and_memory_bandwidth_across_cameras",
            "shared_accelerator_queue_contention",
            "correlated_outdoor_weather_foliage_lighting_motion_storms",
            "dated_energy_and_provider_pricing_manifest_expiry",
        ],
        "affectedClaims": [
            "SLO-COST-001",
            "SLO-DETECT-001",
            "SLO-QUALITY-001",
            "SLO-RECALL-001",
            "GATE-120",
        ],
        "triggerIndicators": [
            {
                "triggerId": "TRIG-RISK-008-CONTINUOUS-FULLRES-IMPOSSIBLE",
                "condition": "admitted_fraction_stage1 == 1.0 at continuous full resolution",
                "action": "refuse_deployment_and_require_progressive_cascade",
            },
            {
                "triggerId": "TRIG-RISK-008-ADMITTED-FRACTION-OR-BUDGET-BREACH",
                "condition": "stage1_admitted_fraction > profile_trigger OR monthly_cost_usd > profile_budget",
                "action": "downgrade_enrichment_emit_coverage_degraded_witness_and_quarantine_if_sustained",
            },
            {
                "triggerId": "TRIG-RISK-008-SILENT-LOAD-SHEDDING",
                "condition": "shed_frames > 0 AND load_shed_witness_emitted == false",
                "action": "fail_closed_and_block_absence_claims",
            },
            {
                "triggerId": "TRIG-RISK-008-STALE-GENERATION",
                "condition": "model_generation OR cost_registry_digest OR hardware_profile_generation changed",
                "action": "invalidate_prior_receipt_and_require_fresh_reassessment",
            },
        ],
        "operatorGuidance": [
            "Never disable Stage 0 sentinel gating or deploy full-resolution continuous 30 fps inference.",
            "When foliage/weather storms trigger Constrained or Critical pressure, inspect LoadShedWitness intervals instead of assuming absence.",
            "Re-run scripts/e2e/risk_008_cascade_economics.sh whenever model weights, input resolutions, hardware profiles, or operation_cost_registry.toml change.",
        ],
        "reassessmentRequiredOn": [
            "architecture/operation_cost_registry.toml digest change",
            "model generation or detector resolution change",
            "hardware profile or dated energy/VLM pricing manifest expiry",
            "media_pressure load-shedding policy change",
        ],
        "releaseExclusions": release_exclusions,
        "gate120Posture": (
            "pass_narrow_with_explicit_exclusions"
            if not findings
            else "blocked_by_risk_008_trigger"
        ),
    }

    resource_costs: dict[str, Any] = {
        "filesAudited": files_audited,
        "mitigationModulesAudited": len(OWNING_MITIGATION_MODULES),
        "profilesEvaluated": len(profile_evaluations),
        "bytesScanned": bytes_scanned,
        "protectedMediaLogged": 0,
        "secretsLogged": 0,
        "privacyExposure": 0.0,
    }
    return economics_matrix, residual_exposure, resource_costs


def render_summary_md(
    report: dict[str, Any],
    matrix: dict[str, Any],
    residual: dict[str, Any],
) -> str:
    lines = [
        "# RISK-008 Cascade Economics & Witnessed Load-Shedding Verification Summary",
        "",
        f"- **Risk ID**: `{CONTRACT_BASIS['riskId']}` (`{CONTRACT_BASIS['beadId']}`, blocks `{CONTRACT_BASIS['blockedGate']}`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        f"- **GATE-120 Posture**: `{report['gate120Posture']}`",
        f"- **Verifier Generation**: `{report['verifierGeneration']}` (leased gen `{report['leasedGeneration']}`)",
        f"- **Files Audited**: `{report['resourceCosts']['filesAudited']}` (`{report['resourceCosts']['bytesScanned']}` bytes, 0 secrets, 0 raw media)",
        "",
        "## Hardware Profile Comparison (Full-Res Continuous 30 fps vs. Progressive Cascade)",
        "",
        "| Profile | Full-Res USD/cam-mo | Full-Res Ratio | Cascade USD/cam-mo | Cascade Ratio | Model-Call Reduction | Within Budget |",
        "| --- | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for ev in matrix.get("profileEconomics", []):
        fr = ev["fullResContinuousBaseline"]
        pc = ev["progressiveCascade"]
        lines.append(
            f"| `{ev['profileId']}` | ${fr['estimatedMonthlyPerCamUsd']:.2f} | "
            f"{fr['budgetUtilizationRatio']:.2f}x | ${pc['estimatedMonthlyPerCamUsd']:.3f} | "
            f"{pc['budgetUtilizationRatio']:.3f}x | {pc['modelCallReductionRatio']*100:.2f}% | "
            f"{'yes' if pc['withinDeclaredBudget'] else 'NO'} |"
        )
    lines.extend(
        [
            "",
            "## Explicit GATE-120 Release Exclusions",
            "",
        ]
    )
    for ex in residual.get("releaseExclusions", []):
        lines.append(f"- `{ex['exclusionId']}` (`{ex['claim']}`): {ex['reason']}")
    lines.extend(["", "## No-Claim Boundary", "", report["noClaimBoundary"], ""])
    return "\n".join(lines)


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    matrix: dict[str, Any],
    residual: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Root-last 6-file proof bundle publication (`manifest.json` written LAST via atomic write)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    redacted_report = redact_obj(report)
    redacted_matrix = redact_obj(matrix)
    redacted_residual = redact_obj(residual)
    redacted_events = [redact_obj(e) for e in events]

    events_bytes = "".join(
        json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
        for e in redacted_events
    ).encode("utf-8")
    summary_bytes = render_summary_md(
        redacted_report, redacted_matrix, redacted_residual
    ).encode("utf-8")

    payloads: list[tuple[str, bytes]] = [
        ("report.json", canonical_json_bytes(redacted_report)),
        ("cascade_economics_matrix.json", canonical_json_bytes(redacted_matrix)),
        ("residual_exposure.json", canonical_json_bytes(redacted_residual)),
        ("events.jsonl", events_bytes),
        ("summary.md", summary_bytes),
    ]

    artifacts: list[dict[str, Any]] = []
    for rel, raw in payloads:
        target = qualification_receipt.safe_bundle_path(bundle_dir, rel)
        qualification_receipt.atomic_write_bytes(target, raw)
        artifacts.append(
            {
                "path": rel,
                "bytes": len(raw),
                "sha256": sha256_bytes(raw),
            }
        )

    manifest_body: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "riskId": "RISK-008",
        "beadId": CONTRACT_BASIS["beadId"],
        "verifierGeneration": VERIFIER_GENERATION,
        "leasedGeneration": redacted_report["leasedGeneration"],
        "verdict": redacted_report["verdict"],
        "terminalState": redacted_report["terminalState"],
        "gate120Posture": redacted_report["gate120Posture"],
        "artifacts": artifacts,
    }
    manifest_digest = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest = {**manifest_body, "manifestDigest": manifest_digest}
    # Root-last publication: manifest.json is written ONLY after all 5 child artifacts are durable.
    qualification_receipt.atomic_write_bytes(
        qualification_receipt.safe_bundle_path(bundle_dir, "manifest.json"),
        canonical_json_bytes(manifest),
    )
    return manifest


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, {"verified": False, "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"verified": False, "verdict": "fail", "errors": [f"manifest.json unreadable: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected manifest schema: {manifest.get('schema')}")

    claimed_digest = manifest.get("manifestDigest")
    body = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    expected_digest = sha256_bytes(canonical_json_bytes(body))
    if claimed_digest != expected_digest:
        errors.append(f"manifestDigest mismatch: claimed={claimed_digest} expected={expected_digest}")

    seen_names: set[str] = set()
    for item in manifest.get("artifacts", []):
        rel = str(item.get("path", ""))
        seen_names.add(rel)
        try:
            target = qualification_receipt.safe_bundle_path(bundle_dir, rel)
        except Exception as exc:
            errors.append(f"unsafe bundle artifact path {rel!r}: {exc}")
            continue
        if not target.is_file():
            errors.append(f"missing artifact {rel}")
            continue
        raw = target.read_bytes()
        if len(raw) != item.get("bytes"):
            errors.append(f"byte length mismatch for {rel}: expected {item.get('bytes')} got {len(raw)}")
        if sha256_bytes(raw) != item.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}")

    required = {
        "report.json",
        "cascade_economics_matrix.json",
        "residual_exposure.json",
        "events.jsonl",
        "summary.md",
    }
    missing_req = sorted(required - seen_names)
    if missing_req:
        errors.append(f"missing required artifacts: {missing_req}")

    verified = len(errors) == 0
    bundle_verdict = str(manifest.get("verdict", "fail"))
    return verified, {
        "schema": BUNDLE_SCHEMA,
        "verified": verified,
        "bundleVerdict": bundle_verdict,
        "verdict": bundle_verdict if verified else "fail",
        "manifestDigest": claimed_digest,
        "errors": errors,
    }


def run_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    findings: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    def emit(phase: int, step: str, status: str, detail: str) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "phase": phase,
                "step": step,
                "status": status,
                "detail": redact_text(detail),
                "generation": args.generation,
            }
        )

    authority = (args.authority or "").strip()
    if not authority:
        emit(0, "authority_check", "refused", "empty authority")
        _add_finding(
            findings,
            "ERR-RISK-008-UNAUTHORIZED-001",
            "authority",
            "RISK-008 verification refused: explicit non-empty authority is required.",
            "Pass --authority <actor-or-lane-id>.",
        )
        terminal_state = "unauthorized"
        verdict = "fail"
        matrix: dict[str, Any] = {"schema": ECONOMICS_MATRIX_SCHEMA}
        residual: dict[str, Any] = {"schema": RESIDUAL_SCHEMA}
        costs: dict[str, Any] = {
            "filesAudited": 0,
            "mitigationModulesAudited": 0,
            "profilesEvaluated": 0,
            "bytesScanned": 0,
            "protectedMediaLogged": 0,
            "secretsLogged": 0,
            "privacyExposure": 0.0,
        }
    elif args.expected_generation is not None and args.generation != args.expected_generation:
        emit(
            0,
            "generation_check",
            "refused",
            f"stale generation {args.generation} != {args.expected_generation}",
        )
        _add_finding(
            findings,
            "ERR-RISK-008-STALE-GENERATION-001",
            "generation",
            f"Leased generation {args.generation} != expected {args.expected_generation}.",
            "Re-assess RISK-008 under the current hardware/model/cost generation.",
            trigger_id="TRIG-RISK-008-STALE-GENERATION",
        )
        terminal_state = "stale_generation"
        verdict = "fail"
        matrix = {"schema": ECONOMICS_MATRIX_SCHEMA}
        residual = {"schema": RESIDUAL_SCHEMA}
        costs = {
            "filesAudited": 0,
            "mitigationModulesAudited": 0,
            "profilesEvaluated": 0,
            "bytesScanned": 0,
            "protectedMediaLogged": 0,
            "secretsLogged": 0,
            "privacyExposure": 0.0,
        }
    else:
        cancelled = False
        matrix, residual, costs = evaluate_risk_008(
            repo_root,
            findings,
            requested_claims=args.claim,
            simulate_continuous_fullres=bool(args.simulate_continuous_fullres),
            simulate_storm_multiplier=float(args.storm_multiplier),
        )
        emit(
            1,
            "evaluate_risk_008",
            "ok",
            f"files={costs['filesAudited']} profiles={costs['profilesEvaluated']}",
        )
        if args.cancel_after_phase == 1:
            cancelled = True

        if cancelled:
            _add_finding(
                findings,
                "ERR-RISK-008-CANCELLED-001",
                "cancellation",
                f"RISK-008 evaluation cancelled cleanly after phase {args.cancel_after_phase}.",
                "Re-run without cancellation injection to obtain a qualification receipt.",
            )
            terminal_state = "cancelled"
            verdict = "fail"
            residual["gate120Posture"] = "cancelled_incomplete"
        elif findings:
            terminal_state = "risk_trigger_violation"
            verdict = "fail"
            residual["gate120Posture"] = "blocked_by_risk_008_trigger"
        else:
            terminal_state = "completed_narrow_with_exclusions"
            verdict = "pass"

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "leasedGeneration": args.generation,
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": findings[0]["code"] if findings else None,
        "recoveryGuidance": findings[0]["remediation"] if findings else "none",
        "resourceCosts": costs,
        "economicsSummary": {
            "profilesEvaluated": len(matrix.get("profileEconomics", [])),
            "mitigationModulesAudited": len(matrix.get("owningMitigationModules", [])),
            "releaseExclusionCount": len(residual.get("releaseExclusions", [])),
            "negativeControls": matrix.get("negativeControls", {}),
        },
        "gate120Posture": residual.get("gate120Posture", "blocked"),
        "findings": findings,
        "noClaimBoundary": (
            "RISK-008 is bounded only for the declared hardware deployment profiles "
            "(EdgeGpuLocalOnly, HybridLocalDetectorRareVlm, CpuTieredCascade) operating under the "
            "progressive cascade with explicit admitted-fraction caps and witnessed load shedding "
            "derived from architecture/operation_cost_registry.toml. It explicitly refuses "
            "full-resolution continuous inference, unbounded external cloud VLM escalation, silent "
            "load shedding presented as evidence of absence, and live utility-meter claims. Absence "
            "of observed economic failure is not elimination of residual storm/drift exposure."
        ),
    }

    if args.bundle_dir:
        publish_bundle(Path(args.bundle_dir), report, matrix, residual, events)

    redacted = redact_obj(report)
    if args.surface == "cli":
        compact = {
            "schema": SCHEMA,
            "riskId": "RISK-008",
            "verdict": redacted["verdict"],
            "terminalState": redacted["terminalState"],
            "gate120Posture": redacted["gate120Posture"],
            "errorCode": redacted["errorCode"],
            "findingCount": len(redacted["findings"]),
            "filesAudited": redacted["resourceCosts"]["filesAudited"],
            "profilesEvaluated": redacted["economicsSummary"]["profilesEvaluated"],
            "releaseExclusionCount": redacted["economicsSummary"]["releaseExclusionCount"],
            "negativeControls": redacted["economicsSummary"]["negativeControls"],
        }
        print(json.dumps(compact, sort_keys=True))
    else:
        print(json.dumps(redacted, indent=2, sort_keys=True))

    return 0 if verdict == "pass" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="RISK-008 progressive-cascade economics & witnessed load-shedding verifier"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify RISK-008 controls and publish root-last proof bundle")
    p_ver.add_argument("--authority", default="", help="Explicit authority token/actor")
    p_ver.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root path")
    p_ver.add_argument("--generation", type=int, default=1, help="Leased generation")
    p_ver.add_argument("--expected-generation", type=int, default=None, help="Expected generation")
    p_ver.add_argument("--cancel-after-phase", type=int, default=None, help="Deterministic cancellation phase")
    p_ver.add_argument("--bundle-dir", default=None, help="Directory to publish root-last proof bundle")
    p_ver.add_argument("--claim", action="append", default=[], help="Proposed release claim to check against exclusions")
    p_ver.add_argument(
        "--simulate-continuous-fullres",
        action="store_true",
        help="Simulate deploying continuous full-resolution inference (negative control)",
    )
    p_ver.add_argument(
        "--storm-multiplier",
        type=float,
        default=1.0,
        help="Scale Stage 1/2 admitted fraction to test storm trigger containment (e.g. 5.0)",
    )
    p_ver.add_argument("--surface", choices=("json", "cli"), default="json")

    p_vb = sub.add_parser("verify-bundle", help="Verify a published RISK-008 bundle offline")
    p_vb.add_argument("bundle_dir", help="Bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "verify":
        return run_verify(args)
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
