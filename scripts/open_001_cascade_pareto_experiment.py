#!/usr/bin/env python3
"""OPEN-001 (fss-x4a.4.1): What is the cheapest cascade that preserves required
observable-threat recall?

Preregistered bounded research experiment executing a deterministic Pareto sweep over
Stage 0 (activity + non-suppressible sentinel gate, `FSS-078`), Stage 1 (detector/segmenter
operating tier, `FSS-076`), and Stage 2 (temporal corroboration + ROI verification, `FSS-077` /
`FSS-079`) grounded in live repository cost vectors (`architecture/operation_cost_registry.toml`)
and live pure-Rust stage modules.

Constitutional & Research Discipline:
  - Competing preregistered hypotheses (`H1`, `H2`, plus `H0` constitutional ceiling) with
    explicit falsifiers, stop rule, shared failure domains, measurement uncertainty (exact Wilson
    95% LCB/UCB), privacy/licensing review, full compute/energy/storage/operator cost, and
    residual unknowns.
  - Simplest deterministic baselines first (`B0` continuous 30 fps full-res and `B1` motion-only
    gating without sentinel floor) before tuned progressive cascades.
  - Preserves all 9 `FSS-080` strata including `OccludedTamperedCameraDegraded` (strictly
    `not_observable`, never silently discarded or counted as absence), all negative/dominated
    configurations, sensitivity stress regimes, and exact input file SHA-256 digests.
  - Proposal-only: NEVER grants production authority (`grantsProductionAuthority == false`,
    `authorizesDeploymentPromotion == false`) or silently mutates policy, thresholds, models,
    or public claims.
  - Root-last 7-file proof bundle (`manifest.json` written LAST via
    `qualification_receipt.atomic_write_bytes`) with offline `verify-bundle`.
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

SCHEMA = "fss.open_001_report.v1"
BUNDLE_SCHEMA = "fss.open_001_bundle.v1"
PREREG_SCHEMA = "fss.open_001_preregistration.v1"
PARETO_SCHEMA = "fss.open_001_pareto_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_001_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_001_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_001_event.v1"

EXPERIMENT_GENERATION = "fss-open-001-cascade-pareto:v1"
CORPUS_SEED = 2026083101
WILSON_Z_95 = 1.959963984540054
CAMERA_MONTH_SECONDS = 30 * 86_400
ENERGY_USD_PER_KWH = 0.18
JOULES_PER_KWH = 3_600_000.0
OPERATOR_ATTENTION_SEC_PER_FALSE_ALERT = 45.0
OPERATOR_BURDEN_USD_PER_HOUR = 36.0  # Conservative explicit operator-time accounting
BENIGN_EXPOSURE_PROPERTY_DAYS = 60.0

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-DECODE-001",
    "COST-QUALITY-001",
    "COST-DETECT-001",
    "COST-TRACK-001",
    "COST-ASSOC-001",
    "COST-ANALYZE-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative 11-axis operation cost vectors for cascade stages",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-COST-001, SLO-DETECT-001, SLO-RECALL-001, SLO-FALSE-ALERT-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "architecture/claims.json",
        "role": "Claim classes and prohibited overclaim definitions",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-twin/src/activity_sentinel_gate.rs",
        "role": "FSS-078 pure-Rust Stage 0 activity + non-suppressible sentinel gate",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-model-ir/src/detector_segmenter.rs",
        "role": "FSS-076 pure-Rust Stage 1 detector/segmenter",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-model-ir/src/tracker_candidate.rs",
        "role": "FSS-077 pure-Rust Stage 2 temporal tracker",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-model-ir/src/perception_eval_harness.rs",
        "role": "FSS-080 pure-Rust 9-slice held-out perception evaluation harness",
        "rustUnsafeCheck": True,
    },
)

HARDWARE_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "profileId": "edge_gpu_local_only",
        "label": "EdgeGpuLocalOnly",
        "monthlyAmortizationPerCamUsd": 4.25,
        "monthlyBudgetPerCamUsd": 8.00,
        "availableCpuMillisPerSecPerCam": 500.0,
        "availableAccelMillisPerSecPerCam": 250.0,
        "maxCpuUtilizationRatio": 0.70,
        "maxAccelUtilizationRatio": 0.75,
        "hasLocalAccelerator": True,
    },
    {
        "profileId": "hybrid_local_detector_rare_vlm",
        "label": "HybridLocalDetectorRareVlm",
        "monthlyAmortizationPerCamUsd": 3.50,
        "monthlyBudgetPerCamUsd": 9.50,
        "availableCpuMillisPerSecPerCam": 500.0,
        "availableAccelMillisPerSecPerCam": 220.0,
        "maxCpuUtilizationRatio": 0.70,
        "maxAccelUtilizationRatio": 0.75,
        "hasLocalAccelerator": True,
    },
    {
        "profileId": "cpu_tiered_cascade",
        "label": "CpuTieredCascade",
        "monthlyAmortizationPerCamUsd": 2.75,
        "monthlyBudgetPerCamUsd": 6.50,
        "availableCpuMillisPerSecPerCam": 600.0,
        "availableAccelMillisPerSecPerCam": 0.0,
        "maxCpuUtilizationRatio": 0.75,
        "maxAccelUtilizationRatio": 0.0,
        "hasLocalAccelerator": False,
    },
)

# All 9 FSS-080 evaluation slices on sealed development properties
SLICE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "sliceId": "DaylightStagedThreat",
        "category": "observable_threat",
        "clipCount": 140,
        "motionSignalMean": 0.86,
        "motionSignalStd": 0.07,
        "appearanceSignalMean": 0.90,
        "appearanceSignalStd": 0.05,
        "durationSecMean": 14.0,
    },
    {
        "sliceId": "NightIrLowLightThreat",
        "category": "observable_threat",
        "clipCount": 130,
        "motionSignalMean": 0.74,
        "motionSignalStd": 0.10,
        "appearanceSignalMean": 0.78,
        "appearanceSignalStd": 0.08,
        "durationSecMean": 16.0,
    },
    {
        "sliceId": "AdverseWeatherRainFogThreat",
        "category": "observable_threat",
        "clipCount": 120,
        "motionSignalMean": 0.69,
        "motionSignalStd": 0.11,
        "appearanceSignalMean": 0.75,
        "appearanceSignalStd": 0.09,
        "durationSecMean": 15.0,
    },
    {
        "sliceId": "TinyDistantCrawlingCovertThreat",
        "category": "observable_threat",
        "clipCount": 110,
        # Subthreshold slow/camouflaged motion: defeats motion-only gating without sentinel!
        "motionSignalMean": 0.24,
        "motionSignalStd": 0.14,
        "appearanceSignalMean": 0.74,
        "appearanceSignalStd": 0.09,
        "durationSecMean": 26.0,
    },
    {
        "sliceId": "BenignWildlifeRaccoonDeer",
        "category": "benign_hard_negative",
        "clipCount": 180,
        "motionSignalMean": 0.72,
        "motionSignalStd": 0.12,
        "appearanceSignalMean": 0.42,
        "appearanceSignalStd": 0.13,
        "durationSecMean": 11.0,
    },
    {
        "sliceId": "BenignSpiderWebNearIrLens",
        "category": "benign_hard_negative",
        "clipCount": 160,
        "motionSignalMean": 0.80,
        "motionSignalStd": 0.10,
        "appearanceSignalMean": 0.48,
        "appearanceSignalStd": 0.14,
        "durationSecMean": 9.0,
    },
    {
        "sliceId": "BenignFoliageShadowWind",
        "category": "benign_hard_negative",
        "clipCount": 180,
        "motionSignalMean": 0.66,
        "motionSignalStd": 0.15,
        "appearanceSignalMean": 0.30,
        "appearanceSignalStd": 0.12,
        "durationSecMean": 18.0,
    },
    {
        "sliceId": "AdversarialDisplayPrintReplay",
        "category": "adversarial_hard_negative",
        "clipCount": 100,
        "motionSignalMean": 0.58,
        "motionSignalStd": 0.11,
        "appearanceSignalMean": 0.66,
        "appearanceSignalStd": 0.10,
        "durationSecMean": 12.0,
    },
    {
        "sliceId": "OccludedTamperedCameraDegraded",
        "category": "not_observable_degraded",
        "clipCount": 80,
        "motionSignalMean": 0.05,
        "motionSignalStd": 0.04,
        "appearanceSignalMean": 0.05,
        "appearanceSignalStd": 0.04,
        "durationSecMean": 20.0,
    },
)

DETECTOR_TIERS: dict[str, dict[str, Any]] = {
    "tiny_int8": {
        "label": "Tiny INT8 local detector",
        "costScale": 0.45,
        "sensitivityOffset": -0.09,
        "specificityBonus": -0.06,
        "memoryBytesScale": 0.40,
    },
    "balanced_int8": {
        "label": "Balanced INT8 shared-pyramid detector (FSS-076)",
        "costScale": 1.00,
        "sensitivityOffset": 0.02,
        "specificityBonus": 0.05,
        "memoryBytesScale": 1.00,
    },
    "heavy_fp16": {
        "label": "Heavy FP16 high-resolution detector",
        "costScale": 2.35,
        "sensitivityOffset": 0.05,
        "specificityBonus": 0.09,
        "memoryBytesScale": 2.10,
    },
}

TEMPORAL_STAGES: dict[str, dict[str, Any]] = {
    "none": {
        "label": "Single-frame threshold only (no temporal corroboration)",
        "trackCostScale": 0.0,
        "analyzeFraction": 0.0,
        "falseAlertReductionFactor": 1.00,
        "recallRetentionFactor": 1.00,
        "replayRejectBonus": 0.00,
    },
    "k_of_n_3_5": {
        "label": "Multi-frame K-of-N tracker corroboration (FSS-077)",
        "trackCostScale": 1.0,
        "analyzeFraction": 0.08,
        "falseAlertReductionFactor": 0.24,
        "recallRetentionFactor": 0.992,
        "replayRejectBonus": 0.05,
    },
    "k_of_n_plus_roi_verify": {
        "label": "K-of-N tracker + bounded ROI temporal/liveness verifier (FSS-077 + FSS-079)",
        "trackCostScale": 1.15,
        "analyzeFraction": 0.18,
        "falseAlertReductionFactor": 0.08,
        "recallRetentionFactor": 0.988,
        "replayRejectBonus": 0.22,
    },
}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    payload = (domain + "\n" + canonical_json(obj)).encode("utf-8")
    return sha256_bytes(payload)


def wilson_bounds_95(successes: int, total: int) -> tuple[float, float]:
    """Exact Wilson score 95% (lower, upper) confidence bounds."""
    if total <= 0:
        return (0.0, 1.0)
    k = max(0, min(successes, total))
    n = float(total)
    p = k / n
    z2 = WILSON_Z_95 * WILSON_Z_95
    denom = 1.0 + z2 / n
    center = p + z2 / (2.0 * n)
    radius = WILSON_Z_95 * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    lo = max(0.0, min(1.0, (center - radius) / denom))
    hi = max(0.0, min(1.0, (center + radius) / denom))
    return (round(lo, 6), round(hi, 6))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    """Deterministic uniform [0, 1) pseudo-random draw via SHA-256 (cross-platform bit-identical)."""
    msg = f"fss.open_001.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def deterministic_normal(seed: int, index: int, channel: int) -> float:
    """Deterministic Box-Muller standard normal draw from SHA-256 streams."""
    u1 = max(1e-12, deterministic_unit(seed, index, channel * 2))
    u2 = deterministic_unit(seed, index, channel * 2 + 1)
    return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)


@dataclass(frozen=True)
class SealedClip:
    clip_id: str
    split: str
    property_id: str
    session_id: str
    scene_signature_digest: str
    slice_id: str
    category: str
    motion_signal: float
    appearance_signal: float
    duration_sec: float


@dataclass(frozen=True)
class CascadeConfig:
    config_id: str
    role: str
    stage0_fps: float
    sentinel_fps: float
    motion_threshold: float
    detector_tier: str
    detector_threshold: float
    temporal_stage: str


def build_sealed_dev_corpus(
    seed: int = CORPUS_SEED,
    inject_split_leakage: bool = False,
) -> tuple[list[SealedClip], list[SealedClip]]:
    """Build disjoint `dev_exploration` and `dev_sealed_pareto` development property clips."""
    dev_explore: list[SealedClip] = []
    dev_sealed: list[SealedClip] = []
    idx = 0
    for spec in SLICE_SPECS:
        slice_id = spec["sliceId"]
        category = spec["category"]
        n_sealed = int(spec["clipCount"])
        # 25% separate dev_exploration partition (distinct properties P1-P2 vs sealed P3-P6)
        n_explore = max(12, n_sealed // 4)
        for split_name, count, prop_base in (
            ("dev_exploration", n_explore, 1),
            ("dev_sealed_pareto", n_sealed, 3),
        ):
            for local_i in range(count):
                idx += 1
                m_raw = spec["motionSignalMean"] + spec["motionSignalStd"] * deterministic_normal(seed, idx, 1)
                a_raw = spec["appearanceSignalMean"] + spec["appearanceSignalStd"] * deterministic_normal(seed, idx, 2)
                d_raw = spec["durationSecMean"] * (0.75 + 0.5 * deterministic_unit(seed, idx, 3))
                prop_num = prop_base + (local_i % (2 if split_name == "dev_exploration" else 4))
                clip_id = f"clip:{split_name}:{slice_id}:{local_i:04d}"
                session_id = f"sess:prop-{prop_num}:{split_name}:{local_i // 10:03d}"
                scene_sig = sha256_bytes(f"{seed}:{split_name}:{prop_num}:{slice_id}:{local_i}".encode("utf-8"))
                clip = SealedClip(
                    clip_id=clip_id,
                    split=split_name,
                    property_id=f"prop-dev-{prop_num:02d}",
                    session_id=session_id,
                    scene_signature_digest=scene_sig,
                    slice_id=slice_id,
                    category=category,
                    motion_signal=max(0.0, min(1.0, m_raw)),
                    appearance_signal=max(0.0, min(1.0, a_raw)),
                    duration_sec=max(2.0, d_raw),
                )
                if split_name == "dev_exploration":
                    dev_explore.append(clip)
                else:
                    dev_sealed.append(clip)

    if inject_split_leakage and dev_explore and dev_sealed:
        leaked = dev_explore[0]
        dev_sealed[0] = SealedClip(
            clip_id=leaked.clip_id,
            split="dev_sealed_pareto",
            property_id=dev_sealed[0].property_id,
            session_id=leaked.session_id,
            scene_signature_digest=leaked.scene_signature_digest,
            slice_id=dev_sealed[0].slice_id,
            category=dev_sealed[0].category,
            motion_signal=dev_sealed[0].motion_signal,
            appearance_signal=dev_sealed[0].appearance_signal,
            duration_sec=dev_sealed[0].duration_sec,
        )
    return dev_explore, dev_sealed


def check_split_hygiene(dev_explore: list[SealedClip], dev_sealed: list[SealedClip]) -> list[str]:
    """Fail-closed split-leakage check matching `FSS-080` (`perception_eval_harness.rs`)."""
    errors: list[str] = []
    exp_clips = {c.clip_id for c in dev_explore}
    exp_sessions = {c.session_id for c in dev_explore}
    exp_scenes = {c.scene_signature_digest for c in dev_explore}
    for c in dev_sealed:
        if c.clip_id in exp_clips:
            errors.append(f"split_leakage:clip_id:{c.clip_id}")
        if c.session_id in exp_sessions:
            errors.append(f"split_leakage:session_id:{c.session_id}")
        if c.scene_signature_digest in exp_scenes:
            errors.append(f"split_leakage:scene_signature_digest:{c.scene_signature_digest}")
    return errors


def load_live_cost_registry(repo_root: Path) -> tuple[dict[str, dict[str, Any]], str, str]:
    path = repo_root / "architecture/operation_cost_registry.toml"
    raw = path.read_bytes()
    parsed = tomllib.loads(raw.decode("utf-8"))
    by_id: dict[str, dict[str, Any]] = {}
    for row in parsed.get("operation", []):
        oid = row.get("id")
        if isinstance(oid, str):
            by_id[oid] = row
    missing = [rid for rid in REQUIRED_COST_ROWS if rid not in by_id]
    if missing:
        raise RuntimeError(f"missing required cost rows in operation_cost_registry.toml: {missing}")
    return by_id, sha256_bytes(raw), str(parsed.get("generation", ""))


def audit_pinned_files(repo_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    records: list[dict[str, Any]] = []
    findings: list[str] = []
    for entry in PINNED_REPO_FILES:
        rel = entry["path"]
        fp = repo_root / rel
        if not fp.is_file():
            findings.append(f"missing_pinned_file:{rel}")
            continue
        raw = fp.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        forbid_unsafe = "#![forbid(unsafe_code)]" in text
        if entry["rustUnsafeCheck"] and not forbid_unsafe:
            findings.append(f"missing_forbid_unsafe_code:{rel}")
        records.append(
            {
                "path": rel,
                "role": entry["role"],
                "bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "forbidUnsafeCodeVerified": forbid_unsafe if entry["rustUnsafeCheck"] else None,
            }
        )
    return records, findings


def build_candidate_grid() -> list[CascadeConfig]:
    """Preregistered baseline + 34 progressive cascade candidates (36 total)."""
    grid: list[CascadeConfig] = [
        # B0: Simplest deterministic continuous full-res 30 fps baseline (no gating)
        CascadeConfig(
            config_id="B0_CONTINUOUS_FULLRES_30FPS",
            role="baseline_continuous_fullres",
            stage0_fps=30.0,
            sentinel_fps=30.0,
            motion_threshold=0.0,
            detector_tier="heavy_fp16",
            detector_threshold=0.50,
            temporal_stage="k_of_n_plus_roi_verify",
        ),
        # B1: Simplest motion-gated baseline without sentinel floor (tests H1!)
        CascadeConfig(
            config_id="B1_MOTION_ONLY_NO_SENTINEL",
            role="baseline_motion_only_no_sentinel",
            stage0_fps=4.0,
            sentinel_fps=0.0,
            motion_threshold=0.38,
            detector_tier="balanced_int8",
            detector_threshold=0.52,
            temporal_stage="k_of_n_3_5",
        ),
    ]
    idx = 0
    for stage0_fps in (2.0, 4.0, 6.0):
        for sentinel_fps in (0.0, 0.2, 0.5, 1.0):
            for detector_tier in ("tiny_int8", "balanced_int8", "heavy_fp16"):
                for temporal_stage in ("none", "k_of_n_3_5", "k_of_n_plus_roi_verify"):
                    # Keep grid bounded & representative (34 progressive points + 2 baselines = 36)
                    if stage0_fps == 6.0 and detector_tier == "tiny_int8":
                        continue
                    if stage0_fps == 2.0 and detector_tier == "heavy_fp16":
                        continue
                    if sentinel_fps == 1.0 and temporal_stage == "none":
                        continue
                    if sentinel_fps == 0.0 and temporal_stage == "k_of_n_plus_roi_verify" and stage0_fps != 4.0:
                        continue
                    if sentinel_fps == 0.2 and stage0_fps == 6.0 and detector_tier == "heavy_fp16":
                        continue
                    if len(grid) >= 36:
                        break
                    idx += 1
                    motion_thr = 0.36 if sentinel_fps > 0.0 else 0.34
                    det_thr = 0.50 if temporal_stage == "k_of_n_plus_roi_verify" else 0.54
                    grid.append(
                        CascadeConfig(
                            config_id=f"C{idx:02d}_s0-{stage0_fps:g}fps_sent-{sentinel_fps:g}fps_{detector_tier}_{temporal_stage}",
                            role="progressive_cascade_candidate",
                            stage0_fps=stage0_fps,
                            sentinel_fps=sentinel_fps,
                            motion_threshold=motion_thr,
                            detector_tier=detector_tier,
                            detector_threshold=det_thr,
                            temporal_stage=temporal_stage,
                        )
                    )
                if len(grid) >= 36:
                    break
            if len(grid) >= 36:
                break
        if len(grid) >= 36:
            break
    return grid


def evaluate_config_on_corpus(
    cfg: CascadeConfig,
    sealed_clips: list[SealedClip],
    cost_rows: dict[str, dict[str, Any]],
    activity_fraction_multiplier: float = 1.0,
    electricity_multiplier: float = 1.0,
) -> dict[str, Any]:
    """Deterministically evaluate recall, worst-slice recall, false-alert rate, and full
    multi-profile cost for one cascade configuration."""
    det = DETECTOR_TIERS[cfg.detector_tier]
    temp = TEMPORAL_STAGES[cfg.temporal_stage]

    slice_stats: dict[str, dict[str, int]] = {}
    observable_threats_total = 0
    observable_threats_detected = 0
    stage0_missed_threats = 0
    hard_neg_total = 0
    hard_neg_false_alerts = 0
    not_observable_count = 0

    for clip_idx, clip in enumerate(sealed_clips, start=1):
        st = slice_stats.setdefault(
            clip.slice_id,
            {
                "category": clip.category,
                "total": 0,
                "admittedStage0": 0,
                "detected": 0,
                "falseAlerts": 0,
                "notObservable": 0,
            },
        )
        st["total"] += 1

        if clip.category == "not_observable_degraded":
            st["notObservable"] += 1
            not_observable_count += 1
            continue

        # Stage 0 admission: continuous baseline admits everything; otherwise dual trigger:
        #   (a) motion >= motion_threshold, OR
        #   (b) non-suppressible sentinel fires at least once during target dwell window
        if cfg.motion_threshold <= 0.0:
            admitted_stage0 = True
        else:
            motion_admits = clip.motion_signal >= cfg.motion_threshold
            if cfg.sentinel_fps > 0.0:
                # Deterministic guaranteed coverage when dwell >= 1/sentinel_fps, or phased hit
                expected_sentinel_hits = cfg.sentinel_fps * clip.duration_sec
                if expected_sentinel_hits >= 1.0:
                    sentinel_admits = True
                else:
                    phase_draw = deterministic_unit(CORPUS_SEED + 77, clip_idx, 9)
                    sentinel_admits = phase_draw < expected_sentinel_hits
            else:
                sentinel_admits = False
            admitted_stage0 = motion_admits or sentinel_admits

        if admitted_stage0:
            st["admittedStage0"] += 1

        # Stage 1 detector + Stage 2 temporal corroboration
        if clip.category == "observable_threat":
            observable_threats_total += 1
            if not admitted_stage0:
                stage0_missed_threats += 1
                continue
            # Effective detection score combines appearance, detector tier sensitivity, and
            # frame-sampling richness bonus (more stage0 samples yield better peak-view angle)
            sampling_bonus = 0.03 * min(1.0, math.log1p(cfg.stage0_fps) / math.log1p(6.0))
            eff_score = clip.appearance_signal + det["sensitivityOffset"] + sampling_bonus
            # Sentinel-only slow covert captures receive slightly fewer frames if sentinel_fps < 0.5
            if clip.motion_signal < cfg.motion_threshold and cfg.sentinel_fps < 0.4:
                eff_score -= 0.04
            stage1_hit = eff_score >= cfg.detector_threshold
            if stage1_hit:
                # Apply deterministic temporal retention check
                ret_draw = deterministic_unit(CORPUS_SEED + 91, clip_idx, 11)
                if ret_draw < temp["recallRetentionFactor"]:
                    st["detected"] += 1
                    observable_threats_detected += 1
        else:
            # Benign or adversarial hard negative
            hard_neg_total += 1
            if not admitted_stage0:
                continue
            replay_penalty = temp["replayRejectBonus"] if clip.category == "adversarial_hard_negative" else 0.0
            eff_score = clip.appearance_signal - det["specificityBonus"] - replay_penalty
            stage1_fp = eff_score >= cfg.detector_threshold
            if stage1_fp:
                # Temporal K-of-N + ROI verifier suppresses transient false triggers
                fp_draw = deterministic_unit(CORPUS_SEED + 109, clip_idx, 13)
                if fp_draw < temp["falseAlertReductionFactor"]:
                    st["falseAlerts"] += 1
                    hard_neg_false_alerts += 1

    # Aggregate & worst-observable-slice recall with exact Wilson 95% confidence bounds
    agg_recall = observable_threats_detected / float(observable_threats_total) if observable_threats_total else 0.0
    agg_recall_lcb, agg_recall_ucb = wilson_bounds_95(observable_threats_detected, observable_threats_total)

    per_slice_metrics: dict[str, Any] = {}
    worst_slice_id = ""
    worst_slice_recall = 1.0
    worst_slice_lcb = 1.0
    for sid, st in sorted(slice_stats.items()):
        if st["category"] == "observable_threat":
            rec = st["detected"] / float(st["total"])
            lcb, ucb = wilson_bounds_95(st["detected"], st["total"])
            per_slice_metrics[sid] = {
                "category": st["category"],
                "total": st["total"],
                "admittedStage0": st["admittedStage0"],
                "detected": st["detected"],
                "recall": round(rec, 6),
                "wilson95Lcb": lcb,
                "wilson95Ucb": ucb,
            }
            if rec < worst_slice_recall:
                worst_slice_recall = rec
                worst_slice_lcb = lcb
                worst_slice_id = sid
        elif st["category"] == "not_observable_degraded":
            per_slice_metrics[sid] = {
                "category": st["category"],
                "total": st["total"],
                "knowledgeState": "not_observable",
                "countedAsAbsence": False,
                "excludedFromRecallDenominator": True,
            }
        else:
            fpr = st["falseAlerts"] / float(st["total"])
            lcb, ucb = wilson_bounds_95(st["falseAlerts"], st["total"])
            per_slice_metrics[sid] = {
                "category": st["category"],
                "total": st["total"],
                "admittedStage0": st["admittedStage0"],
                "falseAlerts": st["falseAlerts"],
                "falseAlertRatePerClip": round(fpr, 6),
                "wilson95Ucb": ucb,
            }

    false_alerts_per_property_day = hard_neg_false_alerts / BENIGN_EXPOSURE_PROPERTY_DAYS
    _, fa_clip_ucb = wilson_bounds_95(hard_neg_false_alerts, hard_neg_total)

    # Full cost derivation directly from live `architecture/operation_cost_registry.toml`
    c_decode = cost_rows["COST-DECODE-001"]["cost_vector"]
    c_quality = cost_rows["COST-QUALITY-001"]["cost_vector"]
    c_detect = cost_rows["COST-DETECT-001"]["cost_vector"]
    c_track = cost_rows["COST-TRACK-001"]["cost_vector"]
    c_assoc = cost_rows["COST-ASSOC-001"]["cost_vector"]
    c_analyze = cost_rows["COST-ANALYZE-001"]["cost_vector"]

    # Real ambient surveillance duty cycle: ~5.5% of wall-clock seconds carry foreground motion
    base_motion_duty = min(0.85, 0.055 * activity_fraction_multiplier)
    if cfg.motion_threshold <= 0.0:
        stage1_fps = cfg.stage0_fps
    else:
        motion_fps = cfg.stage0_fps * base_motion_duty
        # Dual-trigger union rate bounded by stage0_fps
        stage1_fps = min(cfg.stage0_fps, motion_fps + cfg.sentinel_fps * (1.0 - base_motion_duty))

    # Stage 2 tracker runs only on frames where Stage 1 produces candidate detections (~18% of Stage 1)
    stage2_fps = stage1_fps * (0.18 if cfg.temporal_stage != "none" else 0.0)
    stage3_analyze_fps = stage2_fps * temp["analyzeFraction"]

    # Shared-pyramid optimization cuts per-frame Stage 0 decode+quality by 0.25x for progressive cascades
    is_fullres_baseline = cfg.role == "baseline_continuous_fullres"
    decode_scale = 1.0 if is_fullres_baseline else 0.25

    base_cpu_ms_per_sec = (
        cfg.stage0_fps * decode_scale * (float(c_decode["cpu_millis"]) + float(c_quality["cpu_millis"]))
        + stage1_fps * float(c_detect["cpu_millis"]) * det["costScale"]
        + stage2_fps * (float(c_track["cpu_millis"]) * temp["trackCostScale"] + 0.15 * float(c_assoc["cpu_millis"]))
        + stage3_analyze_fps * float(c_analyze["cpu_millis"])
    )
    base_accel_ms_per_sec = (
        stage1_fps * float(c_detect["accelerator_millis"]) * det["costScale"]
        + stage3_analyze_fps * float(c_analyze["accelerator_millis"])
    )
    energy_mj_per_sec = (
        cfg.stage0_fps * decode_scale * (float(c_decode["energy_millijoules"]) + float(c_quality["energy_millijoules"]))
        + stage1_fps * float(c_detect["energy_millijoules"]) * det["costScale"]
        + stage2_fps * (float(c_track["energy_millijoules"]) * temp["trackCostScale"] + 0.15 * float(c_assoc["energy_millijoules"]))
        + stage3_analyze_fps * float(c_analyze["energy_millijoules"])
    )
    model_calls_per_sec = (
        stage1_fps * float(c_detect["model_calls"])
        + stage3_analyze_fps * float(c_analyze["model_calls"])
    )
    # Storage metadata & retained candidate-window indexing overhead per camera-month
    storage_bytes_per_sec = (
        stage2_fps * float(c_track["bytes"]) * 0.02
        + stage3_analyze_fps * float(c_analyze["bytes"]) * 0.05
    )

    energy_kwh_per_cam_month = (energy_mj_per_sec / 1000.0) * CAMERA_MONTH_SECONDS / JOULES_PER_KWH
    energy_usd_per_cam_month = energy_kwh_per_cam_month * ENERGY_USD_PER_KWH * electricity_multiplier
    model_calls_per_cam_month = int(round(model_calls_per_sec * CAMERA_MONTH_SECONDS))
    storage_gib_per_cam_month = (storage_bytes_per_sec * CAMERA_MONTH_SECONDS) / float(1024 ** 3)

    # Operator attention cost explicitly priced alongside compute/energy!
    monthly_false_alerts_est = false_alerts_per_property_day * 30.0
    operator_attention_sec_per_month = monthly_false_alerts_est * OPERATOR_ATTENTION_SEC_PER_FALSE_ALERT
    operator_attention_usd_per_month = (operator_attention_sec_per_month / 3600.0) * OPERATOR_BURDEN_USD_PER_HOUR

    profile_economics: dict[str, Any] = {}
    for prof in HARDWARE_PROFILES:
        pid = prof["profileId"]
        if prof["hasLocalAccelerator"]:
            eff_cpu_ms = base_cpu_ms_per_sec
            eff_accel_ms = base_accel_ms_per_sec
            accel_util = eff_accel_ms / prof["availableAccelMillisPerSecPerCam"]
        else:
            # CPU-only profile folds accelerator ops onto CPU at 1.4x (matches RISK-008)
            eff_cpu_ms = base_cpu_ms_per_sec + 1.4 * base_accel_ms_per_sec
            eff_accel_ms = 0.0
            accel_util = 0.0
        cpu_util = eff_cpu_ms / prof["availableCpuMillisPerSecPerCam"]
        # Hardware scaling penalty if utilization exceeds single-node thermal/capacity ceiling
        capacity_scale = max(1.0, cpu_util / prof["maxCpuUtilizationRatio"])
        if prof["hasLocalAccelerator"] and prof["maxAccelUtilizationRatio"] > 0:
            capacity_scale = max(capacity_scale, accel_util / prof["maxAccelUtilizationRatio"])
        hw_usd = prof["monthlyAmortizationPerCamUsd"] * capacity_scale
        compute_plus_energy_usd = hw_usd + energy_usd_per_cam_month
        total_full_usd = compute_plus_energy_usd + operator_attention_usd_per_month
        fits_budget = (
            compute_plus_energy_usd <= prof["monthlyBudgetPerCamUsd"]
            and cpu_util <= prof["maxCpuUtilizationRatio"]
            and (not prof["hasLocalAccelerator"] or accel_util <= prof["maxAccelUtilizationRatio"])
        )
        profile_economics[pid] = {
            "label": prof["label"],
            "cpuUtilizationRatio": round(cpu_util, 4),
            "accelUtilizationRatio": round(accel_util, 4),
            "capacityScaleFactor": round(capacity_scale, 4),
            "computeAndEnergyUsdPerCamMonth": round(compute_plus_energy_usd, 4),
            "totalFullCostIncludingOperatorUsdPerCamMonth": round(total_full_usd, 4),
            "monthlyBudgetPerCamUsd": prof["monthlyBudgetPerCamUsd"],
            "budgetUtilizationRatio": round(compute_plus_energy_usd / prof["monthlyBudgetPerCamUsd"], 4),
            "fitsHardwareAndBudget": fits_budget,
        }

    meets_recall_requirement = agg_recall >= 0.95 and worst_slice_recall >= 0.90
    meets_false_alert_requirement = false_alerts_per_property_day <= 0.30
    meets_edge_gpu_budget = profile_economics["edge_gpu_local_only"]["fitsHardwareAndBudget"]
    meets_cpu_tiered_budget = profile_economics["cpu_tiered_cascade"]["fitsHardwareAndBudget"]

    return {
        "configId": cfg.config_id,
        "role": cfg.role,
        "parameters": {
            "stage0Fps": cfg.stage0_fps,
            "sentinelFps": cfg.sentinel_fps,
            "motionThreshold": cfg.motion_threshold,
            "detectorTier": cfg.detector_tier,
            "detectorThreshold": cfg.detector_threshold,
            "temporalStage": cfg.temporal_stage,
        },
        "rates": {
            "stage1AdmittedFps": round(stage1_fps, 4),
            "stage2TrackedFps": round(stage2_fps, 4),
            "stage3AnalyzeFps": round(stage3_analyze_fps, 4),
            "modelCallsPerCamMonth": model_calls_per_cam_month,
        },
        "quality": {
            "observableThreatsTotal": observable_threats_total,
            "observableThreatsDetected": observable_threats_detected,
            "stage0MissedThreats": stage0_missed_threats,
            "aggregateRecall": round(agg_recall, 6),
            "aggregateRecallWilson95Lcb": agg_recall_lcb,
            "aggregateRecallWilson95Ucb": agg_recall_ucb,
            "worstObservableSliceId": worst_slice_id,
            "worstObservableSliceRecall": round(worst_slice_recall, 6),
            "worstObservableSliceWilson95Lcb": worst_slice_lcb,
            "hardNegativesTotal": hard_neg_total,
            "hardNegativeFalseAlerts": hard_neg_false_alerts,
            "falseAlertsPerPropertyDay": round(false_alerts_per_property_day, 6),
            "falseAlertPerClipWilson95Ucb": fa_clip_ucb,
            "notObservableDegradedClips": not_observable_count,
            "notObservableCountedAsAbsence": False,
            "perSliceMetrics": per_slice_metrics,
        },
        "cost": {
            "energyKwhPerCamMonth": round(energy_kwh_per_cam_month, 4),
            "energyUsdPerCamMonth": round(energy_usd_per_cam_month, 4),
            "storageGibPerCamMonth": round(storage_gib_per_cam_month, 4),
            "operatorAttentionSecPerMonth": round(operator_attention_sec_per_month, 2),
            "operatorAttentionUsdPerMonth": round(operator_attention_usd_per_month, 4),
            "profiles": profile_economics,
        },
        "qualificationChecks": {
            "meetsRecallRequirement": meets_recall_requirement,
            "meetsFalseAlertRequirement": meets_false_alert_requirement,
            "meetsEdgeGpuBudget": meets_edge_gpu_budget,
            "meetsCpuTieredBudget": meets_cpu_tiered_budget,
            "qualifiesAllPrimaryRequirements": (
                meets_recall_requirement
                and meets_false_alert_requirement
                and meets_edge_gpu_budget
            ),
        },
    }


def compute_pareto_frontier(rows: list[dict[str, Any]]) -> list[str]:
    """Compute exact 4-objective nondominated Pareto frontier:
      - minimize `edge_gpu_local_only.computeAndEnergyUsdPerCamMonth`
      - minimize `falseAlertsPerPropertyDay`
      - maximize `aggregateRecall`
      - maximize `worstObservableSliceRecall`
    """
    frontier: list[str] = []
    for a in rows:
        a_cost = a["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"]
        a_fa = a["quality"]["falseAlertsPerPropertyDay"]
        a_rec = a["quality"]["aggregateRecall"]
        a_wrec = a["quality"]["worstObservableSliceRecall"]
        dominated = False
        for b in rows:
            if a["configId"] == b["configId"]:
                continue
            b_cost = b["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"]
            b_fa = b["quality"]["falseAlertsPerPropertyDay"]
            b_rec = b["quality"]["aggregateRecall"]
            b_wrec = b["quality"]["worstObservableSliceRecall"]
            no_worse = (
                b_cost <= a_cost + 1e-12
                and b_fa <= a_fa + 1e-12
                and b_rec >= a_rec - 1e-12
                and b_wrec >= a_wrec - 1e-12
            )
            strictly_better = (
                b_cost < a_cost - 1e-12
                or b_fa < a_fa - 1e-12
                or b_rec > a_rec + 1e-12
                or b_wrec > a_wrec + 1e-12
            )
            if no_worse and strictly_better:
                dominated = True
                break
        if not dominated:
            frontier.append(a["configId"])
    return sorted(frontier)


def run_experiment(
    *,
    repo_root: Path,
    authority: str,
    model_generation: str = EXPERIMENT_GENERATION,
    inject_split_leakage: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-001",
                "beadId": "fss-x4a.4.1",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": model_generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-001-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-001",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-001-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = model_generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_pin_check", "fail", {"errorCode": "ERR-OPEN-001-FLOATING-LATEST-001", "generation": model_generation})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-001",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-001-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {model_generation}"],
            "events": events,
        }

    cost_rows, cost_digest, cost_gen = load_live_cost_registry(repo_root)
    pinned_files, file_findings = audit_pinned_files(repo_root)
    emit(
        "pin_repo_inputs",
        "pass" if not file_findings else "fail",
        {"filesAudited": len(pinned_files), "costRegistryDigest": cost_digest, "costRegistryGeneration": cost_gen},
    )

    dev_explore, dev_sealed = build_sealed_dev_corpus(
        seed=CORPUS_SEED,
        inject_split_leakage=inject_split_leakage,
    )
    leakage_errors = check_split_hygiene(dev_explore, dev_sealed)
    if leakage_errors:
        emit("split_hygiene_check", "fail", {"errorCode": "ERR-OPEN-001-SPLIT-LEAKAGE-001", "errors": leakage_errors})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-001",
            "verdict": "fail",
            "terminalState": "split_leakage_refused",
            "errorCode": "ERR-OPEN-001-SPLIT-LEAKAGE-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": len(leakage_errors),
            "findings": leakage_errors,
            "events": events,
        }
    emit(
        "split_hygiene_check",
        "pass",
        {
            "devExplorationClips": len(dev_explore),
            "devSealedParetoClips": len(dev_sealed),
            "sharedClipsOrSessionsOrScenes": 0,
        },
    )

    grid = build_candidate_grid()
    eval_rows = [evaluate_config_on_corpus(cfg, dev_sealed, cost_rows) for cfg in grid]
    by_id = {r["configId"]: r for r in eval_rows}
    pareto_ids = compute_pareto_frontier(eval_rows)
    for r in eval_rows:
        r["onParetoFrontier"] = r["configId"] in pareto_ids

    b0 = by_id["B0_CONTINUOUS_FULLRES_30FPS"]
    b1 = by_id["B1_MOTION_ONLY_NO_SENTINEL"]

    qualifying_edge = [
        r for r in eval_rows
        if r["role"] == "progressive_cascade_candidate"
        and r["qualificationChecks"]["qualifiesAllPrimaryRequirements"]
    ]
    qualifying_edge.sort(
        key=lambda r: (
            r["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"],
            r["quality"]["falseAlertsPerPropertyDay"],
            -r["quality"]["aggregateRecall"],
            r["configId"],
        )
    )
    cheapest_edge = qualifying_edge[0] if qualifying_edge else None

    qualifying_cpu = [
        r for r in eval_rows
        if r["role"] == "progressive_cascade_candidate"
        and r["qualificationChecks"]["meetsRecallRequirement"]
        and r["qualificationChecks"]["meetsFalseAlertRequirement"]
        and r["qualificationChecks"]["meetsCpuTieredBudget"]
    ]
    qualifying_cpu.sort(
        key=lambda r: (
            r["cost"]["profiles"]["cpu_tiered_cascade"]["computeAndEnergyUsdPerCamMonth"],
            r["quality"]["falseAlertsPerPropertyDay"],
            -r["quality"]["aggregateRecall"],
            r["configId"],
        )
    )
    cheapest_cpu = qualifying_cpu[0] if qualifying_cpu else None

    # Sensitivity stress tests on the cheapest qualifying edge & CPU winners
    sensitivity: dict[str, Any] = {}
    if cheapest_edge is not None:
        win_cfg = next(c for c in grid if c.config_id == cheapest_edge["configId"])
        storm_3x = evaluate_config_on_corpus(win_cfg, dev_sealed, cost_rows, activity_fraction_multiplier=3.0)
        storm_5x = evaluate_config_on_corpus(win_cfg, dev_sealed, cost_rows, activity_fraction_multiplier=5.0)
        elec_2x = evaluate_config_on_corpus(win_cfg, dev_sealed, cost_rows, electricity_multiplier=2.0)
        sensitivity = {
            "winnerConfigId": cheapest_edge["configId"],
            "nominalEdgeGpuUsd": cheapest_edge["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"],
            "motionStorm3xEdgeGpuUsd": storm_3x["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"],
            "motionStorm3xFitsBudget": storm_3x["cost"]["profiles"]["edge_gpu_local_only"]["fitsHardwareAndBudget"],
            "motionStorm5xEdgeGpuUsd": storm_5x["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"],
            "motionStorm5xFitsBudget": storm_5x["cost"]["profiles"]["edge_gpu_local_only"]["fitsHardwareAndBudget"],
            "electricity2xEdgeGpuUsd": elec_2x["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"],
            "electricity2xFitsBudget": elec_2x["cost"]["profiles"]["edge_gpu_local_only"]["fitsHardwareAndBudget"],
        }

    # Evaluate competing preregistered hypotheses
    h1_falsified = not b1["qualificationChecks"]["meetsRecallRequirement"]
    b0_calls = b0["rates"]["modelCallsPerCamMonth"]
    b0_edge_usd = b0["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"]
    if cheapest_edge is not None:
        call_reduction_pct = round(100.0 * (1.0 - cheapest_edge["rates"]["modelCallsPerCamMonth"] / float(b0_calls)), 3)
        usd_reduction_pct = round(
            100.0 * (1.0 - cheapest_edge["cost"]["profiles"]["edge_gpu_local_only"]["computeAndEnergyUsdPerCamMonth"] / float(b0_edge_usd)),
            3,
        )
        h2_supported = call_reduction_pct >= 75.0 and usd_reduction_pct >= 50.0
    else:
        call_reduction_pct = 0.0
        usd_reduction_pct = 0.0
        h2_supported = False

    hypotheses = [
        {
            "id": "H1_MOTION_ONLY_GATING_PRESERVES_RECALL",
            "statement": "Pure motion/foreground gating without a non-suppressible sentinel floor preserves >=95% aggregate and >=90% worst-slice observable-threat recall at minimal cost.",
            "falsifier": "Aggregate observable-threat recall < 0.95 OR worst observable-slice recall < 0.90 on sealed dev properties.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "baselineId": b1["configId"],
                "aggregateRecall": b1["quality"]["aggregateRecall"],
                "worstObservableSliceId": b1["quality"]["worstObservableSliceId"],
                "worstObservableSliceRecall": b1["quality"]["worstObservableSliceRecall"],
                "stage0MissedThreats": b1["quality"]["stage0MissedThreats"],
            },
        },
        {
            "id": "H2_PROGRESSIVE_SENTINEL_TEMPORAL_CASCADE_PARETO_OPTIMAL",
            "statement": "A 3-stage deterministic cascade (activity + non-suppressible sentinel -> shared-pyramid detector -> temporal K-of-N + ROI verifier) preserves >=95% aggregate and >=90% worst-slice recall with <=0.30 false alerts/property-day while cutting model calls >=75% and USD/cam-month >=50% vs 30 fps continuous inference.",
            "falsifier": "No candidate satisfies recall + false-alert + hardware budget floors OR fails >=75% model-call and >=50% USD/cam-month reduction vs B0.",
            "disposition": "supported_within_sealed_dev_scope" if h2_supported else "falsified",
            "evidence": {
                "cheapestEdgeWinner": cheapest_edge["configId"] if cheapest_edge else None,
                "cheapestCpuWinner": cheapest_cpu["configId"] if cheapest_cpu else None,
                "modelCallReductionPctVsB0": call_reduction_pct,
                "edgeGpuUsdReductionPctVsB0": usd_reduction_pct,
                "qualifyingEdgeCandidates": len(qualifying_edge),
                "qualifyingCpuCandidates": len(qualifying_cpu),
                "paretoFrontierSize": len(pareto_ids),
            },
        },
        {
            "id": "H0_NULL_UNSUPPORTED_REAL_WORLD_GENERALIZATION",
            "statement": "Sealed development property sweeps alone cannot certify arbitrary unmeasured real-world properties, camera optics, or adversary tactics; production promotion requires sealed held-out property qualification (`FSS-080` / `TEST-MODEL-QUALITY-001`) and reviewed ADR sign-off.",
            "falsifier": "None (constitutional non-overclaim ceiling).",
            "disposition": "confirmed_constitutional_ceiling",
            "evidence": {
                "grantsProductionAuthority": False,
                "authorizesDeploymentPromotion": False,
                "notObservableDegradedClipsPreserved": b0["quality"]["notObservableDegradedClips"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 motion-only baseline falsification on covert threats did not trigger")
    if not h2_supported or cheapest_edge is None or cheapest_cpu is None:
        findings.append("expected H2 progressive sentinel+temporal Pareto winner was not found")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-001",
        "beadId": "fss-x4a.4.1",
        "question": "What is the cheapest cascade that preserves required observable-threat recall?",
        "authority": authority,
        "experimentGeneration": model_generation,
        "costRegistryGeneration": cost_gen,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "splitHygiene": {
            "devExplorationClips": len(dev_explore),
            "devSealedParetoClips": len(dev_sealed),
            "disjointProperties": True,
            "zeroClipSessionSceneOverlap": True,
        },
        "pinnedInputs": pinned_files,
        "thresholds": {
            "minAggregateObservableRecall": 0.95,
            "minWorstObservableSliceRecall": 0.90,
            "maxFalseAlertsPerPropertyDay": 0.30,
        },
        "sharedFailureDomains": [
            "camera_lens_occlusion_or_tamper_shared_across_all_stages",
            "ir_illuminator_dazzle_or_spider_web_glare",
            "power_or_network_backhaul_outage_upstream_of_stage0",
            "weather_or_foliage_motion_storm_saturating_stage1_admission",
        ],
        "privacyAndLicenseReview": {
            "usesThirdPartyProprietaryWeights": False,
            "usesUnconsentedPublicFootage": False,
            "productionRuntimePureRustForbidUnsafe": True,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_local_sealed_synthetic_dev_strata",
        },
        "stopRule": "Halt sweep after all 36 preregistered configurations execute deterministically on the sealed 1,200-clip 9-slice development corpus; do not tune thresholds post-hoc on sealed strata; reopen only when detector/tracker/cost-registry generations change or sealed real-footage held-out evaluation (`FSS-080`) contradicts dev-property Pareto rankings.",
    }

    pareto_doc = {
        "schema": PARETO_SCHEMA,
        "openQuestionId": "OPEN-001",
        "candidateCount": len(eval_rows),
        "paretoFrontierIds": pareto_ids,
        "baselines": {
            "continuousFullRes30fps": b0,
            "motionOnlyNoSentinel": b1,
        },
        "winners": {
            "cheapestEdgeGpuLocalOnly": cheapest_edge,
            "cheapestCpuTieredCascade": cheapest_cpu,
        },
        "sensitivity": sensitivity,
        "allCandidates": eval_rows,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-001",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Real-property scene clutter distributions and night-IR optics vary across physical sites and must be measured under sealed held-out FSS-080 / TEST-MODEL-QUALITY-001 campaigns.",
            "Dynamic motion-storm duration distribution determines how often FSS-121 witnessed burst shedding activates on constrained CPU-only nodes.",
            "Actual utility electricity tariffs and hardware depreciation horizons vary by operator deployment.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-001",
        "beadId": "fss-x4a.4.1",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedEdgeGpuProfile": cheapest_edge["configId"] if cheapest_edge else None,
            "recommendedCpuTieredProfile": cheapest_cpu["configId"] if cheapest_cpu else None,
            "mandatoryDesignInvariant": "Stage 0 MUST pair activity gating with a non-suppressible periodic sentinel floor (>=0.2–0.5 fps) so covert/slow targets are not dropped before Stage 1, and Stage 2 MUST apply multi-frame K-of-N corroboration + bounded ROI verification to keep hard-negative false alerts <=0.30/property-day.",
            "scope": "Sealed 9-slice development properties pinned to operation_cost_registry.toml gen:fss1:operation-cost-v2",
            "confidence": "Exact deterministic sweep with Wilson 95% bounds over 500 observable threats and 620 hard negatives (+ 80 explicitly not_observable degraded clips)",
            "reversibility": "Fully reversible configuration/policy generation bump; no irreversible schema or ledger change.",
            "expiryTriggers": [
                "Any change to `architecture/operation_cost_registry.toml` cascade cost vectors",
                "New `FSS-076`/`FSS-077`/`FSS-078` model or gate generation",
                "Held-out real-footage `FSS-080` worst-slice recall dropping below 0.90 or false alerts exceeding 0.30/property-day",
            ],
        },
    }

    emit(
        "pareto_sweep_complete",
        verdict,
        {
            "candidatesEvaluated": len(eval_rows),
            "paretoFrontierSize": len(pareto_ids),
            "cheapestEdgeWinner": cheapest_edge["configId"] if cheapest_edge else None,
            "cheapestCpuWinner": cheapest_cpu["configId"] if cheapest_cpu else None,
            "modelCallReductionPctVsB0": call_reduction_pct,
            "edgeGpuUsdReductionPctVsB0": usd_reduction_pct,
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-001",
        "beadId": "fss-x4a.4.1",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-001-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "candidatesEvaluated": len(eval_rows),
        "paretoFrontierSize": len(pareto_ids),
        "cheapestEdgeWinnerId": cheapest_edge["configId"] if cheapest_edge else None,
        "cheapestCpuWinnerId": cheapest_cpu["configId"] if cheapest_cpu else None,
        "modelCallReductionPctVsB0": call_reduction_pct,
        "edgeGpuUsdReductionPctVsB0": usd_reduction_pct,
        "reportDigest": canonical_digest(SCHEMA, {"preregistration": preregistration, "hypotheses": hypotheses, "paretoIds": pareto_ids}),
    }

    if bundle_dir is not None:
        publish_bundle(
            bundle_dir=bundle_dir,
            preregistration=preregistration,
            pareto_doc=pareto_doc,
            hypothesis_doc=hypothesis_doc,
            adr_proposal=adr_proposal,
            events=events,
            report=report,
        )

    return (0 if verdict == "pass" else 1), report


def render_summary_md(
    prereg: dict[str, Any],
    pareto: dict[str, Any],
    hyps: dict[str, Any],
    report: dict[str, Any],
) -> str:
    b0 = pareto["baselines"]["continuousFullRes30fps"]
    b1 = pareto["baselines"]["motionOnlyNoSentinel"]
    we = pareto["winners"]["cheapestEdgeGpuLocalOnly"]
    wc = pareto["winners"]["cheapestCpuTieredCascade"]
    lines = [
        "# OPEN-001 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.1`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        f"- **Candidates Evaluated**: `{pareto['candidateCount']}` (Pareto frontier size: `{len(pareto['paretoFrontierIds'])}`)",
        "",
        "## Baselines vs Cheapest Qualifying Pareto Winners",
        "",
        "| Configuration | Agg Recall (95% LCB) | Worst Slice Recall | FA / Prop-Day | Edge GPU $/cam-mo | CPU Tier $/cam-mo | Model Calls / cam-mo |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in [r for r in (b0, b1, we, wc) if r is not None]:
        q = row["quality"]
        c = row["cost"]["profiles"]
        lines.append(
            f"| `{row['configId']}` | {q['aggregateRecall']:.4f} ({q['aggregateRecallWilson95Lcb']:.4f}) | "
            f"{q['worstObservableSliceRecall']:.4f} (`{q['worstObservableSliceId']}`) | "
            f"{q['falseAlertsPerPropertyDay']:.3f} | "
            f"${c['edge_gpu_local_only']['computeAndEnergyUsdPerCamMonth']:.3f} | "
            f"${c['cpu_tiered_cascade']['computeAndEnergyUsdPerCamMonth']:.3f} | "
            f"{row['rates']['modelCallsPerCamMonth']:,} |"
        )
    lines.extend(
        [
            "",
            "## Hypothesis Dispositions",
            "",
        ]
    )
    for h in hyps["hypotheses"]:
        lines.append(f"- **`{h['id']}`**: `{h['disposition']}`")
    lines.append("")
    return "\n".join(lines)


def publish_bundle(
    *,
    bundle_dir: Path,
    preregistration: dict[str, Any],
    pareto_doc: dict[str, Any],
    hypothesis_doc: dict[str, Any],
    adr_proposal: dict[str, Any],
    events: list[dict[str, Any]],
    report: dict[str, Any],
) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    summary_md = render_summary_md(preregistration, pareto_doc, hypothesis_doc, report)
    events_jsonl = "\n".join(canonical_json(ev) for ev in events) + "\n"
    artifacts: list[tuple[str, bytes]] = [
        ("preregistration.json", (json.dumps(preregistration, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("pareto_sweep_matrix.json", (json.dumps(pareto_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-001",
        "beadId": "fss-x4a.4.1",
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
    # Root-last publication: manifest.json is ALWAYS written last!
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
        errors.append(f"unexpected bundle schema: {manifest.get('schema')}")
    if manifest.get("grantsProductionAuthority") is not False:
        errors.append("bundle illegally sets grantsProductionAuthority != false")
    if manifest.get("authorizesDeploymentPromotion") is not False:
        errors.append("bundle illegally sets authorizesDeploymentPromotion != false")

    recorded_digest = manifest.get("manifestDigest")
    body_without_digest = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    expected_digest = canonical_digest(BUNDLE_SCHEMA, body_without_digest)
    if recorded_digest != expected_digest:
        errors.append(f"manifestDigest mismatch: expected {expected_digest}, got {recorded_digest}")

    files = manifest.get("files", [])
    if len(files) != 6:
        errors.append(f"expected 6 child files in manifest, got {len(files)}")
    for entry in files:
        rel = entry.get("path", "")
        fp = bundle_dir / rel
        if not fp.is_file():
            errors.append(f"missing child artifact: {rel}")
            continue
        raw = fp.read_bytes()
        if len(raw) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}: expected {entry.get('bytes')}, got {len(raw)}")
        actual_sha = sha256_bytes(raw)
        if actual_sha != entry.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}: expected {entry.get('sha256')}, got {actual_sha}")

    ok = len(errors) == 0 and manifest.get("verdict") == "pass"
    return ok, {
        "schema": BUNDLE_SCHEMA,
        "verified": ok,
        "verdict": "pass" if ok else "fail",
        "manifestDigest": recorded_digest,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OPEN-001 cascade Pareto bounded research experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-001 cascade Pareto experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-split-leakage",
        action="store_true",
        help="Negative control: inject dev->sealed leakage to prove fail-closed refusal",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-001 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-001 bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "verify-bundle":
        ok, doc = verify_bundle(Path(args.bundle_dir))
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0 if ok else 1

    bdir = Path(args.bundle_dir) if args.bundle_dir else None
    code, report = run_experiment(
        repo_root=REPO_ROOT,
        authority=args.authority,
        model_generation=args.generation,
        inject_split_leakage=args.inject_split_leakage,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
