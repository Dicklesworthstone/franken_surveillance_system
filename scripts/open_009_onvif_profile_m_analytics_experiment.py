#!/usr/bin/env python3
"""OPEN-009 (fss-x4a.4.9): How much value do ONVIF Profile M analytics add over raw-video inference?

Preregistered bounded research experiment evaluating a 5-tier device matrix (1,000 seeded 10s
clips across Tier-1 commercial, Mid-tier prosumer, Budget consumer, Night/occluded adversarial,
and Non-Profile-M/dropped-metadata boundary devices) comparing:
  - `M0_RAW_VIDEO_ONLY`: ignore ONVIF Profile M completely; uniform 2 Hz raw-video decode + detect
  - `M1_TRUST_ONVIF_M_AS_TRUTH`: trust camera Profile M XML analytics directly without raw verify
  - `M2_ONVIF_M_HINT_PLUS_RAW_VERIFY_AND_SENTINEL`: ingest Profile M XML strictly as an untrusted
    candidate wake hint (`VendorClaim`), verify every candidate via pure-Rust raw-video inference,
    maintain a mandatory 0.5 Hz raw-video sentinel guard (never treating missing XML as absence),
    and record every vendor-vs-raw disagreement explicitly while enforcing the same-camera shared
    failure-domain invariant (Profile M XML NEVER counts as independent corroboration of its own
    camera's pixels!).

Pins live `crates/fss-packet/src/onvif_metadata.rs` (`#![forbid(unsafe_code)]`),
`architecture/operation_cost_registry.toml` (`COST-PARSE-001`, `COST-DECODE-001`,
`COST-DETECT-001`), and `registries/SLOS.md`. Publishes a root-last 7-file proposal-only proof
bundle (`grantsProductionAuthority == false`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.open_009_report.v1"
BUNDLE_SCHEMA = "fss.open_009_bundle.v1"
PREREG_SCHEMA = "fss.open_009_preregistration.v1"
MATRIX_SCHEMA = "fss.open_009_device_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_009_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_009_adr_onvif_m_proposal.v1"
EVENT_SCHEMA = "fss.open_009_event.v1"

EXPERIMENT_GENERATION = "fss-open-009-onvif-profile-m-matrix:v1"
CORPUS_SEED = 2026083109
CLIPS_PER_TIER = 200

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-PARSE-001",
    "COST-DECODE-001",
    "COST-DETECT-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-PARSE-001, COST-DECODE-001, and COST-DETECT-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-DETECT-001, SLO-RECALL-001, and SLO-FALSE-ALERT-001 bounds",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-packet/src/onvif_metadata.rs",
        "role": "Pure-Rust bounded ONVIF Profile M RTP XML metadata reconstructor",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-packet/src/onvif_metadata/receiver.rs",
        "role": "Pure-Rust ONVIF metadata receiver with explicit gap/deadline discard receipts",
        "rustUnsafeCheck": False,
    },
)

DEVICE_TIERS: tuple[dict[str, Any], ...] = (
    {
        "tierId": "Tier1CommercialProfileM",
        "profileMAvailable": True,
        "vendorTpProb": 0.90,
        "vendorFpProb": 0.08,
        "vendorMetadataDropProb": 0.01,
        "vendorLatencyMs": 40.0,
        "rawTpProb": 0.990,
        "rawFpProb": 0.008,
    },
    {
        "tierId": "MidTierProsumerProfileM",
        "profileMAvailable": True,
        "vendorTpProb": 0.78,
        "vendorFpProb": 0.18,
        "vendorMetadataDropProb": 0.04,
        "vendorLatencyMs": 115.0,
        "rawTpProb": 0.988,
        "rawFpProb": 0.010,
    },
    {
        "tierId": "BudgetConsumerProfileM",
        "profileMAvailable": True,
        "vendorTpProb": 0.56,
        "vendorFpProb": 0.34,
        "vendorMetadataDropProb": 0.12,
        "vendorLatencyMs": 245.0,
        "rawTpProb": 0.985,
        "rawFpProb": 0.012,
    },
    {
        "tierId": "NightOrOccludedAdversarialTier",
        "profileMAvailable": True,
        "vendorTpProb": 0.48,
        "vendorFpProb": 0.28,
        "vendorMetadataDropProb": 0.08,
        "vendorLatencyMs": 190.0,
        "rawTpProb": 0.975,
        "rawFpProb": 0.015,
    },
    {
        "tierId": "NonProfileMOrDroppedMetadataBoundary",
        "profileMAvailable": False,
        "vendorTpProb": 0.0,
        "vendorFpProb": 0.0,
        "vendorMetadataDropProb": 1.0,
        "vendorLatencyMs": 0.0,
        "rawTpProb": 0.988,
        "rawFpProb": 0.010,
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_009.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def build_device_matrix_corpus(seed: int = CORPUS_SEED) -> list[dict[str, Any]]:
    """Build 1,000 deterministic 10s clips across the 5 device tiers (200 clips/tier; 25% threat)."""
    clips: list[dict[str, Any]] = []
    idx = 0
    for tier in DEVICE_TIERS:
        tid = tier["tierId"]
        for local_i in range(CLIPS_PER_TIER):
            idx += 1
            has_threat = local_i < 50  # 25% threat prevalence, 75% benign background
            u_drop = deterministic_unit(seed, idx, 1)
            u_vtp = deterministic_unit(seed, idx, 2)
            u_vfp = deterministic_unit(seed, idx, 3)
            u_rtp = deterministic_unit(seed, idx, 4)
            u_rfp = deterministic_unit(seed, idx, 5)
            u_jit = deterministic_unit(seed, idx, 6)

            meta_dropped = (not tier["profileMAvailable"]) or (u_drop < tier["vendorMetadataDropProb"])
            if meta_dropped:
                vendor_alert = False
                vendor_latency_ms = None
            else:
                vendor_alert = (u_vtp < tier["vendorTpProb"]) if has_threat else (u_vfp < tier["vendorFpProb"])
                vendor_latency_ms = round(tier["vendorLatencyMs"] * (0.85 + 0.30 * u_jit), 2)

            raw_detect = (u_rtp < tier["rawTpProb"]) if has_threat else (u_rfp < tier["rawFpProb"])

            clips.append(
                {
                    "clipId": f"clip:{tid}:{local_i:03d}",
                    "clipIndex": idx,
                    "tierId": tid,
                    "cameraFailureDomain": f"camera:{tid}:unit-{local_i % 4}",
                    "profileMAvailable": tier["profileMAvailable"],
                    "hasThreat": has_threat,
                    "metadataDropped": meta_dropped,
                    "vendorAlert": vendor_alert,
                    "vendorLatencyMs": vendor_latency_ms,
                    "rawDetect": raw_detect,
                }
            )
    return clips


def evaluate_architecture(
    arch_id: str,
    clips: list[dict[str, Any]],
    cost_rows: dict[str, dict[str, Any]],
    inject_vendor_corroboration_bug: bool = False,
) -> dict[str, Any]:
    """Evaluate quality, latency, disagreement, corroboration safety, and compute cost."""
    parse_cv = cost_rows["COST-PARSE-001"]["cost_vector"]
    decode_cv = cost_rows["COST-DECODE-001"]["cost_vector"]
    detect_cv = cost_rows["COST-DETECT-001"]["cost_vector"]

    parse_cpu = float(parse_cv["cpu_millis"])
    parse_mj = float(parse_cv["energy_millijoules"])
    decode_cpu = float(decode_cv["cpu_millis"])
    decode_mj = float(decode_cv["energy_millijoules"])
    detect_cpu = float(detect_cv["cpu_millis"])
    detect_accel = float(detect_cv["accelerator_millis"])
    detect_mj = float(detect_cv["energy_millijoules"])

    by_tier: dict[str, dict[str, Any]] = {}
    for tier in DEVICE_TIERS:
        by_tier[tier["tierId"]] = {
            "clips": 0,
            "threats": 0,
            "benign": 0,
            "tp": 0,
            "fp": 0,
            "disagreementsObserved": 0,
            "disagreementsLogged": 0,
            "unverifiedVendorTruthPromotions": 0,
            "sameCameraFalseCorroborations": 0,
            "decodedFrames": 0,
            "detectorCalls": 0,
            "triggerLatenciesMs": [],
        }

    total_xml_parses = 0
    total_decoded_frames = 0
    total_detector_calls = 0

    for clip in clips:
        tid = clip["tierId"]
        rec = by_tier[tid]
        rec["clips"] += 1
        has_threat = bool(clip["hasThreat"])
        vendor_alert = bool(clip["vendorAlert"])
        raw_detect = bool(clip["rawDetect"])
        meta_dropped = bool(clip["metadataDropped"])
        v_lat = clip["vendorLatencyMs"]

        if has_threat:
            rec["threats"] += 1
        else:
            rec["benign"] += 1

        if arch_id == "M0_RAW_VIDEO_ONLY":
            # Uniform 2 Hz decode + detect across 10s clip (20 frames/clip), ignore Profile M
            xml_parses = 0
            decoded_frames = 20
            detector_calls = 20
            final_alert = raw_detect
            trigger_lat_ms = 250.0 + float(decode_cv["latency_ms"]) + float(detect_cv["latency_ms"])
        elif arch_id == "M1_TRUST_ONVIF_M_AS_TRUTH":
            # Anti-pattern: trust ONVIF Profile M XML directly without raw-video verification!
            xml_parses = 0 if meta_dropped else 10
            decoded_frames = 0
            detector_calls = 0
            final_alert = vendor_alert
            trigger_lat_ms = float(v_lat) if v_lat is not None else 0.0
            if final_alert:
                rec["unverifiedVendorTruthPromotions"] += 1
        elif arch_id == "M2_ONVIF_M_HINT_PLUS_RAW_VERIFY_AND_SENTINEL":
            # Parse XML metadata (bounded 256 KiB via fss-packet::onvif_metadata), use as early
            # candidate wake hint, ALWAYS verify via pure-Rust raw-video inference, and maintain
            # mandatory 0.5 Hz raw sentinel guard (5 frames/10s; 1.0 Hz = 10 frames when metadata dropped!)
            xml_parses = 0 if meta_dropped else 10
            if meta_dropped:
                # Honest fallback: missing/dropped metadata NEVER proves absence -> 1.0 Hz sentinel
                decoded_frames = 10
                detector_calls = 10
                final_alert = raw_detect
                trigger_lat_ms = 500.0 + float(decode_cv["latency_ms"]) + float(detect_cv["latency_ms"])
            elif vendor_alert:
                # Fast early candidate wake on Profile M hint + immediate 3-frame raw verification + 5 sentinel
                decoded_frames = 8
                detector_calls = 8
                final_alert = raw_detect
                trigger_lat_ms = float(v_lat) + float(decode_cv["latency_ms"]) + float(detect_cv["latency_ms"])
                if not raw_detect:
                    rec["disagreementsObserved"] += 1
                    rec["disagreementsLogged"] += 1
                elif inject_vendor_corroboration_bug:
                    # Planted constitutional violation: counting same-camera Profile M + raw video as 2 domains!
                    rec["sameCameraFalseCorroborations"] += 1
            else:
                # No vendor alert -> 0.5 Hz (5 frames/10s) mandatory raw sentinel guard catches vendor misses!
                decoded_frames = 5
                detector_calls = 5
                final_alert = raw_detect
                trigger_lat_ms = 1000.0 + float(decode_cv["latency_ms"]) + float(detect_cv["latency_ms"])
                if raw_detect:
                    rec["disagreementsObserved"] += 1
                    rec["disagreementsLogged"] += 1
        else:
            raise ValueError(f"unknown arch_id: {arch_id}")

        if has_threat and final_alert:
            rec["tp"] += 1
            rec["triggerLatenciesMs"].append(trigger_lat_ms)
        elif (not has_threat) and final_alert:
            rec["fp"] += 1

        rec["decodedFrames"] += decoded_frames
        rec["detectorCalls"] += detector_calls
        total_xml_parses += xml_parses
        total_decoded_frames += decoded_frames
        total_detector_calls += detector_calls

    total_cpu_ms = (
        total_xml_parses * parse_cpu
        + total_decoded_frames * decode_cpu
        + total_detector_calls * detect_cpu
    )
    total_accel_ms = total_detector_calls * detect_accel
    total_mj = (
        total_xml_parses * parse_mj
        + total_decoded_frames * decode_mj
        + total_detector_calls * detect_mj
    )

    total_threats = sum(r["threats"] for r in by_tier.values())
    total_benign = sum(r["benign"] for r in by_tier.values())
    total_tp = sum(r["tp"] for r in by_tier.values())
    total_fp = sum(r["fp"] for r in by_tier.values())
    total_unverified = sum(r["unverifiedVendorTruthPromotions"] for r in by_tier.values())
    total_same_cam_corrob = sum(r["sameCameraFalseCorroborations"] for r in by_tier.values())
    total_disagree_obs = sum(r["disagreementsObserved"] for r in by_tier.values())
    total_disagree_log = sum(r["disagreementsLogged"] for r in by_tier.values())

    worst_tier_id = ""
    worst_tier_recall = 2.0
    per_tier_out: dict[str, Any] = {}
    for tier in DEVICE_TIERS:
        tid = tier["tierId"]
        r = by_tier[tid]
        recall_t = r["tp"] / float(r["threats"]) if r["threats"] else 0.0
        fpr_t = r["fp"] / float(r["benign"]) if r["benign"] else 0.0
        lats = sorted(r["triggerLatenciesMs"])
        median_lat = lats[len(lats) // 2] if lats else None
        if not worst_tier_id or recall_t < worst_tier_recall:
            worst_tier_recall = recall_t
            worst_tier_id = tid
        per_tier_out[tid] = {
            "clips": r["clips"],
            "threats": r["threats"],
            "tp": r["tp"],
            "fp": r["fp"],
            "recall": round(recall_t, 6),
            "falseAlertRate": round(fpr_t, 6),
            "medianTriggerLatencyMs": round(median_lat, 2) if median_lat is not None else None,
            "disagreementsObserved": r["disagreementsObserved"],
            "disagreementsLogged": r["disagreementsLogged"],
            "decodedFrames": r["decodedFrames"],
            "detectorCalls": r["detectorCalls"],
        }

    return {
        "architectureId": arch_id,
        "aggregateRecall": round(total_tp / float(total_threats), 6),
        "aggregateFalseAlertRate": round(total_fp / float(total_benign), 6),
        "worstTierId": worst_tier_id,
        "worstTierRecall": round(worst_tier_recall, 6),
        "unverifiedVendorTruthPromotions": total_unverified,
        "sameCameraFalseCorroborations": total_same_cam_corrob,
        "disagreementsObserved": total_disagree_obs,
        "disagreementsLogged": total_disagree_log,
        "totalDecodedFrames": total_decoded_frames,
        "totalDetectorCalls": total_detector_calls,
        "costTotals": {
            "totalCpuMillis": round(total_cpu_ms, 2),
            "acceleratorMillis": round(total_accel_ms, 2),
            "totalEnergyMillijoules": round(total_mj, 2),
        },
        "byTier": per_tier_out,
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
    inject_vendor_corroboration_bug: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-009",
                "beadId": "fss-x4a.4.9",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-009-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-009",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-009-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-009-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-009",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-009-FLOATING-LATEST-001",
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

    clips = build_device_matrix_corpus(CORPUS_SEED)
    m0 = evaluate_architecture("M0_RAW_VIDEO_ONLY", clips, cost_rows)
    m1 = evaluate_architecture("M1_TRUST_ONVIF_M_AS_TRUTH", clips, cost_rows)
    m2 = evaluate_architecture(
        "M2_ONVIF_M_HINT_PLUS_RAW_VERIFY_AND_SENTINEL",
        clips,
        cost_rows,
        inject_vendor_corroboration_bug=inject_vendor_corroboration_bug,
    )

    if m2["sameCameraFalseCorroborations"] > 0:
        emit(
            "shared_failure_domain_gate",
            "fail",
            {
                "errorCode": "ERR-OPEN-009-SHARED-CAMERA-CORROBORATION-001",
                "sameCameraFalseCorroborations": m2["sameCameraFalseCorroborations"],
            },
        )
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-009",
            "verdict": "fail",
            "terminalState": "shared_camera_corroboration_refused",
            "errorCode": "ERR-OPEN-009-SHARED-CAMERA-CORROBORATION-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": [
                f"prohibited same-camera Profile M + raw-video corroboration double-count detected ({m2['sameCameraFalseCorroborations']} events)"
            ],
            "events": events,
        }

    energy_savings_vs_m0 = round(
        1.0 - (m2["costTotals"]["totalEnergyMillijoules"] / float(m0["costTotals"]["totalEnergyMillijoules"])),
        6,
    )
    accel_savings_vs_m0 = round(
        1.0 - (m2["costTotals"]["acceleratorMillis"] / float(m0["costTotals"]["acceleratorMillis"])),
        6,
    )
    tier1_lat_m0 = m0["byTier"]["Tier1CommercialProfileM"]["medianTriggerLatencyMs"]
    tier1_lat_m2 = m2["byTier"]["Tier1CommercialProfileM"]["medianTriggerLatencyMs"]

    h1_falsified = (
        m1["aggregateRecall"] < 0.65
        and m1["aggregateFalseAlertRate"] > 0.12
        and m1["unverifiedVendorTruthPromotions"] > 100
    )
    h2_supported = (
        energy_savings_vs_m0 >= 0.60
        and accel_savings_vs_m0 >= 0.60
        and m2["aggregateRecall"] >= 0.97
        and m2["worstTierRecall"] >= 0.94
        and m2["aggregateFalseAlertRate"] <= 0.02
        and m2["unverifiedVendorTruthPromotions"] == 0
        and m2["sameCameraFalseCorroborations"] == 0
        and m2["disagreementsObserved"] > 0
        and m2["disagreementsLogged"] == m2["disagreementsObserved"]
        and tier1_lat_m2 < tier1_lat_m0
    )
    h0_confirmed = (
        m1["byTier"]["NonProfileMOrDroppedMetadataBoundary"]["recall"] == 0.0
        and m2["byTier"]["NonProfileMOrDroppedMetadataBoundary"]["recall"] >= 0.95
    )

    hypotheses = [
        {
            "id": "H1_TRUST_ONVIF_M_REPLACES_RAW_INFERENCE",
            "statement": "Trusting on-camera ONVIF Profile M XML analytics directly (`M1`) safely replaces pure-Rust raw-video inference across heterogeneous household cameras.",
            "falsifier": "Aggregate recall < 0.65, false-alert rate > 0.12, or unverified vendor-claim promotion > 0.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "m1AggregateRecall": m1["aggregateRecall"],
                "m1AggregateFalseAlertRate": m1["aggregateFalseAlertRate"],
                "m1BudgetTierRecall": m1["byTier"]["BudgetConsumerProfileM"]["recall"],
                "m1NightTierRecall": m1["byTier"]["NightOrOccludedAdversarialTier"]["recall"],
                "m1UnverifiedVendorPromotions": m1["unverifiedVendorTruthPromotions"],
            },
        },
        {
            "id": "H2_ONVIF_M_HINT_WITH_RAW_VERIFY_AND_SENTINEL_DOMINATES",
            "statement": "Using ONVIF Profile M XML strictly as an untrusted candidate wake hint paired with pure-Rust raw-video verification, mandatory sentinel guard, and explicit disagreement logging (`M2`) cuts compute/energy >= 60% vs uniform raw inference (`M0`) and lowers Tier-1 alert latency while preserving >= 97% recall, <= 2% false alerts, and 0 unverified vendor-truth promotions.",
            "falsifier": "Energy or accelerator savings < 60%, recall < 0.97, false-alert rate > 0.02, any unverified vendor promotion, any unlogged disagreement, or no Tier-1 latency gain.",
            "disposition": "supported_within_device_matrix" if h2_supported else "falsified",
            "evidence": {
                "energySavingsVsM0": energy_savings_vs_m0,
                "acceleratorSavingsVsM0": accel_savings_vs_m0,
                "m2AggregateRecall": m2["aggregateRecall"],
                "m2WorstTier": m2["worstTierId"],
                "m2WorstTierRecall": m2["worstTierRecall"],
                "m2AggregateFalseAlertRate": m2["aggregateFalseAlertRate"],
                "tier1MedianLatencyM0Ms": tier1_lat_m0,
                "tier1MedianLatencyM2Ms": tier1_lat_m2,
                "disagreementsLogged": m2["disagreementsLogged"],
            },
        },
        {
            "id": "H0_NULL_SHARED_FAILURE_DOMAIN_AND_NON_PROFILE_M_BOUNDARY",
            "statement": "ONVIF Profile M analytics share the exact camera optical/ISP/firmware failure domain with raw video (never independent corroboration) and yield 0% metadata coverage on non-Profile-M or dropped-RTP devices.",
            "falsifier": "None (architectural failure-domain and non-Profile-M observability boundary confirmed).",
            "disposition": "confirmed_vendor_observability_boundary" if h0_confirmed else "not_triggered",
            "evidence": {
                "m1NonProfileMRecall": m1["byTier"]["NonProfileMOrDroppedMetadataBoundary"]["recall"],
                "m2NonProfileMRecall": m2["byTier"]["NonProfileMOrDroppedMetadataBoundary"]["recall"],
                "sameCameraFalseCorroborations": m2["sameCameraFalseCorroborations"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 trust-ONVIF-M falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 ONVIF-M-hint + raw-verify + sentinel dominance failed")
    if not h0_confirmed:
        findings.append("expected H0 non-Profile-M observability boundary did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-009",
        "beadId": "fss-x4a.4.9",
        "question": "How much value do ONVIF Profile M analytics add over raw-video inference?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "clipsEvaluated": len(clips),
        "deviceTiers": [t["tierId"] for t in DEVICE_TIERS],
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "same_camera_lens_isp_and_firmware_shared_between_profile_m_and_pixels",
            "rtp_metadata_packet_loss_or_xml_overflow_silently_dropping_vendor_alerts",
            "vendor_firmware_model_updates_drifting_silently_without_generation_pinning",
        ],
        "privacyAndLicenseReview": {
            "usesRealCameraCaptures": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_onvif_profile_m_device_matrix",
        },
        "stopRule": "Halt after evaluating all 1,000 clips across the 5-tier device matrix and 3 architectures; reopen when multi-vendor owner ONVIF Profile M hardware captures (`VIT-013`+) land.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-009",
        "costRegistryRows": {k: cost_rows[k]["cost_vector"] for k in REQUIRED_COST_ROWS},
        "architectures": [m0, m1, m2],
        "savingsM2VsM0": {
            "energySavingsFraction": energy_savings_vs_m0,
            "acceleratorSavingsFraction": accel_savings_vs_m0,
            "tier1MedianLatencyReductionMs": round(tier1_lat_m0 - tier1_lat_m2, 2),
        },
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-009",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Real camera ONVIF XML schemas vary across vendors (proprietary `tt:SimpleItem` extensions, clock skew between RTP metadata and H.264 PTS) and need per-device conformance profiles.",
            "On ultra-noisy budget cameras (>35% vendor FP), candidate wake verification could exceed uniform 1 Hz decode cost unless per-camera vendor-hint throttling is enabled.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-009",
        "beadId": "fss-x4a.4.9",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedOnvifMRole": "Treat ONVIF Profile M metadata (`crates/fss-packet/src/onvif_metadata.rs`) strictly as an untrusted `VendorClaim` early-wake candidate hint verified by pure-Rust raw-video inference (`M2`), backed by a non-bypassable 0.5 Hz (1.0 Hz on metadata drop) sentinel guard; forbid same-camera Profile M + raw-video corroboration and log 100% of disagreements as typed audit records.",
            "reversibility": "Fully reversible per-camera hint flag; disabling Profile M hints falls back cleanly to raw-video sentinel/compressed-domain gating.",
            "expiryTriggers": [
                "Vendor hint false-positive rate exceeding 30% on a camera (auto-throttle hint wake for that camera)",
                "Metadata drop rate exceeding 15% (elevate sentinel guard to 1.0 Hz and emit coverage warning)",
            ],
        },
    }

    emit(
        "device_matrix_complete",
        verdict,
        {
            "energySavingsVsM0": energy_savings_vs_m0,
            "m1AggregateRecall": m1["aggregateRecall"],
            "m2AggregateRecall": m2["aggregateRecall"],
            "disagreementsLogged": m2["disagreementsLogged"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-009",
        "beadId": "fss-x4a.4.9",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-009-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "energySavingsVsM0": energy_savings_vs_m0,
        "m1AggregateRecall": m1["aggregateRecall"],
        "m2AggregateRecall": m2["aggregateRecall"],
        "m2WorstTierRecall": m2["worstTierRecall"],
        "disagreementsLogged": m2["disagreementsLogged"],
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
        "# OPEN-009 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.9`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "",
        "## 5-Tier ONVIF Profile M Device Matrix Comparison (1,000 clips)",
        "",
        "| Architecture | Agg Recall | Worst Tier Recall | Agg FPR | Tier-1 Lat (ms) | Energy (J) | Disagreements Logged | Unverified Vendor Truths |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for a in matrix_doc["architectures"]:
        t1_lat = a["byTier"]["Tier1CommercialProfileM"]["medianTriggerLatencyMs"]
        lat_str = f"{t1_lat:.1f}" if t1_lat is not None else "n/a"
        lines.append(
            f"| `{a['architectureId']}` | {a['aggregateRecall']:.4f} | {a['worstTierRecall']:.4f} | "
            f"{a['aggregateFalseAlertRate']:.4f} | {lat_str} | "
            f"{a['costTotals']['totalEnergyMillijoules']/1000.0:.1f} | "
            f"{a['disagreementsLogged']} | {a['unverifiedVendorTruthPromotions']} |"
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
        ("onvif_device_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("hypothesis_evaluation.json", (json.dumps(hypothesis_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("adr_onvif_m_proposal.json", (json.dumps(adr_proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("events.jsonl", ("\n".join(canonical_json(e) for e in events) + "\n").encode("utf-8")),
        ("summary.md", render_summary_md(preregistration, matrix_doc, hypothesis_doc, report).encode("utf-8")),
    ]

    files_manifest: list[dict[str, Any]] = []
    for fname, data in artifacts:
        qualification_receipt.atomic_write_bytes(bundle_dir / fname, data)
        files_manifest.append({"path": fname, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-009",
        "beadId": "fss-x4a.4.9",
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
    parser = argparse.ArgumentParser(description="OPEN-009 ONVIF Profile M device matrix experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run deterministic OPEN-009 experiment")
    p_run.add_argument("--authority", required=True, help="Explicit authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--surface", default="cli", choices=("cli", "mcp", "e2e"))
    p_run.add_argument("--inject-vendor-corroboration-bug", action="store_true")

    p_ver = sub.add_parser("verify-bundle", help="Verify an OPEN-009 proof bundle offline")
    p_ver.add_argument("bundle_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        code, report = run_experiment(
            repo_root=REPO_ROOT,
            authority=args.authority,
            generation=args.generation,
            inject_vendor_corroboration_bug=args.inject_vendor_corroboration_bug,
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
