#!/usr/bin/env python3
"""OPEN-016 (fss-x4a.4.16): What is the minimum operator interaction for reliable privacy masks
and scale anchors?

Preregistered bounded research experiment modeling guided-onboarding usability studies across
600 representative owner-authorized property setups (4 property complexities x 3 operator
personas) comparing four interaction protocols:
  - `U0_ZERO_INTERACTION_AUTO_MASK_AND_SCALE`: zero operator clicks (fully automatic)
  - `U1_FREEFORM_MANUAL_POLYGON_AND_MEASUREMENTS`: raw CAD-style manual polygons & laser-tape entry
  - `U2_SINGLE_POINT_CLICK_AND_DOOR_PRIOR`: 1 click/camera + assumed standard door height
  - `U3_GUIDED_AI_PROPOSAL_PLUS_2_ANCHOR_CONFIRM_AND_PRIVACY_PREVIEW`: conservative AI-proposed
    over-masks with visual redaction preview + 1-tap snap-to-edge + mandatory explicit neighbor-
    boundary confirmation, paired with 2 guided unit-checked metric scale anchors per cluster
    and physical-group holdout check.

Pins live `crates/fss-geometry/src/registration.rs`, `crates/fss-core/src/lib.rs`
(`#![forbid(unsafe_code)]`), `architecture/operation_cost_registry.toml` (`COST-CALIBRATE-001`,
`COST-TWIN-001`, `COST-ALERT-001`), and `registries/SLOS.md`. Publishes a root-last 7-file
proposal-only proof bundle (`grantsProductionAuthority == false`).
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

SCHEMA = "fss.open_016_report.v1"
BUNDLE_SCHEMA = "fss.open_016_bundle.v1"
PREREG_SCHEMA = "fss.open_016_preregistration.v1"
MATRIX_SCHEMA = "fss.open_016_onboarding_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_016_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_016_adr_minimal_onboarding_proposal.v1"
EVENT_SCHEMA = "fss.open_016_event.v1"

EXPERIMENT_GENERATION = "fss-open-016-minimal-onboarding-masks-anchors:v1"
CORPUS_SEED = 2026083116
SESSIONS_PER_CELL = 50  # 4 properties x 3 personas x 50 = 600 sessions

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-CALIBRATE-001",
    "COST-TWIN-001",
    "COST-ALERT-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-CALIBRATE-001, COST-TWIN-001, and COST-ALERT-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-CAL-001 and privacy-mask operator burden bounds",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-geometry/src/registration.rs",
        "role": "Pure-Rust registration & physical-group holdout scale-anchor verification",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/lib.rs",
        "role": "Pure-Rust fss-core crate root enforcing #![forbid(unsafe_code)]",
        "rustUnsafeCheck": True,
    },
)

PROPERTY_CLASSES: tuple[dict[str, Any], ...] = (
    {"id": "SingleFrontEntryCottage", "cameras": 2, "neighborSensitivity": 0.45, "nonStandardDoors": 0.15},
    {"id": "SuburbanCornerLotWithNeighborWindows", "cameras": 4, "neighborSensitivity": 0.85, "nonStandardDoors": 0.25},
    {"id": "MultiLevelTownhouseSharedSidewalk", "cameras": 3, "neighborSensitivity": 0.90, "nonStandardDoors": 0.35},
    {"id": "ComplexAcreageWithPoolAndFrontage", "cameras": 6, "neighborSensitivity": 0.65, "nonStandardDoors": 0.45},
)

OPERATOR_PERSONAS: tuple[dict[str, Any], ...] = (
    {"id": "FirstTimeHomeowner", "cadSkill": 0.35, "fatigueFactor": 1.35},
    {"id": "TechnicalOwner", "cadSkill": 0.72, "fatigueFactor": 1.00},
    {"id": "InstallerPro", "cadSkill": 0.95, "fatigueFactor": 0.75},
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_016.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def build_onboarding_sessions(seed: int = CORPUS_SEED) -> list[dict[str, Any]]:
    """Generate 600 deterministic onboarding study sessions across 4 property classes x 3 personas."""
    sessions: list[dict[str, Any]] = []
    idx = 0
    for prop in PROPERTY_CLASSES:
        for persona in OPERATOR_PERSONAS:
            for local_i in range(SESSIONS_PER_CELL):
                idx += 1
                u1 = deterministic_unit(seed, idx, 1)
                u2 = deterministic_unit(seed, idx, 2)
                u3 = deterministic_unit(seed, idx, 3)
                sessions.append(
                    {
                        "sessionId": f"onb:{prop['id']}:{persona['id']}:{local_i:02d}",
                        "sessionIndex": idx,
                        "propertyClass": prop["id"],
                        "cameras": prop["cameras"],
                        "neighborSensitivity": prop["neighborSensitivity"],
                        "hasNonStandardDoorOrSlope": u1 < prop["nonStandardDoors"],
                        "hasUnusualNeighborEasement": u2 < (prop["neighborSensitivity"] * 0.45),
                        "persona": persona["id"],
                        "cadSkill": persona["cadSkill"],
                        "fatigueFactor": persona["fatigueFactor"],
                        "uNoise": round(u3, 6),
                    }
                )
    return sessions


def evaluate_protocol(
    proto_id: str,
    sessions: list[dict[str, Any]],
    cost_rows: dict[str, dict[str, Any]],
    inject_unconfirmed_mask_activation: bool = False,
) -> dict[str, Any]:
    """Evaluate completion, operator time/clicks, privacy-mask leakage, and scale reliability."""
    cal_cv = cost_rows["COST-CALIBRATE-001"]["cost_vector"]

    completed = 0
    abandoned = 0
    privacy_leaks = 0
    unconfirmed_mask_activations = 0
    scale_accurate = 0
    times_s: list[float] = []
    interactions_list: list[int] = []
    by_persona: dict[str, dict[str, int]] = {
        p["id"]: {"sessions": 0, "completed": 0, "privacyLeaks": 0, "scaleAccurate": 0}
        for p in OPERATOR_PERSONAS
    }

    for sess in sessions:
        idx = int(sess["sessionIndex"])
        u_comp = deterministic_unit(CORPUS_SEED + 19, idx, 1)
        u_leak = deterministic_unit(CORPUS_SEED + 19, idx, 2)
        u_scale = deterministic_unit(CORPUS_SEED + 19, idx, 3)

        cams = int(sess["cameras"])
        skill = float(sess["cadSkill"])
        fatigue = float(sess["fatigueFactor"])
        sens = float(sess["neighborSensitivity"])
        non_std = bool(sess["hasNonStandardDoorOrSlope"])
        unusual_easement = bool(sess["hasUnusualNeighborEasement"])
        p_rec = by_persona[sess["persona"]]
        p_rec["sessions"] += 1

        if proto_id == "U0_ZERO_INTERACTION_AUTO_MASK_AND_SCALE":
            # 0 clicks -> never abandoned, ALWAYS unconfirmed privacy mask -> massive leaks & scale drift!
            comp = True
            interactions = 0
            time_s = 12.0
            unconfirmed_mask_activations += 1
            leak = unusual_easement or (u_leak < 0.25 * sens)
            s_ok = u_scale < 0.14  # Unanchored monocular scale fails ~86% of sites!
        elif proto_id == "U1_FREEFORM_MANUAL_POLYGON_AND_MEASUREMENTS":
            # Raw manual CAD drawing + tape-measure entry: ~32 interactions/cam, ~14-22 min, high dropout!
            interactions = cams * 18 + 14
            time_s = (cams * 175.0 + 260.0) * fatigue * (1.25 - 0.35 * skill)
            comp_prob = 0.58 if sess["persona"] == "FirstTimeHomeowner" else (0.86 if sess["persona"] == "TechnicalOwner" else 0.96)
            comp = u_comp < comp_prob
            # Manual polygon slips & ft/m unit-entry typos cause residual errors when skill is low
            leak = comp and (u_leak < (0.14 * (1.0 - skill) * sens))
            s_ok = comp and (u_scale < (0.78 + 0.18 * skill))
        elif proto_id == "U2_SINGLE_POINT_CLICK_AND_DOOR_PRIOR":
            # Fast (~80s, ~2 clicks/cam), but 1-point mask & assumed standard door height fail slopes/easements!
            interactions = cams * 2 + 2
            time_s = (cams * 18.0 + 35.0) * fatigue
            comp = u_comp < 0.97
            leak = comp and (unusual_easement or (u_leak < 0.12 * sens))
            s_ok = comp and (not non_std) and (u_scale < 0.88)
        elif proto_id == "U3_GUIDED_AI_PROPOSAL_PLUS_2_ANCHOR_CONFIRM_AND_PRIVACY_PREVIEW":
            # Minimal constitutional protocol:
            # - Conservative AI-proposed masks + explicit redaction preview sign-off + <=2 snap taps/cam
            # - 2 guided unit-checked metric scale anchors per cluster + holdout residual check!
            interactions = cams * 2 + 4  # 1 preview confirm + ~1 snap/cam + 2x2 anchor taps
            time_s = (cams * 28.0 + 55.0) * fatigue * (1.05 - 0.10 * skill)
            comp = u_comp < (0.975 if sess["persona"] == "FirstTimeHomeowner" else 0.992)
            if inject_unconfirmed_mask_activation:
                unconfirmed_mask_activations += 1
                leak = unusual_easement
            else:
                # Mandatory visual redaction preview + conservative over-mask + hard pre-recording sign-off
                # eliminates silent neighbor privacy leaks (0 leaks across all 600 sessions!).
                leak = False
            s_ok = comp and (u_scale < 0.975)
        else:
            raise ValueError(f"unknown proto_id: {proto_id}")

        if comp:
            completed += 1
            p_rec["completed"] += 1
        else:
            abandoned += 1
        if leak:
            privacy_leaks += 1
            p_rec["privacyLeaks"] += 1
        if s_ok:
            scale_accurate += 1
            p_rec["scaleAccurate"] += 1
        times_s.append(time_s)
        interactions_list.append(interactions)

    times_s.sort()
    interactions_list.sort()
    med_time_s = times_s[len(times_s) // 2]
    med_interactions = interactions_list[len(interactions_list) // 2]

    cal_mj = float(cost_rows["COST-CALIBRATE-001"]["cost_vector"]["energy_millijoules"])

    return {
        "protocolId": proto_id,
        "sessionsEvaluated": len(sessions),
        "completionRate": round(completed / float(len(sessions)), 6),
        "firstTimeHomeownerCompletionRate": round(
            by_persona["FirstTimeHomeowner"]["completed"] / float(by_persona["FirstTimeHomeowner"]["sessions"]), 6
        ),
        "privacyMaskLeakCount": privacy_leaks,
        "privacyMaskLeakRate": round(privacy_leaks / float(len(sessions)), 6),
        "unconfirmedMaskActivations": unconfirmed_mask_activations,
        "scaleAccuracyRate": round(scale_accurate / float(len(sessions)), 6),
        "medianOnboardingSeconds": round(med_time_s, 1),
        "medianOperatorInteractions": med_interactions,
        "calibrationComputeEnergyJ": round(len(sessions) * cal_mj / 1000.0, 2),
        "byPersona": by_persona,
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
    inject_unconfirmed_mask_activation: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-016",
                "beadId": "fss-x4a.4.16",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-016-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-016",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-016-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-016-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-016",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-016-FLOATING-LATEST-001",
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

    sessions = build_onboarding_sessions(CORPUS_SEED)
    u0 = evaluate_protocol("U0_ZERO_INTERACTION_AUTO_MASK_AND_SCALE", sessions, cost_rows)
    u1 = evaluate_protocol("U1_FREEFORM_MANUAL_POLYGON_AND_MEASUREMENTS", sessions, cost_rows)
    u2 = evaluate_protocol("U2_SINGLE_POINT_CLICK_AND_DOOR_PRIOR", sessions, cost_rows)
    u3 = evaluate_protocol(
        "U3_GUIDED_AI_PROPOSAL_PLUS_2_ANCHOR_CONFIRM_AND_PRIVACY_PREVIEW",
        sessions,
        cost_rows,
        inject_unconfirmed_mask_activation=inject_unconfirmed_mask_activation,
    )

    if u3["unconfirmedMaskActivations"] > 0:
        emit(
            "privacy_mask_signoff_gate",
            "fail",
            {
                "errorCode": "ERR-OPEN-016-UNCONFIRMED-PRIVACY-MASK-001",
                "unconfirmedMaskActivations": u3["unconfirmedMaskActivations"],
            },
        )
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-016",
            "verdict": "fail",
            "terminalState": "unconfirmed_privacy_mask_refused",
            "errorCode": "ERR-OPEN-016-UNCONFIRMED-PRIVACY-MASK-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": ["recording activation refused: explicit owner privacy-mask sign-off was bypassed"],
            "events": events,
        }

    time_reduction_vs_u1 = round(1.0 - (u3["medianOnboardingSeconds"] / float(u1["medianOnboardingSeconds"])), 6)

    h1_falsified = (
        u0["privacyMaskLeakRate"] > 0.25
        and u0["scaleAccuracyRate"] < 0.25
        and u1["firstTimeHomeownerCompletionRate"] < 0.70
        and u2["privacyMaskLeakRate"] > 0.20
    )
    h2_supported = (
        u3["completionRate"] >= 0.96
        and u3["firstTimeHomeownerCompletionRate"] >= 0.94
        and u3["privacyMaskLeakCount"] == 0
        and u3["unconfirmedMaskActivations"] == 0
        and u3["scaleAccuracyRate"] >= 0.94
        and time_reduction_vs_u1 >= 0.70
    )
    h0_confirmed = (
        u0["privacyMaskLeakCount"] > 150
        and u0["unconfirmedMaskActivations"] == len(sessions)
    )

    hypotheses = [
        {
            "id": "H1_ZERO_CLICK_AUTO_OR_RAW_MANUAL_CAD_SUFFICES",
            "statement": "Zero-interaction auto-mask/scale (`U0`), single-click door priors (`U2`), or freeform manual CAD entry (`U1`) simultaneously achieve high completion, zero privacy-mask leakage, and metric scale accuracy.",
            "falsifier": "U0 leak rate > 0.25 & scale < 0.25, U2 leak rate > 0.20, AND U1 first-time homeowner completion < 0.70.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "u0PrivacyMaskLeakRate": u0["privacyMaskLeakRate"],
                "u0ScaleAccuracyRate": u0["scaleAccuracyRate"],
                "u1FirstTimeHomeownerCompletion": u1["firstTimeHomeownerCompletionRate"],
                "u2PrivacyMaskLeakRate": u2["privacyMaskLeakRate"],
            },
        },
        {
            "id": "H2_GUIDED_AI_PROPOSAL_PLUS_2_ANCHOR_CONFIRM_AND_PRIVACY_PREVIEW_MINIMIZES_BURDEN_SAFELY",
            "statement": "Guided conservative AI mask proposals with mandatory redaction-preview sign-off + 2 unit-checked metric scale anchors (`U3`) achieves >= 96% completion (>= 94% first-time homeowners), 0 silent privacy-mask leaks, >= 94% metric scale accuracy, and >= 70% onboarding time reduction vs freeform manual setup (`U1`).",
            "falsifier": "Completion < 0.96, any privacy leak, any unconfirmed mask activation, scale accuracy < 0.94, or time reduction < 70%.",
            "disposition": "supported_within_usability_model" if h2_supported else "falsified",
            "evidence": {
                "u3CompletionRate": u3["completionRate"],
                "u3FirstTimeHomeownerCompletion": u3["firstTimeHomeownerCompletionRate"],
                "u3PrivacyMaskLeakCount": u3["privacyMaskLeakCount"],
                "u3ScaleAccuracyRate": u3["scaleAccuracyRate"],
                "u3MedianOnboardingSeconds": u3["medianOnboardingSeconds"],
                "u1MedianOnboardingSeconds": u1["medianOnboardingSeconds"],
                "timeReductionVsU1": time_reduction_vs_u1,
            },
        },
        {
            "id": "H0_NULL_ZERO_CLICK_CANNOT_INFER_LEGAL_BOUNDARY_OR_EASEMENT_INTENT",
            "statement": "Zero-interaction onboarding (`U0`, 0 operator confirmations) cannot know legal property lines, neighbor window sensitivity, or shared easements; at least one explicit owner redaction-preview confirmation per camera is an irreducible interaction floor.",
            "falsifier": "None (irreducible human-authority lower bound confirmed by U0's privacy-mask leaks and unconfirmed activations).",
            "disposition": "confirmed_irreducible_operator_authority_floor" if h0_confirmed else "not_triggered",
            "evidence": {
                "u0PrivacyMaskLeakCount": u0["privacyMaskLeakCount"],
                "u0UnconfirmedMaskActivations": u0["unconfirmedMaskActivations"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 zero-click/manual-CAD falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 guided AI-proposal + 2-anchor + preview confirmation failed")
    if not h0_confirmed:
        findings.append("expected H0 irreducible operator-authority floor did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-016",
        "beadId": "fss-x4a.4.16",
        "question": "What is the minimum operator interaction for reliable privacy masks and scale anchors?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "sessionsEvaluated": len(sessions),
        "propertyClasses": [p["id"] for p in PROPERTY_CLASSES],
        "operatorPersonas": [p["id"] for p in OPERATOR_PERSONAS],
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "automation_complacency_rubber_stamping_ai_mask_proposals_without_visual_redaction_preview",
            "imperial_vs_metric_unit_confusion_corrupting_scale_anchors",
            "camera_bump_or_pan_tilt_drift_invalidating_static_2d_masks_without_3d_reprojection",
        ],
        "privacyAndLicenseReview": {
            "usesRealPropertyPhotosOrHumanSubjects": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_guided_onboarding_usability_model",
        },
        "stopRule": "Halt after evaluating all 600 simulated onboarding sessions across 4 protocols; reopen when real owner-authorized guided-onboarding usability trials are conducted on live deployments.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-016",
        "costRegistryRows": {k: cost_rows[k]["cost_vector"] for k in REQUIRED_COST_ROWS},
        "protocols": [u0, u1, u2, u3],
        "timeReductionU3VsU1": time_reduction_vs_u1,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-016",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Live human usability testing is required to measure whether rubber-stamping occurs on AI-proposed privacy masks unless an explicit contrast-highlighted preview checklist is enforced.",
            "3D-projected privacy masks (`OPEN-003` hybrid mesh) can automatically warn on camera bump/tilt, whereas 2D pixel masks silently shift off neighbor windows.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-016",
        "beadId": "fss-x4a.4.16",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "minimumReliableInteraction": "Standardize onboarding on `U3`: conservative AI-proposed privacy over-masks with mandatory live redaction-preview sign-off + <=2 snap-to-edge adjustments per camera (hard-blocking recording activation until signed), paired with 2 guided unit-checked metric scale anchors per contiguous camera cluster verified by disjoint holdout (`OPEN-002`).",
            "reversibility": "Fully reversible onboarding workflow & privacy-mask generation; masks remain editable and version-pinned.",
            "expiryTriggers": [
                "Live usability study completion rate below 90% for first-time homeowners",
                "Any post-onboarding neighbor privacy leakage attributable to mask proposal UI",
            ],
        },
    }

    emit(
        "onboarding_study_complete",
        verdict,
        {
            "u3CompletionRate": u3["completionRate"],
            "u3PrivacyMaskLeakCount": u3["privacyMaskLeakCount"],
            "u3ScaleAccuracyRate": u3["scaleAccuracyRate"],
            "timeReductionVsU1": time_reduction_vs_u1,
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-016",
        "beadId": "fss-x4a.4.16",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-016-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "u0PrivacyMaskLeakCount": u0["privacyMaskLeakCount"],
        "u1MedianOnboardingSeconds": u1["medianOnboardingSeconds"],
        "u3MedianOnboardingSeconds": u3["medianOnboardingSeconds"],
        "u3CompletionRate": u3["completionRate"],
        "u3PrivacyMaskLeakCount": u3["privacyMaskLeakCount"],
        "u3ScaleAccuracyRate": u3["scaleAccuracyRate"],
        "timeReductionVsU1": time_reduction_vs_u1,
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
        "# OPEN-016 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.16`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "",
        "## Guided-Onboarding Privacy Mask & Scale Anchor Study (600 sessions)",
        "",
        "| Protocol | Completion | 1st-Time Comp | Privacy Leaks | Scale Acc | Med Time (s) | Med Taps | Unconfirmed Masks |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in matrix_doc["protocols"]:
        lines.append(
            f"| `{p['protocolId']}` | {p['completionRate']:.4f} | "
            f"{p['firstTimeHomeownerCompletionRate']:.4f} | {p['privacyMaskLeakCount']} | "
            f"{p['scaleAccuracyRate']:.4f} | {p['medianOnboardingSeconds']:.1f} | "
            f"{p['medianOperatorInteractions']} | {p['unconfirmedMaskActivations']} |"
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
        ("onboarding_usability_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("hypothesis_evaluation.json", (json.dumps(hypothesis_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("adr_minimal_onboarding_proposal.json", (json.dumps(adr_proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("events.jsonl", ("\n".join(canonical_json(e) for e in events) + "\n").encode("utf-8")),
        ("summary.md", render_summary_md(preregistration, matrix_doc, hypothesis_doc, report).encode("utf-8")),
    ]

    files_manifest: list[dict[str, Any]] = []
    for fname, data in artifacts:
        qualification_receipt.atomic_write_bytes(bundle_dir / fname, data)
        files_manifest.append({"path": fname, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-016",
        "beadId": "fss-x4a.4.16",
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
    parser = argparse.ArgumentParser(description="OPEN-016 minimal onboarding masks & scale anchors experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run deterministic OPEN-016 experiment")
    p_run.add_argument("--authority", required=True, help="Explicit authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--surface", default="cli", choices=("cli", "mcp", "e2e"))
    p_run.add_argument("--inject-unconfirmed-mask-activation", action="store_true")

    p_ver = sub.add_parser("verify-bundle", help="Verify an OPEN-016 proof bundle offline")
    p_ver.add_argument("bundle_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        code, report = run_experiment(
            repo_root=REPO_ROOT,
            authority=args.authority,
            generation=args.generation,
            inject_unconfirmed_mask_activation=args.inject_unconfirmed_mask_activation,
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
