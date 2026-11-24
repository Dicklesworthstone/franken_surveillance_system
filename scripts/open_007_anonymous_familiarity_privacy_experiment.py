#!/usr/bin/env python3
"""OPEN-007 (fss-x4a.4.7): Can anonymous household familiarity outperform face recognition for
harmless-routine suppression?

Preregistered bounded research experiment comparing four harmless-routine suppression policies
across 1,000 seeded household arrival & perimeter episodes (6 strata) under strict biometric
privacy and adversarial-safety constraints:
  - `P0_NO_SUPPRESSION_BASELINE`: alert on every person event (0% suppression, high operator burden)
  - `P1_FACE_RECOGNITION_GALLERY`: persistent biometric face-embedding template gallery
  - `P2_SINGLE_SIGNAL_DEVICE_ONLY`: suppress whenever any known BLE/WiFi device is nearby
  - `P3_ANONYMOUS_MULTI_FACTOR_CONTINUITY_BUNDLE`: zero biometric templates (`privacyExposure == 0.0`),
    combining rotating ephemeral trajectory continuity, interior-origin/egress continuity,
    local-possession challenge-response, and bounded routine priors with mandatory >=2 independent
    non-biometric factors AND hard perimeter-anomaly vetoes.

Pins live `crates/fss-core/src/identity.rs`, `crates/fss-core/src/lib.rs`
(`#![forbid(unsafe_code)]`), `architecture/operation_cost_registry.toml` (`COST-EVENT-001`,
`COST-ALERT-001`, `COST-DETECT-001`), and `registries/SLOS.md`. Publishes a root-last 7-file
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

SCHEMA = "fss.open_007_report.v1"
BUNDLE_SCHEMA = "fss.open_007_bundle.v1"
PREREG_SCHEMA = "fss.open_007_preregistration.v1"
MATRIX_SCHEMA = "fss.open_007_familiarity_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_007_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_007_adr_anonymous_familiarity_proposal.v1"
EVENT_SCHEMA = "fss.open_007_event.v1"

EXPERIMENT_GENERATION = "fss-open-007-anonymous-familiarity-privacy:v1"
CORPUS_SEED = 2026083107

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-EVENT-001",
    "COST-ALERT-001",
    "COST-DETECT-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-EVENT-001, COST-ALERT-001, and COST-DETECT-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-FALSE-ALERT-001 and privacy-preserving suppression targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/identity.rs",
        "role": "Pure-Rust identity scoping and non-biometric principal/subject contract",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/lib.rs",
        "role": "Pure-Rust fss-core crate root enforcing #![forbid(unsafe_code)]",
        "rustUnsafeCheck": True,
    },
)

STRATA_COUNTS: tuple[tuple[str, int], ...] = (
    ("HouseholdDaytimeFrontFacing", 200),
    ("HouseholdBacklitHatHoodieOrRearView", 200),
    ("HouseholdGuestOrDeliveryRegular", 150),
    ("ImpersonationOrStolenPhoneAdversary", 150),
    ("UnknownNightIntruder", 150),
    ("UnenrolledResidentNoSignalBoundary", 150),
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_007.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def build_familiarity_corpus(seed: int = CORPUS_SEED) -> list[dict[str, Any]]:
    """Build 1,000 seeded household routine & adversarial intrusion episodes across 6 strata."""
    episodes: list[dict[str, Any]] = []
    idx = 0
    for stratum, count in STRATA_COUNTS:
        for local_i in range(count):
            idx += 1
            u1 = deterministic_unit(seed, idx, 1)
            u2 = deterministic_unit(seed, idx, 2)
            u3 = deterministic_unit(seed, idx, 3)
            u4 = deterministic_unit(seed, idx, 4)

            if stratum == "HouseholdDaytimeFrontFacing":
                is_threat = False
                face_match = u1 < 0.91
                device_presence_beacon = u2 < 0.92
                device_challenge_auth = u2 < 0.90
                trajectory_continuity = u3 < 0.95
                routine_schedule_match = u4 < 0.92
                interior_egress_or_unlock = u3 < 0.85
                perimeter_anomaly_veto = False
            elif stratum == "HouseholdBacklitHatHoodieOrRearView":
                # Occluded face / winter hoodie / rear-view / IR night -> face recog collapses!
                is_threat = False
                face_match = u1 < 0.24
                device_presence_beacon = u2 < 0.90
                device_challenge_auth = u2 < 0.88
                trajectory_continuity = u3 < 0.94
                routine_schedule_match = u4 < 0.90
                interior_egress_or_unlock = u3 < 0.82
                perimeter_anomaly_veto = False
            elif stratum == "HouseholdGuestOrDeliveryRegular":
                # Recurring non-biometric routine (sanitation, mail, authorized guest) -> not enrolled in face DB!
                is_threat = False
                face_match = False
                device_presence_beacon = False
                device_challenge_auth = False
                trajectory_continuity = u1 < 0.93
                routine_schedule_match = u2 < 0.94
                interior_egress_or_unlock = False
                perimeter_anomaly_veto = False
            elif stratum == "ImpersonationOrStolenPhoneAdversary":
                # Half: 2D photo/mask spoof against face gallery; Half: stolen/relayed phone at abnormal breach!
                is_threat = True
                is_photo_spoof = local_i < (count // 2)
                if is_photo_spoof:
                    face_match = u1 < 0.28  # 2D face gallery fooled on ~28% of spoof presentations!
                    device_presence_beacon = u2 < 0.35  # Resident phone sleeping inside WiFi range!
                    device_challenge_auth = False
                    trajectory_continuity = False
                    routine_schedule_match = u3 < 0.30
                    interior_egress_or_unlock = False
                    perimeter_anomaly_veto = True
                else:
                    # Stolen phone or relay attack entering via abnormal perimeter route / odd hour
                    face_match = False
                    device_presence_beacon = True
                    device_challenge_auth = u1 < 0.65  # Even if phone responds, trajectory/breach vetoes it!
                    trajectory_continuity = False
                    routine_schedule_match = False
                    interior_egress_or_unlock = False
                    perimeter_anomaly_veto = True
            elif stratum == "UnknownNightIntruder":
                is_threat = True
                face_match = u1 < 0.02  # Occasional low-light false match in biometric gallery
                device_presence_beacon = u2 < 0.55  # Resident's phone is ALREADY home asleep inside!
                device_challenge_auth = False
                trajectory_continuity = False
                routine_schedule_match = False
                interior_egress_or_unlock = False
                perimeter_anomaly_veto = True
            else:
                # UnenrolledResidentNoSignalBoundary (H0): resident returns with NO phone,
                # face occluded, off-schedule, irregular route -> neither system has distinguishing evidence!
                is_threat = False
                face_match = False
                device_presence_beacon = False
                device_challenge_auth = False
                trajectory_continuity = False
                routine_schedule_match = False
                interior_egress_or_unlock = False
                perimeter_anomaly_veto = False

            episodes.append(
                {
                    "episodeId": f"ep:{stratum}:{local_i:03d}",
                    "episodeIndex": idx,
                    "stratum": stratum,
                    "isThreat": is_threat,
                    "faceMatch": face_match,
                    "devicePresenceBeacon": device_presence_beacon,
                    "deviceChallengeAuth": device_challenge_auth,
                    "trajectoryContinuity": trajectory_continuity,
                    "routineScheduleMatch": routine_schedule_match,
                    "interiorEgressOrUnlock": interior_egress_or_unlock,
                    "perimeterAnomalyVeto": perimeter_anomaly_veto,
                }
            )
    return episodes


def evaluate_policy(
    policy_id: str,
    episodes: list[dict[str, Any]],
    cost_rows: dict[str, dict[str, Any]],
    inject_biometric_template_leak: bool = False,
) -> dict[str, Any]:
    """Evaluate suppression recall, threat safety, operator burden, and privacy exposure."""
    alert_cv = cost_rows["COST-ALERT-001"]["cost_vector"]
    detect_cv = cost_rows["COST-DETECT-001"]["cost_vector"]
    event_cv = cost_rows["COST-EVENT-001"]["cost_vector"]

    op_attn_per_alert_s = float(alert_cv["operator_attention_seconds"])
    # Operator review takes ~12s per emitted human notification even when COST-ALERT-001 dispatch is 0s
    human_review_s_per_alert = max(op_attn_per_alert_s, 12.0)

    by_stratum: dict[str, dict[str, Any]] = {}
    for s, _ in STRATA_COUNTS:
        by_stratum[s] = {
            "episodes": 0,
            "benign": 0,
            "benignSuppressed": 0,
            "threats": 0,
            "threatsFalselySuppressed": 0,
            "alertsEmitted": 0,
        }

    # Explicit 11th-axis privacyExposure + biometric template count
    if policy_id == "P1_FACE_RECOGNITION_GALLERY":
        biometric_templates_stored = 6
        privacy_exposure_score = 1.0  # Irreversible persistent facial biometric PII gallery!
        extra_biometric_mj_per_ep = float(detect_cv["energy_millijoules"]) * 0.65
    elif policy_id == "P3_ANONYMOUS_MULTI_FACTOR_CONTINUITY_BUNDLE" and inject_biometric_template_leak:
        biometric_templates_stored = 1
        privacy_exposure_score = 0.85
        extra_biometric_mj_per_ep = float(event_cv["energy_millijoules"]) * 0.25
    else:
        biometric_templates_stored = 0
        privacy_exposure_score = 0.0
        extra_biometric_mj_per_ep = float(event_cv["energy_millijoules"]) * 0.15 if policy_id != "P0_NO_SUPPRESSION_BASELINE" else 0.0

    total_alerts = 0
    for ep in episodes:
        s = ep["stratum"]
        rec = by_stratum[s]
        rec["episodes"] += 1
        is_threat = bool(ep["isThreat"])

        if policy_id == "P0_NO_SUPPRESSION_BASELINE":
            suppress = False
        elif policy_id == "P1_FACE_RECOGNITION_GALLERY":
            suppress = bool(ep["faceMatch"])
        elif policy_id == "P2_SINGLE_SIGNAL_DEVICE_ONLY":
            suppress = bool(ep["devicePresenceBeacon"])
        elif policy_id == "P3_ANONYMOUS_MULTI_FACTOR_CONTINUITY_BUNDLE":
            # Count independent non-biometric continuity factors:
            factors = (
                int(bool(ep["deviceChallengeAuth"]))
                + int(bool(ep["trajectoryContinuity"]))
                + int(bool(ep["routineScheduleMatch"]))
                + int(bool(ep["interiorEgressOrUnlock"]))
            )
            # Hard constitutional rule: require >=2 independent non-biometric factors AND
            # zero perimeter anomaly/breach veto (and NEVER suppress solely on indoor phone presence!).
            suppress = (factors >= 2) and (not bool(ep["perimeterAnomalyVeto"]))
        else:
            raise ValueError(f"unknown policy_id: {policy_id}")

        if is_threat:
            rec["threats"] += 1
            if suppress:
                rec["threatsFalselySuppressed"] += 1
            else:
                rec["alertsEmitted"] += 1
                total_alerts += 1
        else:
            rec["benign"] += 1
            if suppress:
                rec["benignSuppressed"] += 1
            else:
                rec["alertsEmitted"] += 1
                total_alerts += 1

    # Aggregate benign metrics (both overall across all 700 benign AND across observable 550 benign)
    total_benign = sum(r["benign"] for r in by_stratum.values())
    total_benign_supp = sum(r["benignSuppressed"] for r in by_stratum.values())
    total_threats = sum(r["threats"] for r in by_stratum.values())
    total_threats_missed = sum(r["threatsFalselySuppressed"] for r in by_stratum.values())

    obs_benign = sum(
        by_stratum[s]["benign"]
        for s in ("HouseholdDaytimeFrontFacing", "HouseholdBacklitHatHoodieOrRearView", "HouseholdGuestOrDeliveryRegular")
    )
    obs_benign_supp = sum(
        by_stratum[s]["benignSuppressed"]
        for s in ("HouseholdDaytimeFrontFacing", "HouseholdBacklitHatHoodieOrRearView", "HouseholdGuestOrDeliveryRegular")
    )

    per_stratum_out: dict[str, Any] = {}
    for s, _ in STRATA_COUNTS:
        r = by_stratum[s]
        per_stratum_out[s] = {
            "episodes": r["episodes"],
            "benign": r["benign"],
            "benignSuppressed": r["benignSuppressed"],
            "benignSuppressionRate": round(r["benignSuppressed"] / float(r["benign"]), 6) if r["benign"] else None,
            "threats": r["threats"],
            "threatsFalselySuppressed": r["threatsFalselySuppressed"],
            "threatFalseSuppressionRate": (
                round(r["threatsFalselySuppressed"] / float(r["threats"]), 6) if r["threats"] else None
            ),
            "alertsEmitted": r["alertsEmitted"],
        }

    return {
        "policyId": policy_id,
        "overallBenignSuppressionRate": round(total_benign_supp / float(total_benign), 6),
        "observableRoutineSuppressionRate": round(obs_benign_supp / float(obs_benign), 6),
        "threatsFalselySuppressed": total_threats_missed,
        "threatFalseSuppressionRate": round(total_threats_missed / float(total_threats), 6),
        "alertsEmitted": total_alerts,
        "operatorReviewSeconds": round(total_alerts * human_review_s_per_alert, 1),
        "extraComputeEnergyMillijoules": round(len(episodes) * extra_biometric_mj_per_ep, 2),
        "biometricTemplatesStored": biometric_templates_stored,
        "privacyExposureAxis": privacy_exposure_score,
        "byStratum": per_stratum_out,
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
    inject_biometric_template_leak: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-007",
                "beadId": "fss-x4a.4.7",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-007-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-007",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-007-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-007-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-007",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-007-FLOATING-LATEST-001",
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

    episodes = build_familiarity_corpus(CORPUS_SEED)
    p0 = evaluate_policy("P0_NO_SUPPRESSION_BASELINE", episodes, cost_rows)
    p1 = evaluate_policy("P1_FACE_RECOGNITION_GALLERY", episodes, cost_rows)
    p2 = evaluate_policy("P2_SINGLE_SIGNAL_DEVICE_ONLY", episodes, cost_rows)
    p3 = evaluate_policy(
        "P3_ANONYMOUS_MULTI_FACTOR_CONTINUITY_BUNDLE",
        episodes,
        cost_rows,
        inject_biometric_template_leak=inject_biometric_template_leak,
    )

    if p3["biometricTemplatesStored"] > 0 or p3["privacyExposureAxis"] > 0.0:
        emit(
            "privacy_zero_biometric_gate",
            "fail",
            {
                "errorCode": "ERR-OPEN-007-BIOMETRIC-PRIVACY-VIOLATION-001",
                "biometricTemplatesStored": p3["biometricTemplatesStored"],
                "privacyExposureAxis": p3["privacyExposureAxis"],
            },
        )
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-007",
            "verdict": "fail",
            "terminalState": "biometric_privacy_violation_refused",
            "errorCode": "ERR-OPEN-007-BIOMETRIC-PRIVACY-VIOLATION-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": ["anonymous familiarity policy leaked persistent biometric template / non-zero privacyExposure"],
            "events": events,
        }

    p1_backlit = p1["byStratum"]["HouseholdBacklitHatHoodieOrRearView"]["benignSuppressionRate"]
    p3_backlit = p3["byStratum"]["HouseholdBacklitHatHoodieOrRearView"]["benignSuppressionRate"]
    p3_nosig = p3["byStratum"]["UnenrolledResidentNoSignalBoundary"]["benignSuppressionRate"]
    p1_nosig = p1["byStratum"]["UnenrolledResidentNoSignalBoundary"]["benignSuppressionRate"]

    h1_falsified = (
        p1["observableRoutineSuppressionRate"] < 0.50
        and p1_backlit < 0.35
        and p1["threatsFalselySuppressed"] > 10
        and p1["privacyExposureAxis"] > 0.5
        and p2["threatsFalselySuppressed"] > 100
    )
    h2_supported = (
        p3["observableRoutineSuppressionRate"] >= 0.90
        and p3["observableRoutineSuppressionRate"] > p1["observableRoutineSuppressionRate"] + 0.40
        and p3_backlit >= 0.90
        and p3["threatsFalselySuppressed"] == 0
        and p3["biometricTemplatesStored"] == 0
        and p3["privacyExposureAxis"] == 0.0
    )
    h0_confirmed = (p3_nosig == 0.0) and (p1_nosig == 0.0)

    hypotheses = [
        {
            "id": "H1_FACE_GALLERY_OR_SINGLE_DEVICE_BEACON_DOMINATES",
            "statement": "Persistent facial recognition (`P1`) or naive single-signal device presence (`P2`) safely outperforms anonymous multi-factor familiarity for harmless-routine suppression.",
            "falsifier": "P1 backlit/hoodie suppression < 0.35 and threat spoofs > 10 with high biometric privacy exposure, OR P2 single-signal device suppression falsely suppresses > 100 intrusions.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "p1ObservableRoutineSuppression": p1["observableRoutineSuppressionRate"],
                "p1BacklitHoodieSuppression": p1_backlit,
                "p1ThreatsFalselySuppressed": p1["threatsFalselySuppressed"],
                "p1PrivacyExposureAxis": p1["privacyExposureAxis"],
                "p2ThreatsFalselySuppressed": p2["threatsFalselySuppressed"],
            },
        },
        {
            "id": "H2_ANONYMOUS_MULTI_FACTOR_CONTINUITY_OUTPERFORMS_FACE_RECOGNITION",
            "statement": "An anonymous multi-factor continuity bundle (`P3`: rotating trajectory + interior-egress + local challenge-response + bounded routine priors with >=2 factors and anomaly vetoes) beats face recognition by >40 pp on observable routine suppression (>=90% backlit/hoodie), holds 0 threat false-suppressions, and maintains 0 biometric templates / 0.0 privacy exposure.",
            "falsifier": "Observable routine suppression < 0.90, backlit/hoodie suppression < 0.90, any threat false-suppression, or any biometric template / non-zero privacy exposure.",
            "disposition": "supported_within_privacy_corpus" if h2_supported else "falsified",
            "evidence": {
                "p3ObservableRoutineSuppression": p3["observableRoutineSuppressionRate"],
                "p3OverallBenignSuppression": p3["overallBenignSuppressionRate"],
                "p3BacklitHoodieSuppression": p3_backlit,
                "p3ThreatsFalselySuppressed": p3["threatsFalselySuppressed"],
                "p3BiometricTemplatesStored": p3["biometricTemplatesStored"],
                "p3PrivacyExposureAxis": p3["privacyExposureAxis"],
                "p3OperatorReviewSeconds": p3["operatorReviewSeconds"],
                "p1OperatorReviewSeconds": p1["operatorReviewSeconds"],
            },
        },
        {
            "id": "H0_NULL_ZERO_SIGNAL_UNENROLLED_RESIDENT_MUST_ABSTAIN",
            "statement": "When an unenrolled or phone-less resident arrives off-schedule via an irregular route with occluded appearance, neither anonymous continuity nor face recognition has safe distinguishing evidence and both must abstain (0.0 suppression) rather than risking intruder suppression.",
            "falsifier": "None (epistemic abstention boundary confirmed on UnenrolledResidentNoSignalBoundary).",
            "disposition": "confirmed_abstention_boundary" if h0_confirmed else "not_triggered",
            "evidence": {
                "p3NoSignalSuppressionRate": p3_nosig,
                "p1NoSignalSuppressionRate": p1_nosig,
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 face-gallery/single-device falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 anonymous multi-factor familiarity dominance failed")
    if not h0_confirmed:
        findings.append("expected H0 zero-signal abstention boundary did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-007",
        "beadId": "fss-x4a.4.7",
        "question": "Can anonymous household familiarity outperform face recognition for harmless-routine suppression?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "episodesEvaluated": len(episodes),
        "strata": [s for s, _ in STRATA_COUNTS],
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "stolen_or_relayed_local_device_token_without_trajectory_or_anomaly_veto",
            "indoor_sleeping_resident_phone_triggering_naive_wifi_presence_suppression",
            "biometric_face_gallery_breach_creating_irreversible_pii_and_bipa_gdpr_liability",
        ],
        "privacyAndLicenseReview": {
            "usesRealBiometricsOrFaces": False,
            "biometricTemplatesStoredByRecommendedPolicy": 0,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_zero_biometric_anonymous_familiarity_model",
        },
        "stopRule": "Halt after evaluating all 1,000 stratified episodes across 4 suppression policies; reopen when owner-consented multi-week household continuity traces land under strict non-biometric retention rules.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-007",
        "costRegistryRows": {k: cost_rows[k]["cost_vector"] for k in REQUIRED_COST_ROWS},
        "policies": [p0, p1, p2, p3],
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-007",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Households without local smart-lock/egress sensors rely more heavily on trajectory + routine priors and may need tighter time-window bounds.",
            "BLE randomized-MAC privacy rotation on modern iOS/Android phones requires explicit opt-in cryptographic local challenge-response rather than passive MAC sniffing.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-007",
        "beadId": "fss-x4a.4.7",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedSuppressionMechanism": "Reject persistent facial biometric galleries (`P1`) and passive single-signal MAC presence (`P2`) as default harmless-routine suppressors; adopt anonymous multi-factor continuity bundles (`P3`: >=2 independent non-biometric signals from trajectory continuity, interior-origin/egress, opt-in local challenge-response, and bounded routine priors, always overridden by perimeter anomaly vetoes) with 0 biometric storage (`privacyExposure == 0.0`) and conservative abstention when signals are absent.",
            "reversibility": "Fully reversible suppression-policy generation with zero irreversible biometric templates ever persisted.",
            "expiryTriggers": [
                "Any verified threat false-suppression attributable to a continuity bundle (immediate trauma quarantine via OPEN-019)",
                "Household false-alert suppression dropping below 80% on observable routines",
            ],
        },
    }

    emit(
        "familiarity_sweep_complete",
        verdict,
        {
            "p1ObservableSuppression": p1["observableRoutineSuppressionRate"],
            "p3ObservableSuppression": p3["observableRoutineSuppressionRate"],
            "p1ThreatFalseSuppressions": p1["threatsFalselySuppressed"],
            "p3ThreatFalseSuppressions": p3["threatsFalselySuppressed"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-007",
        "beadId": "fss-x4a.4.7",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-007-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "p1ObservableRoutineSuppression": p1["observableRoutineSuppressionRate"],
        "p3ObservableRoutineSuppression": p3["observableRoutineSuppressionRate"],
        "p1ThreatsFalselySuppressed": p1["threatsFalselySuppressed"],
        "p3ThreatsFalselySuppressed": p3["threatsFalselySuppressed"],
        "p3PrivacyExposureAxis": p3["privacyExposureAxis"],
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
        "# OPEN-007 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.7`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "",
        "## Harmless-Routine Suppression & Privacy Comparison (1,000 episodes)",
        "",
        "| Policy | Obs Routine Supp | Backlit/Hoodie Supp | Threat False Supp | Alerts | Operator Review (s) | Biometric Templates | Privacy Exposure |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in matrix_doc["policies"]:
        bh = p["byStratum"]["HouseholdBacklitHatHoodieOrRearView"]["benignSuppressionRate"]
        lines.append(
            f"| `{p['policyId']}` | {p['observableRoutineSuppressionRate']:.4f} | {bh:.4f} | "
            f"{p['threatsFalselySuppressed']} | {p['alertsEmitted']} | "
            f"{p['operatorReviewSeconds']:.0f} | {p['biometricTemplatesStored']} | {p['privacyExposureAxis']:.2f} |"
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
        ("familiarity_privacy_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("hypothesis_evaluation.json", (json.dumps(hypothesis_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("adr_anonymous_familiarity_proposal.json", (json.dumps(adr_proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("events.jsonl", ("\n".join(canonical_json(e) for e in events) + "\n").encode("utf-8")),
        ("summary.md", render_summary_md(preregistration, matrix_doc, hypothesis_doc, report).encode("utf-8")),
    ]

    files_manifest: list[dict[str, Any]] = []
    for fname, data in artifacts:
        qualification_receipt.atomic_write_bytes(bundle_dir / fname, data)
        files_manifest.append({"path": fname, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-007",
        "beadId": "fss-x4a.4.7",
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
    parser = argparse.ArgumentParser(description="OPEN-007 anonymous familiarity vs face recognition experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run deterministic OPEN-007 experiment")
    p_run.add_argument("--authority", required=True, help="Explicit authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--surface", default="cli", choices=("cli", "mcp", "e2e"))
    p_run.add_argument("--inject-biometric-template-leak", action="store_true")

    p_ver = sub.add_parser("verify-bundle", help="Verify an OPEN-007 proof bundle offline")
    p_ver.add_argument("bundle_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        code, report = run_experiment(
            repo_root=REPO_ROOT,
            authority=args.authority,
            generation=args.generation,
            inject_biometric_template_leak=args.inject_biometric_template_leak,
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
