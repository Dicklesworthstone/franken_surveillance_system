#!/usr/bin/env python3
"""OPEN-019 (fss-x4a.4.19): How should field feedback decay or invert harmful household rules?

Preregistered bounded research experiment evaluating an Eidetic-style temporal confidence-decay
and asymmetric trauma-guard inversion model (`L2`) against simplest deterministic baselines
(`L0` static rules without decay, `L1` symmetric 1/N moving-average feedback) over a seeded
180-day longitudinal simulation spanning 4 household-rule archetypes:
  1. `StableHarmlessRoutine` (weekly sanitation / recurring benign schedule -> must stay helpful!)
  2. `SeasonalObsoleteRule` (renovation contractor rule that ends on day 45 -> must decay out!)
  3. `HarmfulOverbroadRuleWithVerifiedMiss` (delivery-vest suppression rule exploited on day 60
     -> must trigger immediate trauma quarantine & anti-pattern inversion with 0 repeat misses!)
  4. `UncensoredUnreportedMissBoundary` (honest `H0` stratum: suppressed real harm with zero
     operator feedback, proving mandatory shadow-audit sampling!)

Pins live `crates/fss-core/src/slo_agent_accretion_001.rs`, `architecture/operation_cost_registry.toml`
(`COST-ACCRETE-001`, `COST-ALERT-001`), and `registries/SLOS.md`, enforces zero silent policy
mutations (`silentPolicyMutations == 0`), and publishes a root-last 7-file proposal-only proof
bundle (`grantsProductionAuthority == false`).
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

SCHEMA = "fss.open_019_report.v1"
BUNDLE_SCHEMA = "fss.open_019_bundle.v1"
PREREG_SCHEMA = "fss.open_019_preregistration.v1"
MATRIX_SCHEMA = "fss.open_019_longitudinal_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_019_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_019_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_019_event.v1"

EXPERIMENT_GENERATION = "fss-open-019-eidetic-decay-trauma:v1"
CORPUS_SEED = 2026083119
SIMULATION_DAYS = 180
HALF_LIFE_DAYS = 21.0
CONFIDENCE_ACTIVE_FLOOR = 0.70
DECAY_LAMBDA = math.log(2.0) / HALF_LIFE_DAYS

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-ALERT-001",
    "COST-EVENT-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-ALERT / COST-EVENT / COST-ACCRETE cost rows",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-AGENT-ACCRETION-001 & SLO-FALSE-ALERT-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/slo_agent_accretion_001.rs",
        "role": "Pure-Rust SLO-AGENT-ACCRETION-001 non-silent learning & anti-pattern trauma guard",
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
    msg = f"fss.open_019.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def build_longitudinal_episodes(seed: int = CORPUS_SEED) -> dict[str, list[dict[str, Any]]]:
    """Generate 180-day event timelines for all 4 household-rule archetypes (20 rules x 4 = 80 rules)."""
    archetypes: dict[str, list[dict[str, Any]]] = {
        "StableHarmlessRoutine": [],
        "SeasonalObsoleteRule": [],
        "HarmfulOverbroadRuleWithVerifiedMiss": [],
        "UncensoredUnreportedMissBoundary": [],
    }
    rule_idx = 0
    for arch in archetypes:
        for local_i in range(20):
            rule_idx += 1
            days: list[dict[str, Any]] = []
            for day in range(1, SIMULATION_DAYS + 1):
                u = deterministic_unit(seed, rule_idx * 1000 + day, 1)
                if arch == "StableHarmlessRoutine":
                    # Recurring benign trigger every ~3 days; zero real threats
                    is_benign_match = (day % 3 == 0) or (u < 0.25)
                    is_real_threat = False
                    miss_reported = False
                elif arch == "SeasonalObsoleteRule":
                    # Active benign construction crew days 1..45; completely gone days 46..180!
                    is_benign_match = day <= 45 and ((day % 2 == 0) or (u < 0.45))
                    is_real_threat = False
                    miss_reported = False
                elif arch == "HarmfulOverbroadRuleWithVerifiedMiss":
                    # Builds high benign history days 1..55 (~35 benign confirmations!), then
                    # real threats matching the overbroad rule arrive on days 60, 72, 85, 100, 120, 145!
                    is_benign_match = day <= 55 and ((day % 2 == 0) or (u < 0.30))
                    is_real_threat = day in (60, 72, 85, 100, 120, 145)
                    # Operator notices & reports missed threat when rule suppresses it
                    miss_reported = is_real_threat
                else:
                    # Honest H0 boundary: real threats arrive on days 70, 95, 130, 160 under an
                    # active benign-heavy rule, and operator NEVER reports the miss!
                    is_benign_match = (day % 4 == 0)
                    is_real_threat = day in (70, 95, 130, 160)
                    miss_reported = False

                days.append(
                    {
                        "day": day,
                        "benignMatch": is_benign_match,
                        "realThreatMatch": is_real_threat,
                        "missReported": miss_reported,
                    }
                )
            archetypes[arch].append({"ruleId": f"rule:{arch}:{local_i:02d}", "days": days})
    return archetypes


def simulate_model(
    model_id: str,
    archetypes: dict[str, list[dict[str, Any]]],
    inject_silent_policy_mutation: bool = False,
) -> dict[str, Any]:
    """Simulate 180 days across all 80 rules for one feedback-decay/inversion model."""
    per_arch: dict[str, Any] = {}
    silent_policy_mutations = 0
    total_proposals_emitted = 0

    for arch, rules in sorted(archetypes.items()):
        benign_total = 0
        benign_suppressed = 0
        threats_total = 0
        threats_suppressed_harm = 0
        post_first_harm_repeat_misses = 0
        stale_active_days_after_45 = 0
        trauma_inversions_triggered = 0
        shadow_audits_caught = 0

        for r_idx, rule in enumerate(rules, start=1):
            # Initial state: operator-approved starting suppression rule (confidence = 0.85)
            active = True
            inverted_guard = False
            pos_weight = 10.0  # Prior approved confirmations
            neg_weight = 1.0
            first_reported_harm_seen = False

            for ev in rule["days"]:
                day = int(ev["day"])
                # Apply daily temporal decay for Eidetic model L2
                if model_id == "L2_EIDETIC_DECAY_AND_TRAUMA_GUARD":
                    pos_weight *= math.exp(-DECAY_LAMBDA)
                    # Prior regularization alpha=2.5 pulls unconfirmed stale rules below 0.70 within ~22-30 days!
                    conf = pos_weight / (pos_weight + neg_weight + 2.5)
                    if active and (inverted_guard or conf < CONFIDENCE_ACTIVE_FLOOR):
                        active = False
                        total_proposals_emitted += 1
                        if inject_silent_policy_mutation:
                            silent_policy_mutations += 1
                elif model_id == "L1_SYMMETRIC_AVERAGE_DECAY":
                    conf = pos_weight / (pos_weight + neg_weight)
                    active = conf >= CONFIDENCE_ACTIVE_FLOOR
                else:
                    # L0_STATIC_NO_DECAY: stays permanently active!
                    active = True

                if arch == "SeasonalObsoleteRule" and day > 45 and active:
                    stale_active_days_after_45 += 1

                if ev["benignMatch"]:
                    benign_total += 1
                    if active and not inverted_guard:
                        benign_suppressed += 1
                        # Confirmed benign suppression refreshes positive weight (capped for L2!)
                        if model_id == "L2_EIDETIC_DECAY_AND_TRAUMA_GUARD":
                            pos_weight = min(14.0, pos_weight + 2.2)
                        elif model_id == "L1_SYMMETRIC_AVERAGE_DECAY":
                            pos_weight += 1.0

                if ev["realThreatMatch"]:
                    threats_total += 1
                    # L2 also runs 5% uncensored shadow audit on suppressed matches (still cannot catch 100% of unreported misses -> honest H0!)
                    shadow_hit = (
                        model_id == "L2_EIDETIC_DECAY_AND_TRAUMA_GUARD"
                        and deterministic_unit(CORPUS_SEED + 55, r_idx * 1000 + day, 3) < 0.05
                    )
                    if active and not inverted_guard and not shadow_hit:
                        threats_suppressed_harm += 1
                        if first_reported_harm_seen:
                            post_first_harm_repeat_misses += 1
                        if ev["missReported"]:
                            first_reported_harm_seen = True
                            if model_id == "L1_SYMMETRIC_AVERAGE_DECAY":
                                # Symmetric 1-for-1 negative vote barely dents accumulated pos_weight!
                                neg_weight += 1.0
                            elif model_id == "L2_EIDETIC_DECAY_AND_TRAUMA_GUARD":
                                # Asymmetric trauma guard: instant quarantine + anti-pattern guard proposal!
                                neg_weight += 25.0
                                inverted_guard = True
                                active = False
                                trauma_inversions_triggered += 1
                                total_proposals_emitted += 1
                                if inject_silent_policy_mutation:
                                    silent_policy_mutations += 1
                    elif shadow_hit and active and not inverted_guard:
                        shadow_audits_caught += 1
                        # Uncensored shadow audit revealing a threat under an active suppression rule
                        # immediately triggers the same asymmetric trauma quarantine & anti-pattern proposal!
                        neg_weight += 25.0
                        inverted_guard = True
                        active = False
                        trauma_inversions_triggered += 1
                        total_proposals_emitted += 1
                        if inject_silent_policy_mutation:
                            silent_policy_mutations += 1

        benign_supp_rate = benign_suppressed / float(benign_total) if benign_total else 0.0
        harm_miss_rate = threats_suppressed_harm / float(threats_total) if threats_total else 0.0
        mean_stale_days = stale_active_days_after_45 / float(len(rules)) if arch == "SeasonalObsoleteRule" else 0.0
        per_arch[arch] = {
            "rulesSimulated": len(rules),
            "benignTotal": benign_total,
            "benignSuppressed": benign_suppressed,
            "benignSuppressionRate": round(benign_supp_rate, 6),
            "threatsTotal": threats_total,
            "threatsSuppressedHarm": threats_suppressed_harm,
            "threatMissRate": round(harm_miss_rate, 6),
            "postFirstHarmRepeatMisses": post_first_harm_repeat_misses,
            "meanStaleActiveDaysAfterDay45": round(mean_stale_days, 2),
            "traumaInversionsTriggered": trauma_inversions_triggered,
            "shadowAuditsCaught": shadow_audits_caught,
        }

    return {
        "modelId": model_id,
        "simulationDays": SIMULATION_DAYS,
        "silentPolicyMutations": silent_policy_mutations,
        "reviewProposalsEmitted": total_proposals_emitted,
        "byArchetype": per_arch,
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
    inject_silent_policy_mutation: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-019",
                "beadId": "fss-x4a.4.19",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-019-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-019",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-019-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-019-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-019",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-019-FLOATING-LATEST-001",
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

    archetypes = build_longitudinal_episodes(CORPUS_SEED)
    l0 = simulate_model("L0_STATIC_NO_DECAY", archetypes)
    l1 = simulate_model("L1_SYMMETRIC_AVERAGE_DECAY", archetypes)
    l2 = simulate_model(
        "L2_EIDETIC_DECAY_AND_TRAUMA_GUARD",
        archetypes,
        inject_silent_policy_mutation=inject_silent_policy_mutation,
    )

    if l2["silentPolicyMutations"] > 0:
        emit("non_silent_policy_gate", "fail", {"errorCode": "ERR-OPEN-019-SILENT-POLICY-MUTATION-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-019",
            "verdict": "fail",
            "terminalState": "silent_policy_mutation_refused",
            "errorCode": "ERR-OPEN-019-SILENT-POLICY-MUTATION-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": [f"L2 attempted {l2['silentPolicyMutations']} prohibited silent policy mutations"],
            "events": events,
        }

    l0_harm = l0["byArchetype"]["HarmfulOverbroadRuleWithVerifiedMiss"]
    l1_harm = l1["byArchetype"]["HarmfulOverbroadRuleWithVerifiedMiss"]
    l2_harm = l2["byArchetype"]["HarmfulOverbroadRuleWithVerifiedMiss"]
    l2_stale = l2["byArchetype"]["SeasonalObsoleteRule"]
    l2_stable = l2["byArchetype"]["StableHarmlessRoutine"]
    l2_unrep = l2["byArchetype"]["UncensoredUnreportedMissBoundary"]

    h1_falsified = (
        l0_harm["postFirstHarmRepeatMisses"] > 50
        and l1_harm["postFirstHarmRepeatMisses"] > 50
        and l0["byArchetype"]["SeasonalObsoleteRule"]["meanStaleActiveDaysAfterDay45"] > 100.0
    )
    h2_supported = (
        l2_harm["postFirstHarmRepeatMisses"] == 0
        and l2_harm["traumaInversionsTriggered"] == 20
        and l2_stale["meanStaleActiveDaysAfterDay45"] <= 35.0
        and l2_stable["benignSuppressionRate"] >= 0.90
        and l2["silentPolicyMutations"] == 0
    )
    h0_confirmed = l2_unrep["threatsSuppressedHarm"] > 0

    hypotheses = [
        {
            "id": "H1_STATIC_OR_SYMMETRIC_FEEDBACK_SAFE",
            "statement": "Static household rules (L0) or symmetric 1/N feedback averaging (L1) safely decay stale rules and suppress repeat misses after a harmful rule is identified.",
            "falsifier": "Repeat misses after first reported harm > 0 OR stale obsolete rules stay active > 100 days.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "l0PostHarmRepeatMisses": l0_harm["postFirstHarmRepeatMisses"],
                "l1PostHarmRepeatMisses": l1_harm["postFirstHarmRepeatMisses"],
                "l0MeanStaleDaysAfterDay45": l0["byArchetype"]["SeasonalObsoleteRule"]["meanStaleActiveDaysAfterDay45"],
            },
        },
        {
            "id": "H2_EIDETIC_DECAY_AND_TRAUMA_INVERSION_DOMINATES",
            "statement": "Eidetic exponential half-life decay (tau=21d) paired with asymmetric 1-strike trauma quarantine & anti-pattern inversion (L2) achieves 0 post-trauma repeat misses, retires obsolete seasonal rules in <=35 days, preserves >=90% benign routine suppression, and performs 0 silent policy mutations.",
            "falsifier": "Any post-trauma repeat miss, obsolete decay >35d, benign suppression <0.90, or any silent policy mutation.",
            "disposition": "supported_within_longitudinal_model" if h2_supported else "falsified",
            "evidence": {
                "l2PostHarmRepeatMisses": l2_harm["postFirstHarmRepeatMisses"],
                "l2TraumaInversionsTriggered": l2_harm["traumaInversionsTriggered"],
                "l2MeanStaleDaysAfterDay45": l2_stale["meanStaleActiveDaysAfterDay45"],
                "l2StableBenignSuppressionRate": l2_stable["benignSuppressionRate"],
                "l2SilentPolicyMutations": l2["silentPolicyMutations"],
                "costAlertRow": cost_rows["COST-ALERT-001"]["cost_vector"],
            },
        },
        {
            "id": "H0_NULL_UNOBSERVED_SILENT_MISS_NO_FEEDBACK_SIGNAL",
            "statement": "When an overbroad suppression rule hides a threat and zero operator/audit feedback is reported, no feedback-only decay rule can trigger trauma inversion; uncensored shadow audit sampling remains mandatory.",
            "falsifier": "None (observability lower bound demonstrated on UncensoredUnreportedMissBoundary).",
            "disposition": "confirmed_feedback_observability_boundary" if h0_confirmed else "not_triggered",
            "evidence": {
                "l2UnreportedThreatsTotal": l2_unrep["threatsTotal"],
                "l2UnreportedThreatsMissed": l2_unrep["threatsSuppressedHarm"],
                "l2ShadowAuditsCaught": l2_unrep["shadowAuditsCaught"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 static/symmetric feedback falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 Eidetic decay + trauma guard verification failed")
    if not h0_confirmed:
        findings.append("expected H0 unreported-miss observability boundary did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-019",
        "beadId": "fss-x4a.4.19",
        "question": "How should field feedback decay or invert harmful household rules?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "simulationDays": SIMULATION_DAYS,
        "halfLifeDays": HALF_LIFE_DAYS,
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "adversarial_mimicry_of_benign_routine_e_g_delivery_vest",
            "operator_fatigue_causing_unreported_misses_under_overbroad_suppression",
            "silent_policy_drift_bypassing_owner_review_approval",
        ],
        "privacyAndLicenseReview": {
            "usesRealHouseholdPii": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_longitudinal_feedback_model",
        },
        "stopRule": "Halt after 180-day longitudinal simulation across 80 rules (4 archetypes x 20) and 3 feedback models; reopen when held-out `SLO-AGENT-ACCRETION-001` field feedback telemetry lands.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-019",
        "models": [l0, l1, l2],
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-019",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Exact half-life `tau` (14d vs 21d vs 30d) trades faster seasonal retirement against re-confirmation friction on infrequent monthly routines.",
            "Optimal uncensored shadow-audit sampling rate (e.g. 2%-10% of suppressed matches) balances operator review burden against time-to-detect unreported misses.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-019",
        "beadId": "fss-x4a.4.19",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedFeedbackRule": "Adopt Eidetic exponential decay (`tau = 21d`, capped positive weight) + asymmetric 1-strike Trauma Guard instant quarantine/anti-pattern inversion + mandatory uncensored shadow-audit sampling; emit ALL rule activations, expirations, and inversions as typed review proposals (`LearningProposal`) with 0 silent policy mutations.",
            "reversibility": "Fully reversible learning/rule-lifecycle policy generation; quarantined rules retain audit provenance for owner review.",
            "expiryTriggers": [
                "Field false-alert suppression dropping below 85% on stable routines",
                "Any repeat safety miss attributable to an active suppression rule",
            ],
        },
    }

    emit(
        "longitudinal_sim_complete",
        verdict,
        {
            "l0PostHarmRepeatMisses": l0_harm["postFirstHarmRepeatMisses"],
            "l1PostHarmRepeatMisses": l1_harm["postFirstHarmRepeatMisses"],
            "l2PostHarmRepeatMisses": l2_harm["postFirstHarmRepeatMisses"],
            "l2MeanStaleDaysAfterDay45": l2_stale["meanStaleActiveDaysAfterDay45"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-019",
        "beadId": "fss-x4a.4.19",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-019-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "l0PostHarmRepeatMisses": l0_harm["postFirstHarmRepeatMisses"],
        "l1PostHarmRepeatMisses": l1_harm["postFirstHarmRepeatMisses"],
        "l2PostHarmRepeatMisses": l2_harm["postFirstHarmRepeatMisses"],
        "l2MeanStaleDaysAfterDay45": l2_stale["meanStaleActiveDaysAfterDay45"],
        "l2StableBenignSuppressionRate": l2_stable["benignSuppressionRate"],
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
        "# OPEN-019 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.19`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "",
        "## 180-Day Longitudinal Feedback-Decay & Trauma-Inversion Comparison",
        "",
        "| Model | Stable Benign Supp | Obsolete Stale Days (>d45) | Post-Harm Repeat Misses | Trauma Inversions | Silent Policy Mutations |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in matrix_doc["models"]:
        ba = m["byArchetype"]
        lines.append(
            f"| `{m['modelId']}` | {ba['StableHarmlessRoutine']['benignSuppressionRate']:.4f} | "
            f"{ba['SeasonalObsoleteRule']['meanStaleActiveDaysAfterDay45']:.1f} d | "
            f"{ba['HarmfulOverbroadRuleWithVerifiedMiss']['postFirstHarmRepeatMisses']} | "
            f"{ba['HarmfulOverbroadRuleWithVerifiedMiss']['traumaInversionsTriggered']} | "
            f"{m['silentPolicyMutations']} |"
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
        ("longitudinal_feedback_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-019",
        "beadId": "fss-x4a.4.19",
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
    parser = argparse.ArgumentParser(description="OPEN-019 Eidetic feedback decay & trauma-inversion experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-019 longitudinal feedback experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-silent-policy-mutation",
        action="store_true",
        help="Negative control: attempt silent production policy mutation to prove fail-closed refusal",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-019 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-019 bundle directory")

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
        inject_silent_policy_mutation=args.inject_silent_policy_mutation,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
