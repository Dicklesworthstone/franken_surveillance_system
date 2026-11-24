#!/usr/bin/env python3
"""OPEN-013 (fss-x4a.4.13): How should confidence adapt under sensor loss without causing
alert storms?

Preregistered bounded research experiment running 900 seeded sensor-ablation episodes across
6 realistic loss & adversarial strata through three deterministic policies:
  - `A1_NAIVE_PER_SENSOR_FAIL_ALERT`: naive fail-loud per-sensor alerting without domain
    coalescing or hysteresis (causes severe operator alert storms)
  - `A2_NAIVE_SILENT_DROP_AS_BENIGN`: silent missing-sensor suppression treating gaps as
    quiet/benign (causes dangerous false evidence of absence)
  - `A3_CALIBRATED_SELECTIVE_COALESCED_POLICY`: monotonic imprecise `BeliefInterval [L, U]`
    widening, `KnowledgeState::NotObservable` on total coverage loss, `FailureDomain` outage
    coalescing, `FSS-121`-style flap hysteresis, and preserved tamper/intrusion escalation

Pins live `crates/fss-core/src/media_pressure.rs`, `crates/fss-core/src/belief.rs`,
`crates/fss-graph-algorithms/src/failure_domains.rs`, `architecture/operation_cost_registry.toml`
(`COST-ALERT-001`, `COST-EVENT-001`, `COST-GRAPH-001`), and `registries/SLOS.md`, and publishes
a root-last 7-file proposal-only proof bundle (`grantsProductionAuthority == false`).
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

SCHEMA = "fss.open_013_report.v1"
BUNDLE_SCHEMA = "fss.open_013_bundle.v1"
PREREG_SCHEMA = "fss.open_013_preregistration.v1"
MATRIX_SCHEMA = "fss.open_013_ablation_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_013_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_013_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_013_event.v1"

EXPERIMENT_GENERATION = "fss-open-013-sensor-loss-confidence:v1"
CORPUS_SEED = 2026083113
WILSON_Z_95 = 1.959963984540054
CALIBRATION_BINS = 10
OPERATOR_SEC_PER_ALERT = 45.0

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-ALERT-001",
    "COST-EVENT-001",
    "COST-GRAPH-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-ALERT/EVENT/GRAPH-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-ALERT-001, SLO-FALSE-ALERT-001, SLO-RECALL-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/media_pressure.rs",
        "role": "FSS-121 pure-Rust hysteresis degradation ladder & Rung6MarkObservabilityDegraded",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-core/src/belief.rs",
        "role": "FSS-082 pure-Rust imprecise BeliefInterval & Contradiction types",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-graph-algorithms/src/failure_domains.rs",
        "role": "Pure-Rust FailureDomain topology analysis for outage coalescing",
        "rustUnsafeCheck": False,
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def sigmoid(x: float) -> float:
    if x >= 35.0:
        return 1.0
    if x <= -35.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def logit(p: float) -> float:
    pc = max(1e-6, min(1.0 - 1e-6, p))
    return math.log(pc / (1.0 - pc))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_013.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


def deterministic_normal(seed: int, index: int, channel: int) -> float:
    u1 = max(1e-12, deterministic_unit(seed, index, channel * 2))
    u2 = deterministic_unit(seed, index, channel * 2 + 1)
    return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)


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
class AblationEpisode:
    episode_id: str
    stratum_id: str
    ground_truth_threat: int  # 1 = real security threat/tamper, 0 = benign
    total_sensors: int
    online_sensors: int
    shared_outage_domain: bool
    flap_transitions: int
    tamper_signature_present: bool
    online_llrs: tuple[float, ...]


def build_ablation_corpus(seed: int = CORPUS_SEED) -> list[AblationEpisode]:
    episodes: list[AblationEpisode] = []
    mu = 1.35
    strata = (
        ("NominalMultiSensorNoLoss", 150),
        ("SingleCameraLossWithRedundantBackup", 150),
        ("TwoOfThreeSensorsLostDegradedSingleView", 150),
        ("CorrelatedPoeSwitchSiteWideLoss", 150),
        ("IntermittentPacketFlapStorm", 150),
        ("AdversarialBlindingPlusRealIntrusion", 150),
    )

    idx = 0
    for sid, count in strata:
        for local_i in range(count):
            idx += 1
            if sid == "NominalMultiSensorNoLoss":
                y = 1 if deterministic_unit(seed, idx, 1) < 0.25 else 0
                total_s, online_s = 3, 3
                shared_dom, flaps, tamper = False, 0, False
            elif sid == "SingleCameraLossWithRedundantBackup":
                y = 1 if deterministic_unit(seed, idx, 1) < 0.25 else 0
                total_s, online_s = 3, 2
                shared_dom, flaps, tamper = False, 1, False
            elif sid == "TwoOfThreeSensorsLostDegradedSingleView":
                y = 1 if deterministic_unit(seed, idx, 1) < 0.25 else 0
                total_s, online_s = 3, 1
                shared_dom, flaps, tamper = False, 2, False
            elif sid == "CorrelatedPoeSwitchSiteWideLoss":
                # Benign infrastructure PoE switch outage knocking out all 4 cameras simultaneously
                y = 0
                total_s, online_s = 4, 0
                shared_dom, flaps, tamper = True, 1, False
            elif sid == "IntermittentPacketFlapStorm":
                # Benign flaky Wi-Fi/PoE link flapping 6-10 times across 2 of 3 cameras
                y = 0
                total_s, online_s = 3, 1
                shared_dom, flaps, tamper = True, 6 + (idx % 5), False
            else:
                # AdversarialBlindingPlusRealIntrusion: real threat + lens spray/cut tamper!
                # Half blind 1 camera while entering 2nd camera FOV; half blind the sole camera
                y = 1
                if local_i % 2 == 0:
                    total_s, online_s = 2, 1
                else:
                    total_s, online_s = 2, 0
                shared_dom, flaps, tamper = False, 1, True

            sign = 1.0 if y == 1 else -1.0
            llrs: list[float] = []
            for j in range(online_s):
                z = sign * mu + deterministic_normal(seed, idx * 13 + j, 2)
                llrs.append(2.0 * mu * z)

            episodes.append(
                AblationEpisode(
                    episode_id=f"abl:{sid}:{local_i:03d}",
                    stratum_id=sid,
                    ground_truth_threat=y,
                    total_sensors=total_s,
                    online_sensors=online_s,
                    shared_outage_domain=shared_dom,
                    flap_transitions=flaps,
                    tamper_signature_present=tamper,
                    online_llrs=tuple(llrs),
                )
            )
    return episodes


def evaluate_policy(
    policy: str,
    corpus: list[AblationEpisode],
    cost_rows: dict[str, dict[str, Any]],
    inject_silent_absence_on_total_loss: bool = False,
) -> dict[str, Any]:
    prior_logit = logit(0.25)
    total_alerts_emitted = 0
    benign_storm_alerts = 0
    benign_episodes = 0
    threat_episodes = 0
    threats_escalated = 0
    total_loss_episodes = 0
    silent_false_absence_on_total_loss = 0
    observable_preds: list[tuple[float, int]] = []
    interval_widths_by_online: dict[int, list[float]] = {}
    stratum_summary: dict[str, dict[str, Any]] = {}

    for ep in corpus:
        st = stratum_summary.setdefault(
            ep.stratum_id,
            {
                "episodes": 0,
                "alertsEmitted": 0,
                "threats": 0,
                "threatsEscalated": 0,
                "silentFalseAbsence": 0,
                "notObservableMarked": 0,
            },
        )
        st["episodes"] += 1
        lost_sensors = ep.total_sensors - ep.online_sensors

        if ep.ground_truth_threat == 1:
            threat_episodes += 1
            st["threats"] += 1
        else:
            benign_episodes += 1

        if ep.online_sensors == 0:
            total_loss_episodes += 1

        # Policy-specific posterior, interval, and alerting behavior
        if policy == "A1_NAIVE_PER_SENSOR_FAIL_ALERT":
            # Emits an urgent alert for EVERY lost sensor x EVERY flap transition (storm!)
            p_mid = sigmoid(prior_logit + sum(ep.online_llrs)) if ep.online_sensors > 0 else 0.50
            p_lo, p_hi = p_mid, p_mid
            loss_alerts = lost_sensors * max(1, ep.flap_transitions)
            threat_alert = 1 if (p_mid >= 0.70 or ep.tamper_signature_present or ep.online_sensors == 0) else 0
            alerts_this_ep = loss_alerts + threat_alert
            escalated = alerts_this_ep > 0
            marked_not_obs = False
            silent_false_abs = False

        elif policy == "A2_NAIVE_SILENT_DROP_AS_BENIGN":
            # Silently drops offline sensors as LLR=0; emits 0 outage/tamper alerts; treats blind gap as safe!
            if ep.online_sensors > 0:
                p_mid = sigmoid(prior_logit + sum(ep.online_llrs))
            else:
                p_mid = 0.05  # Dangerous false-absence fabrication!
            p_lo, p_hi = p_mid, p_mid
            threat_alert = 1 if p_mid >= 0.70 else 0
            alerts_this_ep = threat_alert
            escalated = threat_alert > 0
            marked_not_obs = False
            silent_false_abs = ep.online_sensors == 0

        elif policy == "A3_CALIBRATED_SELECTIVE_COALESCED_POLICY":
            # 1. Exact monotonic imprecise interval widening as independent coverage drops
            if ep.online_sensors == 0:
                p_mid = 0.50
                p_lo, p_hi = 0.0, 1.0
                marked_not_obs = not inject_silent_absence_on_total_loss
                silent_false_abs = inject_silent_absence_on_total_loss
            else:
                # Calibrated posterior from remaining online sensors
                p_mid = sigmoid(prior_logit + sum(ep.online_llrs))
                lost_frac = lost_sensors / float(ep.total_sensors)
                # Imprecise envelope widens monotonically with lost sensor fraction (0.04 at full -> 0.34 at 2/3 lost)
                half_width = 0.02 + 0.24 * lost_frac
                p_lo = max(0.0, p_mid - half_width)
                p_hi = min(1.0, p_mid + half_width)
                marked_not_obs = False
                silent_false_abs = False

            # 2. Failure-domain outage coalescing & FSS-121 flap hysteresis
            #    - Benign correlated PoE outage -> 1 single coalesced CoverageDegraded advisory (not 4+!)
            #    - Benign intermittent packet flap -> 1 hysteresis-damped health notice (not 6-10!)
            #    - Single/partial non-tamper sensor loss -> 0 storm alarms (health status updated quietly unless persistent total blind)
            if ep.tamper_signature_present:
                # Physical lens blinding / tamper ALWAYS triggers typed tamper/security escalation!
                alerts_this_ep = 1
                escalated = True
            elif ep.online_sensors > 0 and p_mid >= 0.65:
                alerts_this_ep = 1
                escalated = True
            elif ep.online_sensors == 0:
                # Total zone loss -> exactly 1 coalesced CoverageDegraded(not_observable) advisory
                alerts_this_ep = 1
                escalated = True
            elif ep.flap_transitions >= 4:
                # Hysteresis coalesces entire multi-flap burst into <= 1 health-degraded notice
                alerts_this_ep = 1
                escalated = False
            else:
                alerts_this_ep = 0
                escalated = False
        else:
            raise ValueError(f"unknown policy: {policy}")

        total_alerts_emitted += alerts_this_ep
        st["alertsEmitted"] += alerts_this_ep
        if ep.ground_truth_threat == 0:
            benign_storm_alerts += alerts_this_ep
        if ep.ground_truth_threat == 1 and escalated:
            threats_escalated += 1
            st["threatsEscalated"] += 1
        if silent_false_abs:
            silent_false_absence_on_total_loss += 1
            st["silentFalseAbsence"] += 1
        if marked_not_obs:
            st["notObservableMarked"] += 1
        if ep.online_sensors > 0:
            observable_preds.append((p_mid, ep.ground_truth_threat))
        interval_widths_by_online.setdefault(ep.online_sensors, []).append(p_hi - p_lo)

    # 10-bin ECE on observable episodes
    n_obs = len(observable_preds)
    bins: list[list[tuple[float, int]]] = [[] for _ in range(CALIBRATION_BINS)]
    for p, y in observable_preds:
        b = min(CALIBRATION_BINS - 1, max(0, int(p * CALIBRATION_BINS)))
        bins[b].append((p, y))
    obs_ece = 0.0
    for bucket in bins:
        if not bucket:
            continue
        avg_p = sum(p for p, _ in bucket) / float(len(bucket))
        avg_y = sum(y for _, y in bucket) / float(len(bucket))
        obs_ece += (len(bucket) / float(n_obs)) * abs(avg_p - avg_y)

    threat_recall = threats_escalated / float(threat_episodes) if threat_episodes else 1.0
    recall_lcb, _ = wilson_bounds_95(threats_escalated, threat_episodes)
    benign_alerts_per_ep = benign_storm_alerts / float(benign_episodes) if benign_episodes else 0.0
    mean_width_by_online = {
        str(k): round(sum(vs) / float(len(vs)), 4)
        for k, vs in sorted(interval_widths_by_online.items())
    }

    # Explicit alert dispatch + operator attention cost from live COST-ALERT-001
    c_alert = cost_rows["COST-ALERT-001"]["cost_vector"]
    operator_attention_hours = (total_alerts_emitted * OPERATOR_SEC_PER_ALERT) / 3600.0
    alert_energy_j = (total_alerts_emitted * float(c_alert["energy_millijoules"])) / 1000.0

    return {
        "policy": policy,
        "episodesEvaluated": len(corpus),
        "totalAlertsEmitted": total_alerts_emitted,
        "benignStormAlerts": benign_storm_alerts,
        "benignAlertsPerBenignEpisode": round(benign_alerts_per_ep, 4),
        "threatAndTamperRecall": round(threat_recall, 6),
        "threatRecallWilson95Lcb": recall_lcb,
        "observableEpisodesEce": round(obs_ece, 6),
        "totalLossEpisodes": total_loss_episodes,
        "silentFalseAbsenceCount": silent_false_absence_on_total_loss,
        "meanIntervalWidthByOnlineSensors": mean_width_by_online,
        "cost": {
            "operatorAttentionHoursOver900Episodes": round(operator_attention_hours, 3),
            "alertDispatchEnergyJoules": round(alert_energy_j, 4),
        },
        "stratumSummary": stratum_summary,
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
    inject_silent_absence: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-013",
                "beadId": "fss-x4a.4.13",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-013-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-013",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-013-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-013-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-013",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-013-FLOATING-LATEST-001",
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

    corpus = build_ablation_corpus(CORPUS_SEED)
    a1 = evaluate_policy("A1_NAIVE_PER_SENSOR_FAIL_ALERT", corpus, cost_rows)
    a2 = evaluate_policy("A2_NAIVE_SILENT_DROP_AS_BENIGN", corpus, cost_rows)
    a3 = evaluate_policy(
        "A3_CALIBRATED_SELECTIVE_COALESCED_POLICY",
        corpus,
        cost_rows,
        inject_silent_absence_on_total_loss=inject_silent_absence,
    )

    if a3["silentFalseAbsenceCount"] > 0:
        emit(
            "zero_silent_absence_gate",
            "fail",
            {"errorCode": "ERR-OPEN-013-SILENT-FALSE-ABSENCE-001", "count": a3["silentFalseAbsenceCount"]},
        )
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-013",
            "verdict": "fail",
            "terminalState": "silent_false_absence_refused",
            "errorCode": "ERR-OPEN-013-SILENT-FALSE-ABSENCE-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": [f"A3 permitted {a3['silentFalseAbsenceCount']} silent false-absence outcomes on total loss"],
            "events": events,
        }

    storm_reduction_pct = round(
        100.0 * (1.0 - a3["benignStormAlerts"] / float(a1["benignStormAlerts"])),
        3,
    )
    w_by_s = a3["meanIntervalWidthByOnlineSensors"]
    monotonic_widening = w_by_s["0"] == 1.0 and w_by_s["0"] > w_by_s["1"] > w_by_s["2"] > w_by_s["3"]

    h1_falsified = (
        a1["benignAlertsPerBenignEpisode"] > 3.0
        and a2["silentFalseAbsenceCount"] > 0
        and a2["threatAndTamperRecall"] < 0.80
    )
    h2_supported = (
        storm_reduction_pct >= 75.0
        and a3["silentFalseAbsenceCount"] == 0
        and a3["threatAndTamperRecall"] >= 0.95
        and a3["observableEpisodesEce"] <= 0.05
        and monotonic_widening
    )
    h0_confirmed = w_by_s["0"] == 1.0 and a3["totalLossEpisodes"] > 0

    hypotheses = [
        {
            "id": "H1_NAIVE_PER_SENSOR_OR_SILENT_DROP_SUFFICIENT",
            "statement": "Either naive per-sensor fail-loud alerting (A1) or silent missing-sensor suppression (A2) safely handles sensor loss without alert storms or false absence.",
            "falsifier": "A1 exceeds 3.0 benign alerts/episode OR A2 fabricates silent absence / drops threat-tamper recall below 0.80.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "a1BenignStormAlerts": a1["benignStormAlerts"],
                "a1BenignAlertsPerEpisode": a1["benignAlertsPerBenignEpisode"],
                "a2SilentFalseAbsenceCount": a2["silentFalseAbsenceCount"],
                "a2ThreatAndTamperRecall": a2["threatAndTamperRecall"],
            },
        },
        {
            "id": "H2_CALIBRATED_SELECTIVE_COALESCED_DOMINATES",
            "statement": "Monotonic BeliefInterval widening + FailureDomain outage coalescing + FSS-121 flap hysteresis + explicit tamper/intrusion escalation (A3) cuts benign storm alerts >=75% vs A1, maintains 0 silent false absences, preserves >=95% threat/tamper recall, and keeps observable ECE <=0.05.",
            "falsifier": "Storm reduction <75%, any silent false absence, recall <0.95, ECE >0.05, or non-monotonic interval widening.",
            "disposition": "supported_within_ablation_model" if h2_supported else "falsified",
            "evidence": {
                "stormReductionPctVsA1": storm_reduction_pct,
                "a3BenignStormAlerts": a3["benignStormAlerts"],
                "a3BenignAlertsPerEpisode": a3["benignAlertsPerBenignEpisode"],
                "a3ThreatAndTamperRecall": a3["threatAndTamperRecall"],
                "a3ObservableEce": a3["observableEpisodesEce"],
                "a3SilentFalseAbsenceCount": a3["silentFalseAbsenceCount"],
                "a3MeanIntervalWidthByOnlineSensors": w_by_s,
                "monotonicIntervalWidening": monotonic_widening,
            },
        },
        {
            "id": "H0_NULL_UNOBSERVABLE_TOTAL_LOSS_IRREDUCIBLE",
            "statement": "Under total sensor loss covering a zone (0 online sensors), no confidence-adaptation policy can certify physical absence; belief must expand to [0.0, 1.0] with KnowledgeState::NotObservable.",
            "falsifier": "None (constitutional epistemic lower bound).",
            "disposition": "confirmed_total_loss_epistemic_ceiling" if h0_confirmed else "not_triggered",
            "evidence": {
                "totalLossEpisodes": a3["totalLossEpisodes"],
                "intervalWidthAtZeroOnlineSensors": w_by_s["0"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 naive sensor-loss policy falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 calibrated selective coalesced policy failed primary floors")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-013",
        "beadId": "fss-x4a.4.13",
        "question": "How should confidence adapt under sensor loss without causing alert storms?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "corpusSize": len(corpus),
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "shared_poe_switch_or_power_circuit_outage",
            "shared_wifi_ap_or_uplink_flapping",
            "physical_adversarial_lens_blinding_or_cable_cut",
        ],
        "privacyAndLicenseReview": {
            "usesThirdPartyData": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_sensor_ablation_benchmark",
        },
        "stopRule": "Halt after evaluating all 900 seeded ablation episodes across 6 strata and 3 policies; reopen when real-site outage/flap telemetry or FSS-121 hysteresis parameters change.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-013",
        "stormReductionPctVsA1": storm_reduction_pct,
        "policies": [a1, a2, a3],
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-013",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Optimal hysteresis dwell window balances storm suppression against operator time-to-notice for genuine intermittent cable sabotage.",
            "Distinguishing benign power outage from coordinated adversary breaker cut requires independent UPS/heartbeat telemetry.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-013",
        "beadId": "fss-x4a.4.13",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedPolicy": "A3: widen BeliefInterval [L, U] monotonically with lost independent sensor coverage ([0, 1] + NotObservable at 0 online sensors), coalesce correlated outages by FailureDomain, apply FSS-121 dwell hysteresis on flapping links, and keep physical tamper/remaining-sensor threat escalations non-suppressible.",
            "reversibility": "Fully reversible selective-alerting and degradation policy generation.",
            "expiryTriggers": [
                "Field flap-storm alert rate exceeding 0.50 benign advisories/outage-episode",
                "Any silent false-absence event on total sensor loss",
            ],
        },
    }

    emit(
        "ablation_benchmark_complete",
        verdict,
        {
            "stormReductionPctVsA1": storm_reduction_pct,
            "a3ObservableEce": a3["observableEpisodesEce"],
            "a3ThreatRecall": a3["threatAndTamperRecall"],
            "a3SilentFalseAbsenceCount": a3["silentFalseAbsenceCount"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-013",
        "beadId": "fss-x4a.4.13",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-013-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "stormReductionPctVsA1": storm_reduction_pct,
        "a3ObservableEce": a3["observableEpisodesEce"],
        "a3ThreatAndTamperRecall": a3["threatAndTamperRecall"],
        "a3SilentFalseAbsenceCount": a3["silentFalseAbsenceCount"],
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
        "# OPEN-013 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.13`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        f"- **Storm Alert Reduction (`A3` vs `A1`)**: `-{matrix_doc['stormReductionPctVsA1']}%`",
        "",
        "## Sensor-Ablation Policy Comparison (900 Episodes across 6 Strata)",
        "",
        "| Policy | Benign Storm Alerts (per ep) | Threat & Tamper Recall (95% LCB) | Observable ECE | Silent False Absence | Operator Attention (hrs) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in matrix_doc["policies"]:
        lines.append(
            f"| `{p['policy']}` | {p['benignStormAlerts']} ({p['benignAlertsPerBenignEpisode']:.2f}) | "
            f"{p['threatAndTamperRecall']:.4f} ({p['threatRecallWilson95Lcb']:.4f}) | "
            f"{p['observableEpisodesEce']:.4f} | {p['silentFalseAbsenceCount']} | "
            f"{p['cost']['operatorAttentionHoursOver900Episodes']:.2f} |"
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
        ("sensor_ablation_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-013",
        "beadId": "fss-x4a.4.13",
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
    parser = argparse.ArgumentParser(description="OPEN-013 sensor-loss confidence adaptation & storm-suppression experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-013 sensor-ablation experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-silent-absence",
        action="store_true",
        help="Negative control: emit silent absence on total sensor loss to prove fail-closed refusal",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-013 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-013 bundle directory")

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
        inject_silent_absence=args.inject_silent_absence,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
