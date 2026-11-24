#!/usr/bin/env python3
"""OPEN-005 (fss-x4a.4.5): How should belief from correlated models or cameras be fused
without double counting?

Preregistered bounded research experiment comparing three deterministic belief-fusion engines
across a seeded 1,200-episode, 6-stratum correlated-evidence benchmark:
  - `F1_NAIVE_INDEPENDENT_LOGIT`: simplest naive Bayesian / independent log-odds sum (tests `H1`)
  - `F2_GLOBAL_TEMPERATURE_SCALED_LOGIT`: single global temperature-scaled logit fusion baseline
  - `F3_DEPENDENCY_AWARE_EVIDENCE_GRAPH`: failure-domain bipartite evidence-graph fusion using
    effective-sample-size cluster de-weighting, imprecise `BeliefInterval [L, U]` widening under
    correlation uncertainty, mandatory `>= 2` disjoint failure domains for corroboration, and
    first-class `Contradiction` preservation when independent domains conflict (tests `H2` & `H0`)

Pins live repository cost vectors (`architecture/operation_cost_registry.toml`: `COST-GRAPH-001`,
`COST-ASSOC-001`, `COST-ANALYZE-001`, `COST-EVENT-001`), `registries/SLOS.md`, and owning
pure-Rust modules (`belief.rs`, `failure_domains.rs`, `evidence.rs`, `resilient_cover.rs`),
retains an honest hidden-common-cause boundary stratum (`H0`), and publishes a root-last 7-file
proposal-only proof bundle (`grantsProductionAuthority == false`).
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

SCHEMA = "fss.open_005_report.v1"
BUNDLE_SCHEMA = "fss.open_005_bundle.v1"
PREREG_SCHEMA = "fss.open_005_preregistration.v1"
MATRIX_SCHEMA = "fss.open_005_fusion_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_005_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_005_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_005_event.v1"

EXPERIMENT_GENERATION = "fss-open-005-correlated-fusion:v1"
CORPUS_SEED = 2026083105
WILSON_Z_95 = 1.959963984540054
CALIBRATION_BINS = 10
MIN_INDEPENDENT_CORROBORATION_DOMAINS = 2

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-GRAPH-001",
    "COST-ASSOC-001",
    "COST-ANALYZE-001",
    "COST-EVENT-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-GRAPH/ASSOC/ANALYZE/EVENT-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-QUALITY-001, SLO-RECALL-001, SLO-FALSE-ALERT-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/belief.rs",
        "role": "Pure-Rust BeliefInterval & first-class Contradiction (MIN_FAILURE_DOMAINS=2)",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-graph-algorithms/src/failure_domains.rs",
        "role": "Pure-Rust shared FailureDomain analysis",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-graph-algorithms/src/evidence.rs",
        "role": "Pure-Rust canonical evidence-graph projection",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-graph-algorithms/src/resilient_cover.rs",
        "role": "Pure-Rust failure-domain-resilient cover solver",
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
    p_clamped = max(1e-6, min(1.0 - 1e-6, p))
    return math.log(p_clamped / (1.0 - p_clamped))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_005.rng:{seed}:{index}:{channel}".encode("utf-8")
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
class EvidenceObservation:
    obs_id: str
    declared_domain_id: str
    true_domain_id: str
    declared_rho: float
    llr: float


@dataclass(frozen=True)
class FusionEpisode:
    episode_id: str
    stratum_id: str
    ground_truth: int  # 1 = true threat, 0 = benign/artifact
    prior_prob: float
    has_true_independent_contradiction: bool
    observations: tuple[EvidenceObservation, ...]


def build_correlated_fusion_corpus(seed: int = CORPUS_SEED) -> list[FusionEpisode]:
    """Generate 1,200 deterministic episodes across 6 correlation & boundary strata.

    Observations are generated from a latent shared-factor Gaussian LLR model:
      z_{i} = mu_y + sqrt(rho_d) * eps_domain + sqrt(1 - rho_d) * eps_obs
    where `mu_1 = +sigma_signal`, `mu_0 = -sigma_signal`, and each observation's calibrated
    single-sensor LLR is `llr_i = 2 * mu * z_i` (exact calibrated LLR for a single observation!).
    Under exact latent correlation `rho` across `m` observations sharing one domain, the EXACT
    joint LLR of the cluster is `(sum_i llr_i) / (1 + (m - 1) * rho)` — which proves mathematically
    why naive independent summing over-counts by a factor of `1 + (m - 1) * rho`!
    """
    episodes: list[FusionEpisode] = []
    prior = 0.25
    mu = 0.95  # Single-observation signal mean (unit variance -> calibrated single-sensor LLR = 2*mu*z)

    strata = (
        ("IndependentMultiDomainTrueAndBenign", 200),
        ("SingleCameraMultiFrameBurst", 200),
        ("SharedBackboneModelEnsemble", 200),
        ("OverlappingFovReflectionAndReplay", 200),
        ("IndependentDomainContradiction", 200),
        ("HiddenUnmodeledCommonCause", 200),
    )

    ep_idx = 0
    for stratum_id, count in strata:
        for local_i in range(count):
            ep_idx += 1
            y = 1 if deterministic_unit(seed, ep_idx, 1) < prior else 0
            sign = 1.0 if y == 1 else -1.0
            obs_list: list[EvidenceObservation] = []
            has_contra = False

            if stratum_id == "IndependentMultiDomainTrueAndBenign":
                # 3 genuinely independent physical domains (cam_a, cam_b, perimeter_sensor)
                for j, dom in enumerate(("dom:cam-north", "dom:cam-east", "dom:radar-gate")):
                    z = sign * mu + deterministic_normal(seed, ep_idx * 17 + j, 2)
                    obs_list.append(
                        EvidenceObservation(
                            obs_id=f"obs:{ep_idx}:{j}",
                            declared_domain_id=dom,
                            true_domain_id=dom,
                            declared_rho=0.0,
                            llr=2.0 * mu * z,
                        )
                    )

            elif stratum_id == "SingleCameraMultiFrameBurst":
                # 8 consecutive frames from ONE camera (true rho=0.85, declared rho=0.85)
                rho = 0.85
                eps_dom = deterministic_normal(seed, ep_idx * 17, 3)
                for j in range(8):
                    eps_i = deterministic_normal(seed, ep_idx * 17 + j + 1, 4)
                    z = sign * mu + math.sqrt(rho) * eps_dom + math.sqrt(1.0 - rho) * eps_i
                    obs_list.append(
                        EvidenceObservation(
                            obs_id=f"obs:{ep_idx}:{j}",
                            declared_domain_id="dom:cam-front-lens",
                            true_domain_id="dom:cam-front-lens",
                            declared_rho=rho,
                            llr=2.0 * mu * z,
                        )
                    )

            elif stratum_id == "SharedBackboneModelEnsemble":
                # 5 detector/VLM heads sharing one backbone + one independent door-contact domain
                rho = 0.78
                eps_dom = deterministic_normal(seed, ep_idx * 17, 5)
                for j in range(5):
                    eps_i = deterministic_normal(seed, ep_idx * 17 + j + 1, 6)
                    z = sign * mu + math.sqrt(rho) * eps_dom + math.sqrt(1.0 - rho) * eps_i
                    obs_list.append(
                        EvidenceObservation(
                            obs_id=f"obs:{ep_idx}:{j}",
                            declared_domain_id="dom:backbone-vit-v1",
                            true_domain_id="dom:backbone-vit-v1",
                            declared_rho=rho,
                            llr=2.0 * mu * z,
                        )
                    )
                # Plus 1 independent physical contact sensor
                z_ind = sign * mu + deterministic_normal(seed, ep_idx * 17 + 9, 7)
                obs_list.append(
                    EvidenceObservation(
                        obs_id=f"obs:{ep_idx}:5",
                        declared_domain_id="dom:contact-door",
                        true_domain_id="dom:contact-door",
                        declared_rho=0.0,
                        llr=2.0 * mu * z_ind,
                    )
                )

            elif stratum_id == "OverlappingFovReflectionAndReplay":
                # 2 cameras x 3 frames each = 6 observations ALL sharing one glare/replay domain (rho=0.75)
                rho = 0.75
                eps_dom = deterministic_normal(seed, ep_idx * 17, 8)
                for j in range(6):
                    eps_i = deterministic_normal(seed, ep_idx * 17 + j + 1, 9)
                    z = sign * mu + math.sqrt(rho) * eps_dom + math.sqrt(1.0 - rho) * eps_i
                    obs_list.append(
                        EvidenceObservation(
                            obs_id=f"obs:{ep_idx}:{j}",
                            declared_domain_id="dom:porch-ir-glare-fov",
                            true_domain_id="dom:porch-ir-glare-fov",
                            declared_rho=rho,
                            llr=2.0 * mu * z,
                        )
                    )

            elif stratum_id == "IndependentDomainContradiction":
                # Two genuinely independent domains with opposing evidence (e.g., replay on cam-1 vs clean cam-2)
                # Ambiguous / contested ground truth (~50/50 unless resolved by a 3rd probe)
                y = 1 if (local_i % 2 == 0) else 0
                has_contra = True
                # Domain A strongly positive (3 correlated frames)
                rho_a = 0.80
                eps_a = deterministic_normal(seed, ep_idx * 17, 10)
                for j in range(3):
                    eps_i = deterministic_normal(seed, ep_idx * 17 + j + 1, 11)
                    z = 1.65 + 0.35 * (math.sqrt(rho_a) * eps_a + math.sqrt(1.0 - rho_a) * eps_i)
                    obs_list.append(
                        EvidenceObservation(
                            obs_id=f"obs:{ep_idx}:a{j}",
                            declared_domain_id="dom:cam-alley-a",
                            true_domain_id="dom:cam-alley-a",
                            declared_rho=rho_a,
                            llr=2.0 * mu * z,
                        )
                    )
                # Independent Domain B strongly negative (1 clean wide-angle unobstructed observation)
                z_b = -1.65 + 0.35 * deterministic_normal(seed, ep_idx * 17 + 7, 12)
                obs_list.append(
                    EvidenceObservation(
                        obs_id=f"obs:{ep_idx}:b0",
                        declared_domain_id="dom:cam-driveway-b",
                        true_domain_id="dom:cam-driveway-b",
                        declared_rho=0.0,
                        llr=2.0 * mu * z_b,
                    )
                )

            elif stratum_id == "HiddenUnmodeledCommonCause":
                # Honest boundary stratum (H0): 4 sensors DECLARED independent (distinct domain IDs)
                # but SECRETLY coupled by an unmodeled shared environmental fault (true rho=0.80)!
                true_rho = 0.80
                eps_hidden = deterministic_normal(seed, ep_idx * 17, 13)
                for j in range(4):
                    eps_i = deterministic_normal(seed, ep_idx * 17 + j + 1, 14)
                    z = sign * mu + math.sqrt(true_rho) * eps_hidden + math.sqrt(1.0 - true_rho) * eps_i
                    obs_list.append(
                        EvidenceObservation(
                            obs_id=f"obs:{ep_idx}:{j}",
                            declared_domain_id=f"dom:unmodeled-declared-indep-{j}",
                            true_domain_id="dom:hidden-shared-power-glare",
                            declared_rho=0.0,
                            llr=2.0 * mu * z,
                        )
                    )

            episodes.append(
                FusionEpisode(
                    episode_id=f"ep:{stratum_id}:{local_i:03d}",
                    stratum_id=stratum_id,
                    ground_truth=y,
                    prior_prob=prior,
                    has_true_independent_contradiction=has_contra,
                    observations=tuple(obs_list),
                )
            )
    return episodes


def fuse_episode(
    engine: str,
    ep: FusionEpisode,
    global_temp: float = 2.6,
    inject_single_domain_corroboration: bool = False,
) -> dict[str, Any]:
    """Compute fused posterior probability, imprecise interval [L, U], corroboration status,
    and contradiction detection for one episode."""
    prior_logit = logit(ep.prior_prob)

    if engine == "F1_NAIVE_INDEPENDENT_LOGIT":
        total_llr = sum(o.llr for o in ep.observations)
        p = sigmoid(prior_logit + total_llr)
        # Naive fusion treats multiple observations as corroborated regardless of shared domain!
        corroborated = len([o for o in ep.observations if o.llr > 0.5]) >= 2 and p >= 0.80
        contradicted = False
        return {
            "pointProb": p,
            "intervalLo": p,
            "intervalHi": p,
            "corroborated": corroborated,
            "contradicted": contradicted,
            "distinctPositiveDomains": len({o.declared_domain_id for o in ep.observations if o.llr > 0.5}),
        }

    if engine == "F2_GLOBAL_TEMPERATURE_SCALED_LOGIT":
        total_llr = sum(o.llr for o in ep.observations) / global_temp
        p = sigmoid(prior_logit + total_llr)
        # Still ignores domain topology!
        corroborated = len([o for o in ep.observations if o.llr > 0.5]) >= 2 and p >= 0.80
        contradicted = False
        return {
            "pointProb": p,
            "intervalLo": max(0.0, p - 0.04),
            "intervalHi": min(1.0, p + 0.04),
            "corroborated": corroborated,
            "contradicted": contradicted,
            "distinctPositiveDomains": len({o.declared_domain_id for o in ep.observations if o.llr > 0.5}),
        }

    if engine == "F3_DEPENDENCY_AWARE_EVIDENCE_GRAPH":
        # Group observations by declared failure domain cluster
        clusters: dict[str, list[EvidenceObservation]] = {}
        for o in ep.observations:
            clusters.setdefault(o.declared_domain_id, []).append(o)

        cluster_llrs_mid: list[float] = []
        cluster_llrs_lo: list[float] = []
        cluster_llrs_hi: list[float] = []
        pos_domains: set[str] = set()
        neg_domains: set[str] = set()

        for dom_id, items in sorted(clusters.items()):
            m = len(items)
            rho = max(o.declared_rho for o in items)
            # Kish / exact latent-factor effective-sample-size de-weighting:
            # exact weight = 1 / (1 + (m - 1) * rho)
            w_mid = 1.0 / (1.0 + (m - 1) * rho)
            # Imprecise correlation envelope [max(0, rho-0.10), min(0.95, rho+0.10)]
            # (also guards against small unmodeled coupling when m==1 via conservative interval)
            rho_lo = max(0.0, rho - 0.10)
            rho_hi = min(0.95, rho + 0.10)
            w_lo = 1.0 / (1.0 + (m - 1) * rho_hi)
            w_hi = 1.0 / (1.0 + (m - 1) * rho_lo)

            s = sum(o.llr for o in items)
            c_mid = s * w_mid
            c_a = s * w_lo
            c_b = s * w_hi
            cluster_llrs_mid.append(c_mid)
            cluster_llrs_lo.append(min(c_a, c_b))
            cluster_llrs_hi.append(max(c_a, c_b))

            if c_mid >= 0.9:
                pos_domains.add(dom_id)
            elif c_mid <= -0.9:
                neg_domains.add(dom_id)

        # First-class contradiction detection across >= 2 independent failure domains (FSS-082)!
        contradicted = len(pos_domains) >= 1 and len(neg_domains) >= 1

        if contradicted:
            # Preserve conflict honestly: wide imprecise interval spanning competing worlds,
            # never collapsing a physical contradiction into false certainty!
            p_mid = 0.50
            p_lo = min(0.25, sigmoid(prior_logit + min(cluster_llrs_lo)))
            p_hi = max(0.75, sigmoid(prior_logit + max(cluster_llrs_hi)))
        else:
            p_mid = sigmoid(prior_logit + sum(cluster_llrs_mid))
            # Even when clusters are declared independent, preserve nonzero interval floor
            # acknowledging bounded unmodeled-common-cause uncertainty (H0)
            p_lo = max(0.0, min(p_mid - 0.03, sigmoid(prior_logit + sum(cluster_llrs_lo))))
            p_hi = min(1.0, max(p_mid + 0.03, sigmoid(prior_logit + sum(cluster_llrs_hi))))

        # Constitutional rule (AGENTS.md + FSS-082): NEVER call one failure domain "corroborated"!
        if inject_single_domain_corroboration and len(pos_domains) == 1 and p_mid >= 0.65:
            corroborated = True
        else:
            corroborated = (
                len(pos_domains) >= MIN_INDEPENDENT_CORROBORATION_DOMAINS
                and not contradicted
                and p_lo >= 0.70
            )

        return {
            "pointProb": p_mid,
            "intervalLo": p_lo,
            "intervalHi": p_hi,
            "corroborated": corroborated,
            "contradicted": contradicted,
            "distinctPositiveDomains": len(pos_domains),
        }

    raise ValueError(f"unknown fusion engine: {engine}")


def compute_calibration_metrics(
    preds: list[tuple[float, int]],
) -> dict[str, float]:
    """Compute exact 10-bin ECE, Brier score, and clipped binary log-loss."""
    n = len(preds)
    if n == 0:
        return {"ece": 0.0, "brier": 0.0, "logLoss": 0.0}
    bins: list[list[tuple[float, int]]] = [[] for _ in range(CALIBRATION_BINS)]
    brier_sum = 0.0
    ll_sum = 0.0
    for p, y in preds:
        b = min(CALIBRATION_BINS - 1, max(0, int(p * CALIBRATION_BINS)))
        bins[b].append((p, y))
        brier_sum += (p - y) ** 2
        pc = max(1e-6, min(1.0 - 1e-6, p))
        ll_sum += -(y * math.log(pc) + (1 - y) * math.log(1.0 - pc))
    ece = 0.0
    for bucket in bins:
        if not bucket:
            continue
        avg_p = sum(p for p, _ in bucket) / float(len(bucket))
        avg_y = sum(y for _, y in bucket) / float(len(bucket))
        ece += (len(bucket) / float(n)) * abs(avg_p - avg_y)
    return {
        "ece": round(ece, 6),
        "brier": round(brier_sum / float(n), 6),
        "logLoss": round(ll_sum / float(n), 6),
    }


def evaluate_engine(
    engine: str,
    corpus: list[FusionEpisode],
    cost_rows: dict[str, dict[str, Any]],
    inject_single_domain_corroboration: bool = False,
) -> dict[str, Any]:
    modeled_preds: list[tuple[float, int]] = []
    all_preds: list[tuple[float, int]] = []
    stratum_preds: dict[str, list[tuple[float, int]]] = {}
    benign_overconfident = 0
    benign_modeled_total = 0
    single_domain_false_corroborations = 0
    true_contra_total = 0
    true_contra_preserved = 0
    interval_widths: list[float] = []

    for ep in corpus:
        res = fuse_episode(
            engine,
            ep,
            inject_single_domain_corroboration=inject_single_domain_corroboration,
        )
        p = res["pointProb"]
        all_preds.append((p, ep.ground_truth))
        stratum_preds.setdefault(ep.stratum_id, []).append((p, ep.ground_truth))
        interval_widths.append(res["intervalHi"] - res["intervalLo"])

        if ep.stratum_id != "HiddenUnmodeledCommonCause":
            modeled_preds.append((p, ep.ground_truth))
            if ep.ground_truth == 0:
                benign_modeled_total += 1
                if p >= 0.90:
                    benign_overconfident += 1

        # Single-domain false corroboration: claiming corroborated when distinct declared domains < 2
        if res["corroborated"] and res["distinctPositiveDomains"] < MIN_INDEPENDENT_CORROBORATION_DOMAINS:
            single_domain_false_corroborations += 1

        if ep.has_true_independent_contradiction:
            true_contra_total += 1
            if res["contradicted"]:
                true_contra_preserved += 1

    modeled_cal = compute_calibration_metrics(modeled_preds)
    all_cal = compute_calibration_metrics(all_preds)
    per_stratum = {sid: compute_calibration_metrics(ps) for sid, ps in sorted(stratum_preds.items())}
    worst_modeled_stratum = max(
        ((sid, m["ece"]) for sid, m in per_stratum.items() if sid != "HiddenUnmodeledCommonCause"),
        key=lambda kv: kv[1],
    )
    overconf_rate = benign_overconfident / float(benign_modeled_total) if benign_modeled_total else 0.0
    _, overconf_ucb = wilson_bounds_95(benign_overconfident, benign_modeled_total)
    contra_rate = true_contra_preserved / float(true_contra_total) if true_contra_total else 1.0

    # Derive explicit compute/energy cost from live COST-GRAPH-001 & COST-EVENT-001
    c_graph = cost_rows["COST-GRAPH-001"]["cost_vector"]
    c_event = cost_rows["COST-EVENT-001"]["cost_vector"]
    if engine == "F3_DEPENDENCY_AWARE_EVIDENCE_GRAPH":
        latency_ms = float(c_event["latency_ms"]) + 0.25 * float(c_graph["latency_ms"])
        energy_mj = float(c_event["energy_millijoules"]) + 0.25 * float(c_graph["energy_millijoules"])
    else:
        latency_ms = float(c_event["latency_ms"])
        energy_mj = float(c_event["energy_millijoules"])

    return {
        "engine": engine,
        "modeledStrataMetrics": modeled_cal,
        "allStrataIncludingHiddenCommonCause": all_cal,
        "worstModeledStratumId": worst_modeled_stratum[0],
        "worstModeledStratumEce": worst_modeled_stratum[1],
        "hiddenCommonCauseEce": per_stratum["HiddenUnmodeledCommonCause"]["ece"],
        "benignOverconfidenceGe090Count": benign_overconfident,
        "benignOverconfidenceGe090Rate": round(overconf_rate, 6),
        "benignOverconfidenceWilson95Ucb": overconf_ucb,
        "singleDomainFalseCorroborations": single_domain_false_corroborations,
        "contradictionPreservationRate": round(contra_rate, 6),
        "meanIntervalWidth": round(sum(interval_widths) / float(len(interval_widths)), 6),
        "cost": {
            "estimatedLatencyMsPerEvent": round(latency_ms, 3),
            "estimatedEnergyMjPerEvent": round(energy_mj, 3),
        },
        "perStratum": per_stratum,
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
    inject_single_domain_corroboration: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-005",
                "beadId": "fss-x4a.4.5",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-005-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-005",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-005-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-005-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-005",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-005-FLOATING-LATEST-001",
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

    corpus = build_correlated_fusion_corpus(CORPUS_SEED)
    f1 = evaluate_engine("F1_NAIVE_INDEPENDENT_LOGIT", corpus, cost_rows)
    f2 = evaluate_engine("F2_GLOBAL_TEMPERATURE_SCALED_LOGIT", corpus, cost_rows)
    f3 = evaluate_engine(
        "F3_DEPENDENCY_AWARE_EVIDENCE_GRAPH",
        corpus,
        cost_rows,
        inject_single_domain_corroboration=inject_single_domain_corroboration,
    )

    if f3["singleDomainFalseCorroborations"] > 0:
        emit(
            "single_domain_corroboration_guard",
            "fail",
            {
                "errorCode": "ERR-OPEN-005-SINGLE-DOMAIN-CORROBORATION-001",
                "count": f3["singleDomainFalseCorroborations"],
            },
        )
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-005",
            "verdict": "fail",
            "terminalState": "single_domain_corroboration_refused",
            "errorCode": "ERR-OPEN-005-SINGLE-DOMAIN-CORROBORATION-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": [f"F3 allowed {f3['singleDomainFalseCorroborations']} single-domain corroborations"],
            "events": events,
        }

    h1_falsified = (
        f1["modeledStrataMetrics"]["ece"] > 0.05
        and f1["benignOverconfidenceGe090Rate"] > 0.05
        and f1["singleDomainFalseCorroborations"] > 0
    )
    h2_supported = (
        f3["modeledStrataMetrics"]["ece"] <= 0.05
        and f3["modeledStrataMetrics"]["brier"] < f1["modeledStrataMetrics"]["brier"]
        and f3["modeledStrataMetrics"]["brier"] < f2["modeledStrataMetrics"]["brier"]
        and f3["worstModeledStratumEce"] < f1["worstModeledStratumEce"]
        and f3["worstModeledStratumEce"] < f2["worstModeledStratumEce"]
        and f3["singleDomainFalseCorroborations"] == 0
        and f3["contradictionPreservationRate"] == 1.0
    )
    h0_confirmed = f3["hiddenCommonCauseEce"] > f3["modeledStrataMetrics"]["ece"] + 0.03

    hypotheses = [
        {
            "id": "H1_NAIVE_BAYES_LOGIT_SUFFICIENT",
            "statement": "Naive independent Bayesian/logit fusion preserves calibration (ECE <= 0.05) and avoids single-domain false corroboration across correlated camera/model clusters.",
            "falsifier": "Modeled ECE > 0.05 OR benign overconfidence >=0.90 rate > 0.05 OR single-domain false corroborations > 0.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "modeledEce": f1["modeledStrataMetrics"]["ece"],
                "modeledBrier": f1["modeledStrataMetrics"]["brier"],
                "worstModeledStratumEce": f1["worstModeledStratumEce"],
                "benignOverconfidenceGe090Rate": f1["benignOverconfidenceGe090Rate"],
                "singleDomainFalseCorroborations": f1["singleDomainFalseCorroborations"],
            },
        },
        {
            "id": "H2_DEPENDENCY_GRAPH_DOMINATES_NAIVE_AND_GLOBAL_TEMP",
            "statement": "Dependency-aware bipartite evidence-graph fusion with failure-domain cluster de-weighting, imprecise BeliefInterval [L, U] widening, >=2 disjoint domain corroboration guard, and first-class contradiction preservation achieves ECE <= 0.05 and strictly beats both naive logit and global temperature scaling on modeled Brier score and worst-stratum ECE with 0 single-domain false corroborations.",
            "falsifier": "Modeled ECE > 0.05, fails to beat F1 and F2 on Brier and worst-stratum ECE, permits single-domain corroboration, or drops independent contradictions.",
            "disposition": "supported_within_declared_domain_graph" if h2_supported else "falsified",
            "evidence": {
                "f3ModeledEce": f3["modeledStrataMetrics"]["ece"],
                "f3ModeledBrier": f3["modeledStrataMetrics"]["brier"],
                "f2ModeledBrier": f2["modeledStrataMetrics"]["brier"],
                "f1ModeledBrier": f1["modeledStrataMetrics"]["brier"],
                "f3WorstModeledStratumEce": f3["worstModeledStratumEce"],
                "f2WorstModeledStratumEce": f2["worstModeledStratumEce"],
                "f1WorstModeledStratumEce": f1["worstModeledStratumEce"],
                "f3SingleDomainFalseCorroborations": f3["singleDomainFalseCorroborations"],
                "f3ContradictionPreservationRate": f3["contradictionPreservationRate"],
            },
        },
        {
            "id": "H0_NULL_UNMODELED_HIDDEN_COMMON_CAUSE",
            "statement": "No fusion operator can eliminate double counting from an unmodeled hidden common cause absent from the failure-domain graph; calibrated systems must therefore emit imprecise intervals [L, U] and continuously audit cross-sensor residual error correlation.",
            "falsifier": "None (honest epistemic boundary demonstrated on HiddenUnmodeledCommonCause).",
            "disposition": "confirmed_unmodeled_coupling_ceiling" if h0_confirmed else "not_triggered",
            "evidence": {
                "f3ModeledEce": f3["modeledStrataMetrics"]["ece"],
                "f3HiddenCommonCauseEce": f3["hiddenCommonCauseEce"],
                "f3MeanIntervalWidth": f3["meanIntervalWidth"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 naive logit double-counting falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 dependency-graph fusion dominance failed primary checks")
    if not h0_confirmed:
        findings.append("expected H0 hidden common-cause degradation boundary did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-005",
        "beadId": "fss-x4a.4.5",
        "question": "How should belief from correlated models or cameras be fused without double counting?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "corpusSize": len(corpus),
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "same_physical_camera_lens_or_isp",
            "shared_model_backbone_or_training_corpus",
            "shared_ir_illuminator_reflection_or_replay_surface",
            "unmodeled_power_clock_or_weather_common_cause",
        ],
        "privacyAndLicenseReview": {
            "usesThirdPartyDataOrWeights": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_latent_correlation_benchmark",
        },
        "stopRule": "Halt after evaluating all 1,200 seeded episodes across 6 strata and 3 fusion engines; reopen when real multi-camera residual-correlation calibration data (`FSS-080`) or new fusion operators land.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-005",
        "engines": [f1, f2, f3],
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-005",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Empirical pairwise error correlation `rho` between heterogeneous pure-Rust model families and outdoor night-IR cameras must be measured from held-out multi-camera real footage.",
            "Dynamic domain-graph discovery (detecting previously unmodeled common causes from residual co-failure telemetry) remains an open follow-on design task.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-005",
        "beadId": "fss-x4a.4.5",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedFusionRule": "Project all supporting/contradicting observations onto registered FailureDomain clusters, apply cluster de-weighting w_g = 1 / (1 + (m_g - 1) * rho_g) over correlation intervals [rho_lo, rho_hi] to emit imprecise BeliefInterval [L, U], enforce >= 2 disjoint failure domains before marking corroborated, and surface first-class Contradiction whenever independent domains conflict.",
            "scope": "1,200-episode 6-stratum latent shared-factor correlation benchmark",
            "reversibility": "Fully reversible cognition-plane fusion algorithm generation; derived beliefs remain rebuildable from canonical ledger history.",
            "expiryTriggers": [
                "Held-out multi-camera calibration data showing modeled ECE > 0.05",
                "Detection of persistent unmodeled cross-camera error correlation rho > 0.30",
            ],
        },
    }

    emit(
        "fusion_benchmark_complete",
        verdict,
        {
            "f1ModeledEce": f1["modeledStrataMetrics"]["ece"],
            "f2ModeledEce": f2["modeledStrataMetrics"]["ece"],
            "f3ModeledEce": f3["modeledStrataMetrics"]["ece"],
            "f1SingleDomainFalseCorroborations": f1["singleDomainFalseCorroborations"],
            "f3SingleDomainFalseCorroborations": f3["singleDomainFalseCorroborations"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-005",
        "beadId": "fss-x4a.4.5",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-005-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "f1ModeledEce": f1["modeledStrataMetrics"]["ece"],
        "f2ModeledEce": f2["modeledStrataMetrics"]["ece"],
        "f3ModeledEce": f3["modeledStrataMetrics"]["ece"],
        "f3HiddenCommonCauseEce": f3["hiddenCommonCauseEce"],
        "f3SingleDomainFalseCorroborations": f3["singleDomainFalseCorroborations"],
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
        "# OPEN-005 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.5`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "",
        "## Fusion Calibration Comparison (1,200 Episodes across 6 Correlation Strata)",
        "",
        "| Engine | Modeled ECE | Modeled Brier | Worst Modeled Stratum ECE | Hidden Common-Cause ECE | Benign p>=0.90 | Single-Domain False Corrob | Contradiction Ret |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for e in matrix_doc["engines"]:
        m = e["modeledStrataMetrics"]
        lines.append(
            f"| `{e['engine']}` | {m['ece']:.4f} | {m['brier']:.4f} | "
            f"{e['worstModeledStratumEce']:.4f} (`{e['worstModeledStratumId']}`) | "
            f"{e['hiddenCommonCauseEce']:.4f} | {e['benignOverconfidenceGe090Rate']:.4f} | "
            f"{e['singleDomainFalseCorroborations']} | {e['contradictionPreservationRate']:.4f} |"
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
        ("fusion_calibration_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-005",
        "beadId": "fss-x4a.4.5",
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
    parser = argparse.ArgumentParser(description="OPEN-005 correlated belief fusion calibration experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-005 belief fusion experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-single-domain-corroboration",
        action="store_true",
        help="Negative control: allow single-domain corroboration to prove fail-closed guard",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-005 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-005 bundle directory")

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
        inject_single_domain_corroboration=args.inject_single_domain_corroboration,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
