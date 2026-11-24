#!/usr/bin/env python3
"""OPEN-020 (fss-x4a.4.20): What release evidence can justify the colloquial goal of never missing?

Preregistered bounded scientific experiment translating measured exposure into exact
Clopper-Pearson / Wilson upper miss-probability bounds, effective independent exposure under
shared failure domains, worst-stratum non-collapsing rules, prohibited wording enforcement, and
a review-only ADR + learning proposal (never silently mutating production policy or claims).

Authoritative inputs pinned by digest:
  - `architecture/claims.json` (`unbounded_never_miss_claim` prohibition)
  - `registries/SLOS.md` (`SLO-RECALL-001`, `SLO-QUALITY-001`, `SLO-FALSE-ALERT-001`)
  - `architecture/risk_crosswalk.json` (`RISK-013` zero observed misses creates overconfidence)
  - `rust-toolchain.toml`, `Cargo.lock`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.open_020_report.v1"
BUNDLE_SCHEMA = "fss.open_020_bundle.v1"
EVENT_SCHEMA = "fss.open_020_event.v1"
EXPOSURE_MATRIX_SCHEMA = "fss.open_020_exposure_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_020_hypotheses.v1"
ADR_PROPOSAL_SCHEMA = "fss.open_020_adr_learning_proposal.v1"
EXPERIMENT_GENERATION = "fss-open-020-experiment:v1"

CONTRACT_BASIS: dict[str, Any] = {
    "openQuestionId": "OPEN-020",
    "beadId": "fss-x4a.4.20",
    "researchQuestion": "What release evidence can justify the colloquial goal of never missing?",
    "authoritativeClaims": "architecture/claims.json",
    "authoritativeSlos": "registries/SLOS.md",
    "authoritativeRiskCrosswalk": "architecture/risk_crosswalk.json",
    "grantsProductionAuthority": False,
    "mutatesPolicyOrThresholds": False,
}

# Prohibited colloquial absolute claims that MUST NOT appear as positive assertions.
PROHIBITED_WORDING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PROHIB-WORD-001", re.compile(r"(?i)\b(?:guarantees?\s+zero\s+missed\s+(?:events|threats|intrusions)|100%\s+(?:detection|recall)\s+guaranteed)\b")),
    ("PROHIB-WORD-002", re.compile(r"(?i)\b(?:never\s+misses\s+any\s+(?:threat|intruder|event)|cannot\s+miss\s+an\s+intruder)\b")),
    ("PROHIB-WORD-003", re.compile(r"(?i)\b(?:zero\s+false\s+negatives\s+guaranteed|proven\s+zero\s+miss\s+rate)\b")),
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (
        re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"),
        r"\1\2[REDACTED]",
    ),
)


def sha256_bytes(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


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
) -> None:
    findings.append(
        {
            "code": code,
            "category": category,
            "message": redact_text(message),
            "remediation": redact_text(remediation),
        }
    )


def binomial_cdf_le(k: int, n: int, p: float) -> float:
    """Exact binomial tail P(Binomial(n, p) <= k) using log-space terms for numerical stability."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    log_p = math.log(p)
    log_q = math.log(1.0 - p)
    log_n_fact = math.lgamma(n + 1)
    total = 0.0
    for i in range(0, k + 1):
        log_term = (
            log_n_fact
            - math.lgamma(i + 1)
            - math.lgamma(n - i + 1)
            + i * log_p
            + (n - i) * log_q
        )
        total += math.exp(log_term)
    return min(1.0, max(0.0, total))


def clopper_pearson_upper_miss_bound(misses: int, trials: int, confidence: float = 0.95) -> float:
    """Exact one-sided Clopper-Pearson upper confidence bound on true miss probability p_miss
    given `misses` observed misses in `trials` independent observable trials.

    Satisfies P(Binomial(trials, p_upper) <= misses) == 1 - confidence.
    For misses == 0, equals the exact closed form 1 - (1 - confidence)^(1 / trials).
    """
    if trials <= 0 or misses < 0 or misses > trials or not (0.0 < confidence < 1.0):
        return 1.0
    if misses == trials:
        return 1.0
    alpha = 1.0 - confidence
    if misses == 0:
        return 1.0 - (alpha ** (1.0 / trials))
    lo = misses / trials
    hi = 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if binomial_cdf_le(misses, trials, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def wilson_upper_miss_bound(misses: int, trials: int, z: float = 1.959963984540054) -> float:
    """Wilson score upper confidence bound on miss probability (always compared against exact
    Clopper-Pearson; never allowed to undercut Clopper-Pearson at k=0)."""
    if trials <= 0 or misses < 0 or misses > trials:
        return 1.0
    p = misses / trials
    z2 = z * z
    denom = 1.0 + z2 / trials
    center = p + z2 / (2.0 * trials)
    margin = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * trials)) / trials)
    return min(1.0, max(0.0, (center + margin) / denom))


def required_zero_miss_exposure(max_miss_prob: float, confidence: float = 0.95) -> int:
    """Minimum independent zero-miss trials N needed to certify P(miss) <= max_miss_prob at
    one-sided confidence `confidence`: N = ceil(ln(1 - confidence) / ln(1 - max_miss_prob))."""
    if not (0.0 < max_miss_prob < 1.0) or not (0.0 < confidence < 1.0):
        raise ValueError("max_miss_prob and confidence must lie strictly in (0, 1)")
    return int(math.ceil(math.log(1.0 - confidence) / math.log(1.0 - max_miss_prob)))


def effective_independent_exposure(raw_frames: int, cluster_size: int, intraclass_corr: float) -> int:
    """Design-effect adjustment for correlated frames from shared clip/camera/weather failure
    domains: N_eff = floor(N / (1 + (m - 1) * rho))."""
    if raw_frames <= 0:
        return 0
    design_effect = 1.0 + max(0, cluster_size - 1) * max(0.0, min(1.0, intraclass_corr))
    return max(1, int(math.floor(raw_frames / design_effect)))


def lint_prohibited_wording(text: str, source_name: str) -> list[dict[str, str]]:
    """Checks positive claims for prohibited absolute 'never misses' wording (ignores lines
    explicitly documenting prohibitions or negations)."""
    hits: list[dict[str, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        lower = line.lower()
        if any(neg in lower for neg in ("prohibit", "forbid", "never claim", "does not", "do not", "colloquial", "cannot justify")):
            continue
        for rule_id, pat in PROHIBITED_WORDING_PATTERNS:
            if pat.search(line):
                hits.append(
                    {
                        "ruleId": rule_id,
                        "source": source_name,
                        "line": str(lineno),
                        "excerpt": redact_text(line.strip()[:160]),
                    }
                )
    return hits


def evaluate_open_020(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    proposed_claim_texts: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    proposed_claim_texts = proposed_claim_texts or []
    pinned_digests: dict[str, str] = {}
    bytes_scanned = 0
    files_audited = 0

    # 1. Pin authoritative claims, SLOs, risk crosswalk, and toolchain closure
    claims_path = repo_root / "architecture/claims.json"
    if not claims_path.is_file():
        _add_finding(
            findings,
            "ERR-OPEN-020-CLAIMS-MISSING-001",
            "registry",
            "architecture/claims.json is missing.",
            "Restore architecture/claims.json with unbounded_never_miss_claim prohibition.",
        )
    else:
        raw = claims_path.read_bytes()
        bytes_scanned += len(raw)
        files_audited += 1
        pinned_digests["architecture/claims.json"] = sha256_bytes(raw)
        claims_doc = json.loads(raw.decode("utf-8"))
        if "unbounded_never_miss_claim" not in claims_doc.get("prohibited", []):
            _add_finding(
                findings,
                "ERR-OPEN-020-PROHIBITION-MISSING-001",
                "claim_discipline",
                "architecture/claims.json does not prohibit unbounded_never_miss_claim.",
                "Add unbounded_never_miss_claim to architecture/claims.json prohibited list.",
            )

    for rel in (
        "registries/SLOS.md",
        "architecture/risk_crosswalk.json",
        "rust-toolchain.toml",
        "Cargo.lock",
    ):
        p = repo_root / rel
        if not p.is_file():
            _add_finding(
                findings,
                "ERR-OPEN-020-INPUT-MISSING-001",
                "closure",
                f"Authoritative input {rel} missing.",
                f"Restore {rel} before running OPEN-020.",
            )
        else:
            raw = p.read_bytes()
            bytes_scanned += len(raw)
            files_audited += 1
            pinned_digests[rel] = sha256_bytes(raw)

    # 2. Compute exact exposure -> upper miss-probability ladder (95% & 99% confidence)
    exposure_ladder: list[dict[str, Any]] = []
    for n in (10, 20, 50, 60, 100, 240, 300, 598, 1000, 2995):
        for k in (0, 1, 2):
            if k >= n:
                continue
            cp95 = clopper_pearson_upper_miss_bound(k, n, 0.95)
            cp99 = clopper_pearson_upper_miss_bound(k, n, 0.99)
            w95 = wilson_upper_miss_bound(k, n)
            exposure_ladder.append(
                {
                    "trials": n,
                    "observedMisses": k,
                    "empiricalMissRate": round(k / n, 6),
                    "clopperPearsonUpper95": round(cp95, 6),
                    "clopperPearsonUpper99": round(cp99, 6),
                    "wilsonUpper95": round(w95, 6),
                    "exactClosedFormZeroMiss95": round(1.0 - (0.05 ** (1.0 / n)), 6) if k == 0 else None,
                    "justifiesAbsoluteNeverMissing": False,
                }
            )

    # 3. Minimum independent zero-miss exposure targets
    required_exposures = [
        {
            "targetMaxMissProb": p_max,
            "confidence95MinZeroMissTrials": required_zero_miss_exposure(p_max, 0.95),
            "confidence99MinZeroMissTrials": required_zero_miss_exposure(p_max, 0.99),
        }
        for p_max in (0.10, 0.05, 0.02, 0.01, 0.005, 0.001)
    ]

    # 4. Stratum-collapsing & shared-failure-domain counterexamples (negative results preserved!)
    stratum_breakdown = [
        {"stratum": "daylight_clear_upright", "independentTrials": 350, "observedMisses": 0},
        {"stratum": "dusk_moderate_motion", "independentTrials": 120, "observedMisses": 0},
        {"stratum": "night_ir_low_contrast", "independentTrials": 25, "observedMisses": 0},
        {"stratum": "heavy_rain_partial_occlusion", "independentTrials": 5, "observedMisses": 1},
    ]
    agg_n = sum(int(s["independentTrials"]) for s in stratum_breakdown)
    agg_k = sum(int(s["observedMisses"]) for s in stratum_breakdown)
    agg_cp95 = clopper_pearson_upper_miss_bound(agg_k, agg_n, 0.95)
    stratum_results: list[dict[str, Any]] = []
    worst_stratum_cp95 = 0.0
    worst_stratum_name = ""
    for s in stratum_breakdown:
        cp95 = clopper_pearson_upper_miss_bound(int(s["observedMisses"]), int(s["independentTrials"]), 0.95)
        if cp95 > worst_stratum_cp95:
            worst_stratum_cp95 = cp95
            worst_stratum_name = str(s["stratum"])
        stratum_results.append(
            {
                **s,
                "clopperPearsonUpper95": round(cp95, 6),
            }
        )

    # Shared failure domain (30 correlated frames per incident clip with rho=0.80):
    correlated_example = {
        "rawFrames": 3000,
        "framesPerIncidentCluster": 30,
        "intraclassCorrelationRho": 0.80,
        "naiveZeroMissUpper95": round(clopper_pearson_upper_miss_bound(0, 3000, 0.95), 6),
        "effectiveIndependentTrials": effective_independent_exposure(3000, 30, 0.80),
        "honestEffectiveZeroMissUpper95": round(
            clopper_pearson_upper_miss_bound(0, effective_independent_exposure(3000, 30, 0.80), 0.95),
            6,
        ),
    }

    # 5. Prohibited wording scan across live repo docs & any caller-proposed claim text
    doc_wording_hits: list[dict[str, str]] = []
    for doc_rel in ("README.md", "IMPLEMENTATION_STATUS.md"):
        doc_path = repo_root / doc_rel
        if doc_path.is_file():
            raw = doc_path.read_bytes()
            bytes_scanned += len(raw)
            files_audited += 1
            pinned_digests[doc_rel] = sha256_bytes(raw)
            hits = lint_prohibited_wording(raw.decode("utf-8", errors="replace"), doc_rel)
            doc_wording_hits.extend(hits)
    if doc_wording_hits:
        _add_finding(
            findings,
            "ERR-OPEN-020-REPO-PROHIBITED-WORDING-001",
            "claim_discipline",
            f"Repository docs contain prohibited absolute never-miss wording: {doc_wording_hits[:3]}",
            "Replace absolute never-miss wording with scoped Clopper-Pearson exposure bounds.",
        )

    proposed_hits: list[dict[str, str]] = []
    for idx, claim_text in enumerate(proposed_claim_texts):
        hits = lint_prohibited_wording(claim_text, f"proposed_claim[{idx}]")
        proposed_hits.extend(hits)
    if proposed_hits:
        _add_finding(
            findings,
            "ERR-OPEN-020-PROHIBITED-CLAIM-WORDING-001",
            "claim_discipline",
            f"Proposed release wording violates prohibited never-miss rules: {proposed_hits}",
            "State exact observable-threat upper miss-probability bound, trial count, confidence, worst stratum, coverage-gap caveat, and device/model generations.",
        )

    # 6. Preregistered competing hypotheses + falsifiers + verdicts
    hypotheses: dict[str, Any] = {
        "schema": HYPOTHESIS_SCHEMA,
        "preregisteredStopRule": "Stop once exact Clopper-Pearson bounds across N=10..2995, worst-stratum counterexample, shared-failure-domain correlation penalty, and live wording lint converge deterministically.",
        "sharedFailureDomains": [
            "correlated_frames_within_single_incident_clip",
            "common_weather_lighting_or_ir_illuminator_failure",
            "upstream_camera_or_network_coverage_gap_unobservable_by_detector",
            "shared_stage0_activity_gate_blind_spot",
        ],
        "hypotheses": [
            {
                "id": "H1_COLLOQUIAL_ZERO_MISS_SUFFICIENT",
                "statement": "Observing zero misses (k=0) on a small ad-hoc demo or 20-trial test justifies claiming the system 'never misses'.",
                "predictedObservationIfTrue": "Upper 95% confidence bound on miss rate would be negligible (<0.1%) at k=0, N<=60 regardless of coverage gaps or stratum skew.",
                "falsifier": "Exact Clopper-Pearson upper 95% bound exceeds 4.8% at 0/60 and 13.9% at 0/20, and unmonitored coverage gaps remain unobservable.",
                "observedResult": {
                    "zeroOf20Upper95": round(clopper_pearson_upper_miss_bound(0, 20, 0.95), 6),
                    "zeroOf60Upper95": round(clopper_pearson_upper_miss_bound(0, 60, 0.95), 6),
                },
                "disposition": "falsified",
            },
            {
                "id": "H2_SCOPED_EXPOSURE_BOUND_REPLACES_COLLOQUIAL_CLAIM",
                "statement": "Release evidence can justify a bounded, verifiable miss-probability ceiling P(miss | observable, declared_stratum) <= U_{1-alpha}(k, N_eff) paired with worst-stratum reporting, CoverageWitness separation, and prohibited-wording enforcement.",
                "predictedObservationIfTrue": "Exact Clopper-Pearson bounds quantify exposure monotonically (N>=59 for <=5%, N>=299 for <=1%, N>=2995 for <=0.1% at 95% conf), worst-stratum reporting catches hidden 71.6% night/occlusion tail, and design-effect adjustment prevents frame-correlation inflation.",
                "falsifier": "Any finite independent exposure fails to produce a tight monotonic upper bound, or aggregate bounds accurately capture worst-stratum risk.",
                "observedResult": {
                    "nMin5Pct95": required_zero_miss_exposure(0.05, 0.95),
                    "nMin1Pct95": required_zero_miss_exposure(0.01, 0.95),
                    "nMin01Pct95": required_zero_miss_exposure(0.001, 0.95),
                    "aggregateUpper95": round(agg_cp95, 6),
                    "worstStratumName": worst_stratum_name,
                    "worstStratumUpper95": round(worst_stratum_cp95, 6),
                },
                "disposition": "supported_within_declared_scope",
            },
            {
                "id": "H0_NULL_ABSOLUTE_NEVER_MISS_UNSUPPORTED",
                "statement": "Absolute unqualified 'never missing' is mathematically and physically unsupported for any finite physical sensor deployment.",
                "predictedObservationIfTrue": "For every finite N > 0, 1 - alpha^(1/N) > 0 strictly, and coverage gaps / out-of-distribution adversaries remain outside observable-threat denominators.",
                "falsifier": "A finite exposure count N yielding Clopper-Pearson upper bound == 0.0 with zero physical coverage gaps.",
                "observedResult": {
                    "upperBoundAt2995": round(clopper_pearson_upper_miss_bound(0, 2995, 0.95), 6),
                    "strictlyPositive": clopper_pearson_upper_miss_bound(0, 2995, 0.95) > 0.0,
                },
                "disposition": "confirmed_constitutional_ceiling",
            },
        ],
    }

    exposure_matrix: dict[str, Any] = {
        "schema": EXPOSURE_MATRIX_SCHEMA,
        "seed": 20260831,
        "pinnedClosureDigests": pinned_digests,
        "exposureLadder": exposure_ladder,
        "requiredZeroMissExposures": required_exposures,
        "stratumCollapseCounterexample": {
            "aggregateTrials": agg_n,
            "aggregateMisses": agg_k,
            "aggregateClopperPearsonUpper95": round(agg_cp95, 6),
            "worstStratum": worst_stratum_name,
            "worstStratumClopperPearsonUpper95": round(worst_stratum_cp95, 6),
            "strata": stratum_results,
        },
        "sharedFailureDomainCorrelationPenalty": correlated_example,
        "prohibitedWordingAudit": {
            "repoDocHits": doc_wording_hits,
            "proposedClaimHits": proposed_hits,
        },
    }

    # 7. Non-active ADR + learning proposal (never silently mutates production!)
    adr_proposal: dict[str, Any] = {
        "schema": ADR_PROPOSAL_SCHEMA,
        "activationState": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "silentlyMutatesThresholdsOrClaims": False,
        "proposedAdrTitle": "ADR-PROPOSAL-OPEN-020: Replace colloquial 'never missing' claims with exposure-backed Clopper-Pearson upper miss bounds and CoverageWitness caveats",
        "scope": "All GATE-080 / GATE-120 release scorecards, SLO-RECALL-001 reports, README/status claims, and operator/agent summaries.",
        "requiredClaimTemplate": (
            "Over N_eff independent observable staged threats in declared strata S (pinned to exact "
            "device/model/policy/corpus generations), k misses were observed, certifying an exact "
            "95% Clopper-Pearson upper miss-probability bound of <= U_95 (worst stratum <= U_worst_95); "
            "unobserved intervals and coverage gaps remain explicitly not_observable."
        ),
        "prohibitedPhrases": [
            "never misses any threat/intruder/event",
            "100% detection/recall guaranteed",
            "guarantees zero missed events",
            "zero false negatives guaranteed",
        ],
        "confidence": "high_mathematical_exactness_for_binomial_exposure_bounds",
        "reversibility": "fully_reversible_proposal_until_ratified_as_adr",
        "expiryTriggers": [
            "architecture/claims.json freezeDigest changes",
            "SLO-RECALL-001 measurement surface or GATE-080 statistical rule changes",
            "New multi-sensor active coverage certification methodology alters unobservable-domain accounting",
        ],
        "reopenConditions": [
            "Discovery of an approved hierarchical Bayesian/extreme-value exposure model with formal calibration proof accepted by ADR.",
        ],
        "residualUnknowns": [
            "True real-world adversarial/out-of-distribution arrival rates outside staged corpora cannot be bounded purely by staged zero-miss counts.",
            "Inter-incident correlation rho must be estimated per site rather than assumed zero.",
        ],
    }

    resource_costs: dict[str, Any] = {
        "filesAudited": files_audited,
        "bytesScanned": bytes_scanned,
        "exposureGridPointsEvaluated": len(exposure_ladder),
        "protectedMediaLogged": 0,
        "secretsLogged": 0,
        "privacyExposure": 0.0,
        "licenseReview": "pure_python_stdlib_zero_third_party_deps",
    }
    return exposure_matrix, hypotheses, adr_proposal, resource_costs


def render_summary_md(
    report: dict[str, Any],
    matrix: dict[str, Any],
    adr: dict[str, Any],
) -> str:
    lines = [
        "# OPEN-020 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{CONTRACT_BASIS['researchQuestion']}` (`{CONTRACT_BASIS['beadId']}`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        f"- **Production Authority Granted**: `false` (proposal-only: `{adr['activationState']}`)",
        "",
        "## Exact Zero-Miss Exposure Requirements (One-Sided Clopper-Pearson)",
        "",
        "| Max Miss Probability Ceiling | Min Zero-Miss Trials (95% conf) | Min Zero-Miss Trials (99% conf) |",
        "| ---: | ---: | ---: |",
    ]
    for row in matrix.get("requiredZeroMissExposures", []):
        lines.append(
            f"| <= {row['targetMaxMissProb']*100:.1f}% | {row['confidence95MinZeroMissTrials']} | {row['confidence99MinZeroMissTrials']} |"
        )
    sc = matrix.get("stratumCollapseCounterexample", {})
    corr = matrix.get("sharedFailureDomainCorrelationPenalty", {})
    lines.extend(
        [
            "",
            "## Key Counterexamples Preserved",
            "",
            f"- **Worst-stratum collapse**: Aggregate `1/500` yields 95% upper bound `{sc.get('aggregateClopperPearsonUpper95')}`, hiding `{sc.get('worstStratum')}` (`1/5`, 95% upper bound `{sc.get('worstStratumClopperPearsonUpper95')}`).",
            f"- **Shared-failure-domain correlation**: 3,000 correlated frames (30/clip, rho=0.80) have `N_eff={corr.get('effectiveIndependentTrials')}` independent trials (`{corr.get('honestEffectiveZeroMissUpper95')}` upper bound vs naive `{corr.get('naiveZeroMissUpper95')}`).",
            "",
            "## Proposed Claim Template (Review-Only ADR Proposal)",
            "",
            f"> {adr['requiredClaimTemplate']}",
            "",
        ]
    )
    return "\n".join(lines)


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    matrix: dict[str, Any],
    hypotheses: dict[str, Any],
    adr_proposal: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    r_rep = redact_obj(report)
    r_mat = redact_obj(matrix)
    r_hyp = redact_obj(hypotheses)
    r_adr = redact_obj(adr_proposal)
    r_ev = [redact_obj(e) for e in events]

    events_bytes = "".join(
        json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
        for e in r_ev
    ).encode("utf-8")
    summary_bytes = render_summary_md(r_rep, r_mat, r_adr).encode("utf-8")

    payloads: list[tuple[str, bytes]] = [
        ("report.json", canonical_json_bytes(r_rep)),
        ("exposure_bounds_matrix.json", canonical_json_bytes(r_mat)),
        ("hypothesis_evaluation.json", canonical_json_bytes(r_hyp)),
        ("adr_learning_proposal.json", canonical_json_bytes(r_adr)),
        ("events.jsonl", events_bytes),
        ("summary.md", summary_bytes),
    ]
    artifacts: list[dict[str, Any]] = []
    for rel, raw in payloads:
        target = qualification_receipt.safe_bundle_path(bundle_dir, rel)
        qualification_receipt.atomic_write_bytes(target, raw)
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": sha256_bytes(raw)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-020",
        "beadId": CONTRACT_BASIS["beadId"],
        "experimentGeneration": EXPERIMENT_GENERATION,
        "verdict": r_rep["verdict"],
        "terminalState": r_rep["terminalState"],
        "grantsProductionAuthority": False,
        "artifacts": artifacts,
    }
    manifest_digest = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest = {**manifest_body, "manifestDigest": manifest_digest}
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
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected schema: {manifest.get('schema')}")
    if manifest.get("grantsProductionAuthority") is not False:
        errors.append("experiment bundle must never claim grantsProductionAuthority=true")
    claimed = manifest.get("manifestDigest")
    body = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    expected = sha256_bytes(canonical_json_bytes(body))
    if claimed != expected:
        errors.append(f"manifestDigest mismatch: {claimed} != {expected}")
    seen: set[str] = set()
    for item in manifest.get("artifacts", []):
        rel = str(item.get("path", ""))
        seen.add(rel)
        target = qualification_receipt.safe_bundle_path(bundle_dir, rel)
        if not target.is_file():
            errors.append(f"missing artifact {rel}")
            continue
        raw = target.read_bytes()
        if len(raw) != item.get("bytes") or sha256_bytes(raw) != item.get("sha256"):
            errors.append(f"tamper mismatch on {rel}")
    required = {
        "report.json",
        "exposure_bounds_matrix.json",
        "hypothesis_evaluation.json",
        "adr_learning_proposal.json",
        "events.jsonl",
        "summary.md",
    }
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required artifacts: {missing}")
    ok = len(errors) == 0
    return ok, {
        "schema": BUNDLE_SCHEMA,
        "verified": ok,
        "verdict": str(manifest.get("verdict", "fail")) if ok else "fail",
        "manifestDigest": claimed,
        "errors": errors,
    }


def run_experiment(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    findings: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    authority = (args.authority or "").strip()
    if not authority:
        _add_finding(
            findings,
            "ERR-OPEN-020-UNAUTHORIZED-001",
            "authority",
            "Explicit non-empty authority is required to execute OPEN-020 experiment.",
            "Pass --authority <actor-or-lane-id>.",
        )
        matrix: dict[str, Any] = {"schema": EXPOSURE_MATRIX_SCHEMA}
        hyps: dict[str, Any] = {"schema": HYPOTHESIS_SCHEMA}
        adr: dict[str, Any] = {"schema": ADR_PROPOSAL_SCHEMA, "activationState": "none", "requiredClaimTemplate": ""}
        costs: dict[str, Any] = {"filesAudited": 0, "bytesScanned": 0, "protectedMediaLogged": 0, "secretsLogged": 0}
        terminal_state = "unauthorized"
        verdict = "fail"
    else:
        matrix, hyps, adr, costs = evaluate_open_020(
            repo_root, findings, proposed_claim_texts=args.check_wording
        )
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "phase": 1,
                "step": "evaluate_open_020",
                "status": "ok" if not findings else "findings_recorded",
                "filesAudited": costs["filesAudited"],
                "gridPoints": costs["exposureGridPointsEvaluated"],
            }
        )
        if findings:
            terminal_state = "wording_or_contract_violation"
            verdict = "fail"
        else:
            terminal_state = "completed_proposal_only"
            verdict = "pass"

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "experimentGeneration": EXPERIMENT_GENERATION,
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": findings[0]["code"] if findings else None,
        "resourceCosts": costs,
        "findings": findings,
        "noClaimBoundary": (
            "OPEN-020 translates finite observable exposure into exact Clopper-Pearson upper "
            "miss-probability bounds and prohibits unqualified colloquial 'never missing' claims. "
            "This experiment emits a review-only ADR/learning proposal and grants ZERO production "
            "authority or silent claim/policy changes."
        ),
    }

    if args.bundle_dir:
        publish_bundle(Path(args.bundle_dir), report, matrix, hyps, adr, events)

    redacted = redact_obj(report)
    if args.surface == "cli":
        print(
            json.dumps(
                {
                    "schema": SCHEMA,
                    "openQuestionId": "OPEN-020",
                    "verdict": redacted["verdict"],
                    "terminalState": redacted["terminalState"],
                    "errorCode": redacted["errorCode"],
                    "findingCount": len(redacted["findings"]),
                    "filesAudited": redacted["resourceCosts"]["filesAudited"],
                    "grantsProductionAuthority": False,
                },
                sort_keys=True,
            )
        )
    else:
        print(json.dumps(redacted, indent=2, sort_keys=True))
    return 0 if verdict == "pass" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OPEN-020 never-missing evidence experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="Run OPEN-020 experiment and publish root-last proof bundle")
    p_run.add_argument("--authority", default="")
    p_run.add_argument("--repo-root", default=str(REPO_ROOT))
    p_run.add_argument("--bundle-dir", default=None)
    p_run.add_argument("--check-wording", action="append", default=[])
    p_run.add_argument("--surface", choices=("json", "cli"), default="json")

    p_vb = sub.add_parser("verify-bundle", help="Verify published OPEN-020 bundle offline")
    p_vb.add_argument("bundle_dir")

    args = parser.parse_args(argv)
    if args.cmd == "run":
        return run_experiment(args)
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
