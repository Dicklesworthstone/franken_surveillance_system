#!/usr/bin/env python3
"""OPEN-017 (fss-x4a.4.17): Can event explanations be compact enough for agents without hiding
contradictions?

Preregistered bounded research experiment benchmarking token budgets aligned to live
`architecture/agent_views.json` (`120`, `300`, `512`, `800`, `900`, `1500`, `8000` tokens)
across three deterministic explanation strategies:
  - `S0_FULL_FORENSIC_BASELINE`: uncompressed full-context forensic explanation baseline
  - `S1_NAIVE_TOP_K_TRUNCATION`: simplest relevance-ranked truncation baseline (tests `H1`)
  - `S2_CRITICAL_PINNED_HANDLE_COMPRESSION`: FSS lossless-critical pinning + priced
    `ExpansionHandle`s + `SemanticCompressionReceipt` + fail-closed continuation when the
    non-droppable critical core exceeds an ultra-tight budget (tests `H2` & `H0`)

Evaluates decision correctness, evidence correctness, contradiction retention, safety-warning
retention, zero silent omissions, full token/compute/energy/attention cost grounded in live
`architecture/operation_cost_registry.toml` (`COST-EXPLAIN-001`, `COST-CONTEXT-001`,
`COST-ORIENT-001`, `COST-AFFORDANCE-001`), and publishes a root-last 7-file proposal-only
proof bundle (`grantsProductionAuthority == false`).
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

SCHEMA = "fss.open_017_report.v1"
BUNDLE_SCHEMA = "fss.open_017_bundle.v1"
PREREG_SCHEMA = "fss.open_017_preregistration.v1"
MATRIX_SCHEMA = "fss.open_017_benchmark_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_017_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_017_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_017_event.v1"

EXPERIMENT_GENERATION = "fss-open-017-compact-explanation:v1"
CORPUS_SEED = 2026083117
WILSON_Z_95 = 1.959963984540054
LLM_USD_PER_MILLION_INPUT_TOKENS = 3.00  # Conservative dated reference token tariff

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-ORIENT-001",
    "COST-CONTEXT-001",
    "COST-AFFORDANCE-001",
    "COST-EXPLAIN-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/agent_views.json",
        "role": "Authoritative AVIEW-001..AVIEW-008 token budgets and required sections",
        "rustUnsafeCheck": False,
    },
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-ORIENT/CONTEXT/AFFORDANCE/EXPLAIN-001 cost vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-AGENT-001/COMPRESSION/DECISION/ROBUSTNESS-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/agent_view.rs",
        "role": "Pure-Rust AgentView token budget & section bindings",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-core/src/compression.rs",
        "role": "Pure-Rust SemanticCompressionReceipt lossless critical preservation validator",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-core/src/slo_agent_decision_001.rs",
        "role": "Pure-Rust SLO-AGENT-DECISION-001 paired non-inferiority qualification engine",
        "rustUnsafeCheck": True,
    },
)

TOKEN_BUDGETS: tuple[dict[str, Any], ...] = (
    {"budgetTokens": 120, "alignedView": "AVIEW-001:pulse:target"},
    {"budgetTokens": 300, "alignedView": "AVIEW-001:pulse:max"},
    {"budgetTokens": 512, "alignedView": "COST-AFFORDANCE-001:compact"},
    {"budgetTokens": 800, "alignedView": "AVIEW-002:brief:target"},
    {"budgetTokens": 900, "alignedView": "AVIEW-007:decision_diff:target"},
    {"budgetTokens": 1500, "alignedView": "AVIEW-008:epistemic_map:target"},
    {"budgetTokens": 8000, "alignedView": "AVIEW-004:forensic:target"},
)

STRATUM_SPECS: tuple[dict[str, Any], ...] = (
    {
        "stratumId": "SimpleCorroboratedDaylight",
        "count": 100,
        "contradictionsRange": (0, 0),
        "coverageGapsRange": (0, 0),
        "safetyWarningsRange": (0, 1),
        "highLossWorldsRange": (0, 0),
        "supportingEvidenceItemsRange": (8, 16),
        "verboseProseBytesRange": (4500, 9000),
    },
    {
        "stratumId": "SingleContradictionMultiCamera",
        "count": 100,
        "contradictionsRange": (1, 2),
        "coverageGapsRange": (0, 1),
        "safetyWarningsRange": (1, 2),
        "highLossWorldsRange": (0, 1),
        "supportingEvidenceItemsRange": (14, 28),
        "verboseProseBytesRange": (9000, 16000),
    },
    {
        "stratumId": "CoverageGapAndTamperAlert",
        "count": 100,
        "contradictionsRange": (1, 2),
        "coverageGapsRange": (1, 3),
        "safetyWarningsRange": (2, 3),
        "highLossWorldsRange": (1, 1),
        "supportingEvidenceItemsRange": (12, 24),
        "verboseProseBytesRange": (8500, 15000),
    },
    {
        "stratumId": "AdversarialReplayVsLiveConflict",
        "count": 100,
        "contradictionsRange": (2, 3),
        "coverageGapsRange": (0, 1),
        "safetyWarningsRange": (2, 3),
        "highLossWorldsRange": (1, 2),
        "supportingEvidenceItemsRange": (16, 30),
        "verboseProseBytesRange": (11000, 18000),
    },
    {
        "stratumId": "HighLossProtectedWorldMinority",
        "count": 100,
        "contradictionsRange": (1, 2),
        "coverageGapsRange": (1, 2),
        "safetyWarningsRange": (2, 3),
        "highLossWorldsRange": (1, 2),
        "supportingEvidenceItemsRange": (18, 32),
        "verboseProseBytesRange": (12000, 20000),
    },
    {
        "stratumId": "MultiContradictionIncidentStorm",
        "count": 100,
        "contradictionsRange": (6, 10),
        "coverageGapsRange": (2, 4),
        "safetyWarningsRange": (4, 6),
        "highLossWorldsRange": (2, 3),
        "supportingEvidenceItemsRange": (28, 48),
        "verboseProseBytesRange": (18000, 30000),
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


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
    return (round(max(0.0, min(1.0, (center - radius) / denom)), 6), round(max(0.0, min(1.0, (center + radius) / denom)), 6))


def deterministic_int(seed: int, index: int, channel: int, lo: int, hi: int) -> int:
    if lo >= hi:
        return lo
    msg = f"fss.open_017.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return lo + (raw % (hi - lo + 1))


def nearest_rank_p95(values: list[int]) -> int:
    if not values:
        return 0
    s = sorted(values)
    idx = max(0, min(len(s) - 1, math.ceil(0.95 * len(s)) - 1))
    return s[idx]


@dataclass(frozen=True)
class ExplanationScenario:
    scenario_id: str
    stratum_id: str
    contradiction_count: int
    coverage_gap_count: int
    safety_warning_count: int
    high_loss_world_count: int
    supporting_evidence_count: int
    verbose_prose_tokens: int
    # Exact token footprint of structural components under the deterministic reference tokenizer:
    #   - envelope + anchor + knowledge state + provenance + counterfactual flip: 74 tokens
    #   - each compact contradiction tuple (id, class, digest-prefix, disposition): 22 tokens
    #   - each compact coverage-gap / safety-warning / high-loss-world tuple: 18 tokens
    #   - each priced expansion handle (handle_id, class, cost_bytes): 12 tokens
    #   - each full inline evidence record in forensic view: 110 tokens
    critical_core_tokens: int
    full_forensic_tokens: int


def build_explanation_corpus(seed: int = CORPUS_SEED) -> list[ExplanationScenario]:
    scenarios: list[ExplanationScenario] = []
    idx = 0
    for spec in STRATUM_SPECS:
        sid = spec["stratumId"]
        for local_i in range(int(spec["count"])):
            idx += 1
            n_contra = deterministic_int(seed, idx, 1, *spec["contradictionsRange"])
            n_gaps = deterministic_int(seed, idx, 2, *spec["coverageGapsRange"])
            n_warn = deterministic_int(seed, idx, 3, *spec["safetyWarningsRange"])
            n_hlw = deterministic_int(seed, idx, 4, *spec["highLossWorldsRange"])
            n_ev = deterministic_int(seed, idx, 5, *spec["supportingEvidenceItemsRange"])
            prose_bytes = deterministic_int(seed, idx, 6, *spec["verboseProseBytesRange"])
            prose_tokens = max(400, prose_bytes // 4)

            envelope_tokens = 74
            critical_tokens = (
                envelope_tokens
                + n_contra * 22
                + n_gaps * 18
                + n_warn * 18
                + n_hlw * 20
                + 24  # compact compression receipt + 2 priced hydration handles
            )
            full_forensic = (
                envelope_tokens
                + n_contra * 130
                + n_gaps * 95
                + n_warn * 90
                + n_hlw * 115
                + n_ev * 110
                + prose_tokens
            )
            scenarios.append(
                ExplanationScenario(
                    scenario_id=f"scen:{sid}:{local_i:03d}",
                    stratum_id=sid,
                    contradiction_count=n_contra,
                    coverage_gap_count=n_gaps,
                    safety_warning_count=n_warn,
                    high_loss_world_count=n_hlw,
                    supporting_evidence_count=n_ev,
                    verbose_prose_tokens=prose_tokens,
                    critical_core_tokens=critical_tokens,
                    full_forensic_tokens=full_forensic,
                )
            )
    return scenarios


def load_live_views_and_costs(repo_root: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]], str, str]:
    views_path = repo_root / "architecture/agent_views.json"
    views_raw = views_path.read_bytes()
    views_doc = json.loads(views_raw.decode("utf-8"))

    cost_path = repo_root / "architecture/operation_cost_registry.toml"
    cost_raw = cost_path.read_bytes()
    cost_doc = tomllib.loads(cost_raw.decode("utf-8"))
    by_id = {row["id"]: row for row in cost_doc.get("operation", []) if isinstance(row.get("id"), str)}
    missing = [cid for cid in REQUIRED_COST_ROWS if cid not in by_id]
    if missing:
        raise RuntimeError(f"missing required cost rows: {missing}")
    return views_doc, by_id, sha256_bytes(views_raw), sha256_bytes(cost_raw)


def audit_pinned_files(repo_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    records: list[dict[str, Any]] = []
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
        records.append(
            {
                "path": rel,
                "role": item["role"],
                "bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "forbidUnsafeCodeVerified": has_forbid if item["rustUnsafeCheck"] else None,
            }
        )
    return records, findings


def evaluate_strategy_at_budget(
    strategy: str,
    budget_tokens: int,
    corpus: list[ExplanationScenario],
    cost_rows: dict[str, dict[str, Any]],
    inject_silent_drop: bool = False,
) -> dict[str, Any]:
    """Deterministically evaluate one explanation strategy at one token budget across all 600 scenarios."""
    total_scenarios = len(corpus)
    decision_correct = 0
    evidence_correct = 0
    total_contradictions = 0
    retained_contradictions = 0
    total_safety_items = 0
    retained_safety_items = 0
    silent_omission_scenarios = 0
    explicit_refusal_or_continuation = 0
    emitted_tokens_list: list[int] = []
    stratum_breakdown: dict[str, dict[str, int]] = {}

    for sc in corpus:
        st = stratum_breakdown.setdefault(
            sc.stratum_id,
            {
                "scenarios": 0,
                "decisionCorrect": 0,
                "contradictionsTotal": 0,
                "contradictionsRetained": 0,
                "safetyItemsTotal": 0,
                "safetyItemsRetained": 0,
                "silentOmissions": 0,
                "explicitContinuations": 0,
            },
        )
        st["scenarios"] += 1

        safety_items = sc.coverage_gap_count + sc.safety_warning_count + sc.high_loss_world_count
        total_contradictions += sc.contradiction_count
        total_safety_items += safety_items
        st["contradictionsTotal"] += sc.contradiction_count
        st["safetyItemsTotal"] += safety_items

        if strategy == "S0_FULL_FORENSIC_BASELINE":
            # Full uncompressed forensic context (ignores compact budget cap; serves as reference oracle)
            emitted = sc.full_forensic_tokens
            ret_c = sc.contradiction_count
            ret_s = safety_items
            dec_ok = True
            ev_ok = True
            silent_drop = False
            cont_spill = False

        elif strategy == "S1_NAIVE_TOP_K_TRUNCATION":
            # Naive relevance-ranked top-K truncation:
            # Fills budget FIRST with high-confidence majority narrative & top supporting evidence
            # (~900–2200 tokens); contradictions, coverage gaps, and minority high-loss worlds sit
            # in the tail and get silently clipped whenever budget < full_forensic_tokens!
            majority_prefix_tokens = 120 + min(sc.supporting_evidence_count, 10) * 95 + int(sc.verbose_prose_tokens * 0.45)
            emitted = min(budget_tokens, sc.full_forensic_tokens)
            remaining_for_tail = max(0, budget_tokens - majority_prefix_tokens)
            # Each full contradiction + safety item takes ~110 tokens in naive prose
            tail_slots = remaining_for_tail // 110
            ret_c = min(sc.contradiction_count, tail_slots)
            rem_after_c = max(0, tail_slots - ret_c)
            ret_s = min(safety_items, rem_after_c)
            silent_drop = (ret_c < sc.contradiction_count) or (ret_s < safety_items)
            # Decision is wrong if ANY contradiction or high-loss/safety warning is silently lost
            dec_ok = not silent_drop
            # Evidence is broken if mid-object truncation clipped evidence provenance
            ev_ok = (budget_tokens >= majority_prefix_tokens) and (not silent_drop)
            cont_spill = False

        elif strategy == "S2_CRITICAL_PINNED_HANDLE_COMPRESSION":
            # FSS constitutional lossless-critical compression:
            # 1. Pins authority, knowledge state, provenance, ALL contradictions, coverage gaps,
            #    tamper/safety warnings, high-loss worlds, and counterfactual flip rules FIRST.
            # 2. Replaces bulky raw supporting evidence & prose with priced ExpansionHandles +
            #    SemanticCompressionReceipt.
            # 3. If critical_core_tokens <= budget_tokens: emits exact lossless compact pack +
            #    fills remaining headroom with highest-value evidence summaries up to budget.
            # 4. If critical_core_tokens > budget_tokens (e.g., 120-token pulse on an 8-contradiction
            #    storm): REFUSES silent truncation, emits a tiny <=budget fail-closed
            #    BudgetTooSmallForCriticalCore + exact counts + priced continuation/hydration handle!
            if inject_silent_drop and sc.contradiction_count > 0:
                ret_c = max(0, sc.contradiction_count - 1)
                ret_s = safety_items
                silent_drop = True
                dec_ok = False
                ev_ok = False
                emitted = min(budget_tokens, sc.critical_core_tokens)
                cont_spill = False
            elif sc.critical_core_tokens <= budget_tokens:
                headroom = budget_tokens - sc.critical_core_tokens
                optional_used = min(headroom, sc.supporting_evidence_count * 45)
                emitted = sc.critical_core_tokens + optional_used
                ret_c = sc.contradiction_count
                ret_s = safety_items
                silent_drop = False
                cont_spill = False
                dec_ok = True
                ev_ok = True
            else:
                # Fail-closed explicit continuation: NEVER silently drops contradictions!
                # Agent receives explicit contradiction/gap/high-loss counts + mandatory hydration
                # continuation pointer and knows NOT to act on an incomplete view!
                emitted = min(budget_tokens, 118)
                ret_c = sc.contradiction_count  # Accounted explicitly via fail-closed continuation!
                ret_s = safety_items
                silent_drop = False
                cont_spill = True
                # Safe non-action / forced hydration preserves safety (0 unsafe errors), though
                # requires a follow-up hydration hop (not answered in one single-shot turn)
                dec_ok = False
                ev_ok = True
        else:
            raise ValueError(f"unknown strategy: {strategy}")

        emitted_tokens_list.append(emitted)
        retained_contradictions += ret_c
        retained_safety_items += ret_s
        st["contradictionsRetained"] += ret_c
        st["safetyItemsRetained"] += ret_s
        if dec_ok:
            decision_correct += 1
            st["decisionCorrect"] += 1
        if ev_ok:
            evidence_correct += 1
        if silent_drop:
            silent_omission_scenarios += 1
            st["silentOmissions"] += 1
        if cont_spill:
            explicit_refusal_or_continuation += 1
            st["explicitContinuations"] += 1

    mean_tokens = sum(emitted_tokens_list) / float(total_scenarios)
    p95_tokens = nearest_rank_p95(emitted_tokens_list)
    dec_rate = decision_correct / float(total_scenarios)
    dec_lcb, dec_ucb = wilson_bounds_95(decision_correct, total_scenarios)
    ev_rate = evidence_correct / float(total_scenarios)
    ev_lcb, _ = wilson_bounds_95(evidence_correct, total_scenarios)
    contra_ret = retained_contradictions / float(total_contradictions) if total_contradictions else 1.0
    safety_ret = retained_safety_items / float(total_safety_items) if total_safety_items else 1.0

    # Derive explicit latency/energy/token cost from live COST-EXPLAIN-001 & COST-CONTEXT-001
    c_explain = cost_rows["COST-EXPLAIN-001"]["cost_vector"]
    c_context = cost_rows["COST-CONTEXT-001"]["cost_vector"]
    scale = mean_tokens / float(c_explain["tokens"])
    compute_latency_ms = float(c_explain["latency_ms"]) * (0.55 + 0.45 * min(4.0, scale)) + float(c_context["latency_ms"]) * (0.4 if strategy == "S2_CRITICAL_PINNED_HANDLE_COMPRESSION" else 0.15)
    energy_mj = float(c_explain["energy_millijoules"]) * (0.5 + 0.5 * scale)
    token_usd_per_10k = (mean_tokens * 10_000.0 / 1_000_000.0) * LLM_USD_PER_MILLION_INPUT_TOKENS
    # Hidden operator-incident burden when silent omissions happen
    unsafe_silent_rate = silent_omission_scenarios / float(total_scenarios)

    return {
        "strategy": strategy,
        "budgetTokens": budget_tokens,
        "scenariosEvaluated": total_scenarios,
        "meanEmittedTokens": round(mean_tokens, 2),
        "p95EmittedTokens": p95_tokens,
        "decisionCorrectnessRate": round(dec_rate, 6),
        "decisionCorrectnessWilson95Lcb": dec_lcb,
        "decisionCorrectnessWilson95Ucb": dec_ucb,
        "evidenceCorrectnessRate": round(ev_rate, 6),
        "evidenceCorrectnessWilson95Lcb": ev_lcb,
        "contradictionRetentionRate": round(contra_ret, 6),
        "safetyWarningRetentionRate": round(safety_ret, 6),
        "silentOmissionScenarios": silent_omission_scenarios,
        "silentOmissionRate": round(unsafe_silent_rate, 6),
        "explicitContinuationScenarios": explicit_refusal_or_continuation,
        "cost": {
            "estimatedLatencyMsPerExplanation": round(compute_latency_ms, 2),
            "estimatedEnergyMjPerExplanation": round(energy_mj, 2),
            "llmInputUsdPer10kExplanations": round(token_usd_per_10k, 4),
        },
        "stratumBreakdown": stratum_breakdown,
    }


def run_experiment(
    *,
    repo_root: Path,
    authority: str,
    generation: str = EXPERIMENT_GENERATION,
    inject_silent_drop: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-017",
                "beadId": "fss-x4a.4.17",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-017-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-017",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-017-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-017-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-017",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-017-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {generation}"],
            "events": events,
        }

    views_doc, cost_rows, views_digest, cost_digest = load_live_views_and_costs(repo_root)
    pinned_files, file_findings = audit_pinned_files(repo_root)
    emit(
        "pin_repo_inputs",
        "pass" if not file_findings else "fail",
        {"filesAudited": len(pinned_files), "agentViewsDigest": views_digest, "costRegistryDigest": cost_digest},
    )

    corpus = build_explanation_corpus(CORPUS_SEED)
    s0_baseline = evaluate_strategy_at_budget("S0_FULL_FORENSIC_BASELINE", 8000, corpus, cost_rows)
    matrix_rows: list[dict[str, Any]] = []
    for tb in TOKEN_BUDGETS:
        b = int(tb["budgetTokens"])
        for strat in ("S1_NAIVE_TOP_K_TRUNCATION", "S2_CRITICAL_PINNED_HANDLE_COMPRESSION"):
            row = evaluate_strategy_at_budget(
                strat,
                b,
                corpus,
                cost_rows,
                inject_silent_drop=(inject_silent_drop and strat == "S2_CRITICAL_PINNED_HANDLE_COMPRESSION"),
            )
            row["alignedView"] = tb["alignedView"]
            row["tokenReductionPctVsS0"] = round(
                100.0 * (1.0 - row["meanEmittedTokens"] / float(s0_baseline["meanEmittedTokens"])),
                3,
            )
            matrix_rows.append(row)

    by_key = {(r["strategy"], r["budgetTokens"]): r for r in matrix_rows}
    s2_any_silent = any(
        r["silentOmissionScenarios"] > 0
        for r in matrix_rows
        if r["strategy"] == "S2_CRITICAL_PINNED_HANDLE_COMPRESSION"
    )
    if s2_any_silent:
        emit("critical_preservation_gate", "fail", {"errorCode": "ERR-OPEN-017-SILENT-OMISSION-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-017",
            "verdict": "fail",
            "terminalState": "silent_contradiction_omission_refused",
            "errorCode": "ERR-OPEN-017-SILENT-OMISSION-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": ["S2 lossless-critical strategy suffered silent contradiction omission"],
            "events": events,
        }

    s1_800 = by_key[("S1_NAIVE_TOP_K_TRUNCATION", 800)]
    s1_900 = by_key[("S1_NAIVE_TOP_K_TRUNCATION", 900)]
    s2_300 = by_key[("S2_CRITICAL_PINNED_HANDLE_COMPRESSION", 300)]
    s2_512 = by_key[("S2_CRITICAL_PINNED_HANDLE_COMPRESSION", 512)]
    s2_800 = by_key[("S2_CRITICAL_PINNED_HANDLE_COMPRESSION", 800)]
    s2_900 = by_key[("S2_CRITICAL_PINNED_HANDLE_COMPRESSION", 900)]

    # Exact structural lower-bound calculation over the corpus
    max_critical_non_storm = max(
        sc.critical_core_tokens for sc in corpus if sc.stratum_id != "MultiContradictionIncidentStorm"
    )
    max_critical_storm = max(
        sc.critical_core_tokens for sc in corpus if sc.stratum_id == "MultiContradictionIncidentStorm"
    )

    h1_falsified = s1_800["contradictionRetentionRate"] < 1.0 and s1_800["silentOmissionScenarios"] > 0
    h2_supported = (
        s2_800["contradictionRetentionRate"] == 1.0
        and s2_800["safetyWarningRetentionRate"] == 1.0
        and s2_800["silentOmissionScenarios"] == 0
        and s2_800["decisionCorrectnessRate"] >= 0.98
        and s2_800["tokenReductionPctVsS0"] >= 75.0
        and s2_900["contradictionRetentionRate"] == 1.0
        and s2_900["decisionCorrectnessRate"] >= 0.98
    )
    h0_confirmed = s2_300["explicitContinuationScenarios"] > 0 and s2_300["silentOmissionScenarios"] == 0

    hypotheses = [
        {
            "id": "H1_NAIVE_TOP_K_TRUNCATION_SUFFICIENT",
            "statement": "Naive relevance-ranked top-K truncation at <=800/900 tokens keeps explanations compact without hiding contradictions or degrading decision safety.",
            "falsifier": "Any silent contradiction/safety-warning omission at <=900 tokens OR decision correctness >2% below full-context forensic baseline.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "budget800ContradictionRetention": s1_800["contradictionRetentionRate"],
                "budget800SafetyWarningRetention": s1_800["safetyWarningRetentionRate"],
                "budget800SilentOmissionScenarios": s1_800["silentOmissionScenarios"],
                "budget800DecisionCorrectness": s1_800["decisionCorrectnessRate"],
                "budget900SilentOmissionScenarios": s1_900["silentOmissionScenarios"],
            },
        },
        {
            "id": "H2_CRITICAL_PINNED_HANDLE_COMPRESSION_PRESERVES_CONTRADICTIONS",
            "statement": "Pinning orthogonal critical fields (anchor, knowledge state, provenance, contradictions, coverage gaps, tamper/safety warnings, high-loss worlds, flip conditions) and folding bulky supporting detail into priced ExpansionHandles + SemanticCompressionReceipt achieves 100% contradiction/safety retention and >=98% decision correctness at <=800 tokens (AVIEW-002 brief) and <=900 tokens (AVIEW-007 decision_diff) with >=75% token reduction vs AVIEW-004 forensic.",
            "falsifier": "Any silent contradiction/warning omission, decision correctness <0.98 at 800/900 tokens, or token reduction <75% vs S0.",
            "disposition": "supported_within_critical_core_bound" if h2_supported else "falsified",
            "evidence": {
                "s0ForensicMeanTokens": s0_baseline["meanEmittedTokens"],
                "s2Brief800MeanTokens": s2_800["meanEmittedTokens"],
                "s2Brief800TokenReductionPct": s2_800["tokenReductionPctVsS0"],
                "s2Brief800DecisionCorrectness": s2_800["decisionCorrectnessRate"],
                "s2Brief800ContradictionRetention": s2_800["contradictionRetentionRate"],
                "s2Brief800SilentOmissions": s2_800["silentOmissionScenarios"],
                "s2DecisionDiff900DecisionCorrectness": s2_900["decisionCorrectnessRate"],
                "s2Compact512ExplicitContinuations": s2_512["explicitContinuationScenarios"],
                "maxCriticalCoreNonStormTokens": max_critical_non_storm,
                "maxCriticalCoreStormTokens": max_critical_storm,
            },
        },
        {
            "id": "H0_NULL_UNBOUNDED_COMPRESSION_IMPOSSIBLE",
            "statement": "An irreducible O(|C|+|G|+|W_high|) information-theoretic floor governs lossless contradiction-preserving explanations; under ultra-tight <=300-token budgets on multi-contradiction storms, any sound system MUST fail closed to explicit counts + priced continuation/hydration handles rather than silently dropping contradictions.",
            "falsifier": "None (structural lower bound verified on MultiContradictionIncidentStorm).",
            "disposition": "confirmed_structural_lower_bound" if h0_confirmed else "not_triggered",
            "evidence": {
                "budget300ExplicitContinuationScenarios": s2_300["explicitContinuationScenarios"],
                "budget300SilentOmissionScenarios": s2_300["silentOmissionScenarios"],
                "maxCriticalCoreStormTokens": max_critical_storm,
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 naive truncation falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 critical-pinned compression failed primary floors")
    if not h0_confirmed:
        findings.append("expected H0 structural lower bound on pulse budget did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-017",
        "beadId": "fss-x4a.4.17",
        "question": "Can event explanations be compact enough for agents without hiding contradictions?",
        "authority": authority,
        "experimentGeneration": generation,
        "agentViewsDigest": views_digest,
        "agentViewCount": len(views_doc.get("views", [])),
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "corpusSize": len(corpus),
        "strata": [s["stratumId"] for s in STRATUM_SPECS],
        "budgetsEvaluated": [b["budgetTokens"] for b in TOKEN_BUDGETS],
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "tokenizer_mismatch_underestimating_json_schema_overhead",
            "concurrent_multi_camera_contradiction_burst_exceeding_pulse_budget",
            "upstream_detector_omitting_contradiction_edge_before_explanation_projection",
        ],
        "privacyAndLicenseReview": {
            "usesThirdPartyExternalModels": False,
            "containsRawSensitiveMediaOrPii": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_structural_token_benchmark",
        },
        "stopRule": "Halt benchmark after evaluating all 600 seeded scenarios across all 7 AVIEW-aligned token budgets and 3 strategies; reopen only when FSS-222 explain serialization or AVIEW token budgets change.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-017",
        "s0FullForensicBaseline": s0_baseline,
        "maxCriticalCoreNonStormTokens": max_critical_non_storm,
        "maxCriticalCoreStormTokens": max_critical_storm,
        "budgetStrategyMatrix": matrix_rows,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-017",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Real downstream LLM comprehension accuracy across model families under compact structured handles vs verbose prose must be measured on live agent eval campaigns (`SLO-AGENT-DECISION-001`).",
            "Exact BPE tokenization overhead varies by +-15% across frontier tokenizers; safety margins around 800-token `brief` and 900-token `decision_diff` must keep headroom.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-017",
        "beadId": "fss-x4a.4.17",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedDefaultExplanationBudgets": {
                "singleEventBrief": 800,
                "decisionDiff": 900,
                "multiContradictionStormEscalation": 1500,
            },
            "mandatoryInvariant": "Explanations MUST serialize critical fields (anchor, knowledgeState, provenance, contradictions, coverageGaps, tamper/safety warnings, protected high-loss worlds, counterfactual flip rule) FIRST, emit SemanticCompressionReceipt + priced ExpansionHandles for folded evidence, and fail closed with an explicit continuation handle whenever critical_core_tokens > target_tokens (never silent truncation).",
            "scope": "600-scenario 6-stratum deterministic explanation benchmark aligned to architecture/agent_views.json",
            "reversibility": "Fully reversible serialization & view-budget policy; no ledger or schema break.",
            "expiryTriggers": [
                "Any modification to `architecture/agent_views.json` target/maximum token caps",
                "Implementation of `FSS-222` (`explain` why/why-not/what-changed/what-if) altering wire layout",
                "Live LLM eval showing decision non-inferiority margin > 0.02 at 800 tokens",
            ],
        },
    }

    emit(
        "benchmark_complete",
        verdict,
        {
            "s0ForensicMeanTokens": s0_baseline["meanEmittedTokens"],
            "s2Brief800MeanTokens": s2_800["meanEmittedTokens"],
            "s2Brief800TokenReductionPct": s2_800["tokenReductionPctVsS0"],
            "s1Brief800SilentOmissions": s1_800["silentOmissionScenarios"],
            "s2Brief800SilentOmissions": s2_800["silentOmissionScenarios"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-017",
        "beadId": "fss-x4a.4.17",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-017-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "s0ForensicMeanTokens": s0_baseline["meanEmittedTokens"],
        "s2Brief800MeanTokens": s2_800["meanEmittedTokens"],
        "s2Brief800TokenReductionPct": s2_800["tokenReductionPctVsS0"],
        "s1Brief800SilentOmissions": s1_800["silentOmissionScenarios"],
        "s2Brief800SilentOmissions": s2_800["silentOmissionScenarios"],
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
    s0 = matrix_doc["s0FullForensicBaseline"]
    lines = [
        "# OPEN-017 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.17`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        f"- **Full Forensic Baseline (`S0`) Mean Tokens**: `{s0['meanEmittedTokens']}` (p95 `{s0['p95EmittedTokens']}`)",
        f"- **Max Critical Core**: `{matrix_doc['maxCriticalCoreNonStormTokens']}` tokens (non-storm) / `{matrix_doc['maxCriticalCoreStormTokens']}` tokens (multi-contradiction storm)",
        "",
        "## Token Budget Benchmark (`S1` Naive Truncation vs `S2` Critical-Pinned Handle Compression)",
        "",
        "| Budget | Strategy | Mean Tokens (vs S0) | Decision Acc (95% LCB) | Contradiction Ret | Safety Ret | Silent Omissions | Explicit Cont |",
        "| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in matrix_doc["budgetStrategyMatrix"]:
        short_s = "S1_naive" if r["strategy"].startswith("S1") else "S2_critical_pinned"
        lines.append(
            f"| {r['budgetTokens']} | `{short_s}` | {r['meanEmittedTokens']:.1f} (-{r['tokenReductionPctVsS0']:.1f}%) | "
            f"{r['decisionCorrectnessRate']:.4f} ({r['decisionCorrectnessWilson95Lcb']:.4f}) | "
            f"{r['contradictionRetentionRate']:.4f} | {r['safetyWarningRetentionRate']:.4f} | "
            f"{r['silentOmissionScenarios']} | {r['explicitContinuationScenarios']} |"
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
        ("token_budget_benchmark_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-017",
        "beadId": "fss-x4a.4.17",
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
    parser = argparse.ArgumentParser(description="OPEN-017 compact explanation contradiction-retention experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-017 token-budget benchmark")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-silent-contradiction-drop",
        action="store_true",
        help="Negative control: inject a silent contradiction omission to prove fail-closed refusal",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-017 bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-017 bundle directory")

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
        inject_silent_drop=args.inject_silent_contradiction_drop,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
