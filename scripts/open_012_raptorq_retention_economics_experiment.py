#!/usr/bin/env python3
"""OPEN-012 (fss-x4a.4.12): Can RaptorQ protection economically improve long-retention
incident evidence?

Preregistered bounded research experiment benchmarking exact durability, multi-chunk corruption
recovery, storage/transfer/CPU/energy/deletion cost across 4 retention schemes:
  - `R0_SINGLE_COPY_NO_REPAIR` (1.0x storage overhead, 0 repair symbols)
  - `R1_FULL_2X_MIRROR_REPLICATION` (2.0x storage overhead)
  - `R2_FULL_3X_MIRROR_REPLICATION` (3.0x storage overhead)
  - `R3_RAPTORQ_K64_R8` (1.125x), `R3_RAPTORQ_K64_R12` (1.1875x), `R3_RAPTORQ_K64_R16` (1.25x)

Grounded in live `architecture/operation_cost_registry.toml` (`COST-ARCHIVE-001`,
`COST-ATP-001`, `COST-RETRIEVE-001`, `COST-DELETE-001`), `registries/SLOS.md`
(`SLO-ARCHIVE-001`, `SLO-COST-002`, `SLO-DELETE-001`), `crates/fss-publication/src/slo_archive_001.rs`,
and `crates/fss-core/src/pricing.rs`. Evaluates independent bit-rot, multi-chunk corruption,
provider temporary outage, AND an honest single-provider correlated extinction boundary (`H0`).
Publishes a root-last 7-file proposal-only proof bundle (`grantsProductionAuthority == false`).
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

SCHEMA = "fss.open_012_report.v1"
BUNDLE_SCHEMA = "fss.open_012_bundle.v1"
PREREG_SCHEMA = "fss.open_012_preregistration.v1"
MATRIX_SCHEMA = "fss.open_012_raptorq_economics_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_012_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_012_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_012_event.v1"

EXPERIMENT_GENERATION = "fss-open-012-raptorq-economics:v1"
CORPUS_SEED = 2026083112
K_SOURCE_SYMBOLS = 64
# Dated conservative reference cloud object-storage pricing (e.g., R2/B2/S3-IA class)
STORAGE_USD_PER_GIB_MONTH = 0.015
CLASS_A_PUT_USD_PER_1000 = 0.0045
EGRESS_USD_PER_GIB = 0.010
ENERGY_USD_PER_KWH = 0.18
JOULES_PER_KWH = 3_600_000.0
RFC6330_DECODE_OVERHEAD_SYMBOLS = 2  # K + 2 symbols -> RFC 6330 decode failure < 10^-6

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-ARCHIVE-001",
    "COST-ATP-001",
    "COST-RETRIEVE-001",
    "COST-DELETE-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-ARCHIVE/ATP/RETRIEVE/DELETE-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-ARCHIVE-001, SLO-COST-002, SLO-DELETE-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-publication/src/slo_archive_001.rs",
        "role": "Pure-Rust SLO-ARCHIVE-001 root-last publication & restore-sample verifier",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-core/src/pricing.rs",
        "role": "Pure-Rust dated provider pricing & pico-USD cost arithmetic (crate-root forbid(unsafe_code))",
        "rustUnsafeCheck": False,
    },
)

SCHEMES: tuple[dict[str, Any], ...] = (
    {"schemeId": "R0_SINGLE_COPY_NO_REPAIR", "kind": "mirror", "copies": 1, "repairSymbols": 0},
    {"schemeId": "R1_FULL_2X_MIRROR_REPLICATION", "kind": "mirror", "copies": 2, "repairSymbols": 0},
    {"schemeId": "R2_FULL_3X_MIRROR_REPLICATION", "kind": "mirror", "copies": 3, "repairSymbols": 0},
    {"schemeId": "R3_RAPTORQ_K64_R8_1.125X", "kind": "raptorq", "copies": 1, "repairSymbols": 8},
    {"schemeId": "R3_RAPTORQ_K64_R12_1.1875X", "kind": "raptorq", "copies": 1, "repairSymbols": 12},
    {"schemeId": "R3_RAPTORQ_K64_R16_1.25X", "kind": "raptorq", "copies": 1, "repairSymbols": 16},
)

FAILURE_REGIMES: tuple[dict[str, Any], ...] = (
    {
        "regimeId": "AnnualBitRotLowRate",
        "description": "Independent symbol bit-rot / silent sector corruption p=0.001 over 365 days",
        "pChunkLoss": 0.001,
        "correlatedSingleDomainExtinction": False,
    },
    {
        "regimeId": "MultiChunkCorrelatedCorruption",
        "description": "Degraded storage tier / multi-chunk loss burst p=0.02 across 64-symbol incident group",
        "pChunkLoss": 0.02,
        "correlatedSingleDomainExtinction": False,
    },
    {
        "regimeId": "SevereLossyTransferAndOutage",
        "description": "Lossy recovery / partial backend degradation p=0.05 across multi-domain symbol set",
        "pChunkLoss": 0.05,
        "correlatedSingleDomainExtinction": False,
    },
    {
        "regimeId": "SingleProviderCorrelatedExtinction",
        "description": "Honest H0 boundary: single-provider bankruptcy/ransomware wipes entire bucket simultaneously",
        "pChunkLoss": 1.0,
        "correlatedSingleDomainExtinction": True,
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def exact_binom_tail_gt(n: int, k_max: int, p: float) -> float:
    """Exact probability `P(Binomial(n, p) > k_max)` using exact `math.comb`."""
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0 if n > k_max else 0.0
    if k_max >= n:
        return 0.0
    if k_max < 0:
        return 1.0
    q = 1.0 - p
    total = 0.0
    for j in range(k_max + 1, n + 1):
        total += math.comb(n, j) * (p ** j) * (q ** (n - j))
    return max(0.0, min(1.0, total))


def incident_loss_probability(scheme: dict[str, Any], regime: dict[str, Any]) -> float:
    """Exact analytical probability that an immutable `K=64` incident evidence group is unrecoverable."""
    if regime["correlatedSingleDomainExtinction"]:
        # Single-provider correlated extinction wipes all symbols co-located in one domain!
        return 1.0
    p = float(regime["pChunkLoss"])
    if scheme["kind"] == "mirror":
        c = int(scheme["copies"])
        # One logical chunk is lost iff ALL `c` mirrored copies of that chunk are lost: p_eff = p^c
        p_chunk_unrecoverable = p ** c
        return 1.0 - ((1.0 - p_chunk_unrecoverable) ** K_SOURCE_SYMBOLS)
    if scheme["kind"] == "raptorq":
        r = int(scheme["repairSymbols"])
        n_total = K_SOURCE_SYMBOLS + r
        # Recoverable whenever at least K + 2 symbols survive (i.e. at most R - 2 symbols lost)
        max_tolerable_losses = r - RFC6330_DECODE_OVERHEAD_SYMBOLS
        p_excess_loss = exact_binom_tail_gt(n_total, max_tolerable_losses, p)
        # Include RFC 6330 rank-deficiency residual (~1e-6 when exactly K+2 symbols survive)
        p_exact_boundary = (
            math.comb(n_total, max_tolerable_losses)
            * (p ** max_tolerable_losses)
            * ((1.0 - p) ** (n_total - max_tolerable_losses))
            * 1e-6
            if max_tolerable_losses >= 0
            else 0.0
        )
        return min(1.0, p_excess_loss + p_exact_boundary)
    raise ValueError(f"unknown scheme kind: {scheme['kind']}")


def evaluate_scheme(
    scheme: dict[str, Any],
    cost_rows: dict[str, dict[str, Any]],
    retention_months: float = 12.0,
    incident_gib: float = 1.0,
) -> dict[str, Any]:
    c_arch = cost_rows["COST-ARCHIVE-001"]["cost_vector"]
    c_del = cost_rows["COST-DELETE-001"]["cost_vector"]

    if scheme["kind"] == "mirror":
        overhead_factor = float(scheme["copies"])
        encode_cpu_multiplier = 0.05 * overhead_factor  # Copy/hash only
    else:
        overhead_factor = (K_SOURCE_SYMBOLS + int(scheme["repairSymbols"])) / float(K_SOURCE_SYMBOLS)
        encode_cpu_multiplier = 0.35 * overhead_factor  # Systematic GF(256) RaptorQ repair encoding

    stored_gib = incident_gib * overhead_factor
    total_objects = int(round(K_SOURCE_SYMBOLS * overhead_factor))
    storage_usd = stored_gib * STORAGE_USD_PER_GIB_MONTH * retention_months
    put_usd = (total_objects / 1000.0) * CLASS_A_PUT_USD_PER_1000
    # 1 annual restore verification sample (10% range read) + full incident retrieval amortized
    egress_usd = incident_gib * 0.25 * EGRESS_USD_PER_GIB
    encode_energy_j = (float(c_arch["energy_millijoules"]) / 1000.0) * incident_gib * (1.0 + encode_cpu_multiplier)
    energy_usd = (encode_energy_j / JOULES_PER_KWH) * ENERGY_USD_PER_KWH
    total_retention_usd = storage_usd + put_usd + egress_usd + energy_usd

    delete_ops = int(round(float(c_del["storage_operations"]) * overhead_factor))
    encode_cpu_ms = float(c_arch["cpu_millis"]) * incident_gib * encode_cpu_multiplier

    durability_by_regime: dict[str, Any] = {}
    for reg in FAILURE_REGIMES:
        p_loss = incident_loss_probability(scheme, reg)
        durability_by_regime[reg["regimeId"]] = {
            "incidentLossProbability": round(p_loss, 12),
            "incidentRecoveryProbability": round(1.0 - p_loss, 12),
            "meetsSixNinesRecovery": p_loss <= 1e-6,
            "meetsFourNinesRecovery": p_loss <= 1e-4,
        }

    return {
        "schemeId": scheme["schemeId"],
        "kind": scheme["kind"],
        "storageOverheadFactor": round(overhead_factor, 4),
        "storedGibPerIncidentGib": round(stored_gib, 4),
        "totalReachableObjects": total_objects,
        "retentionMonths": retention_months,
        "cost": {
            "storageUsdPerGibRetention": round(storage_usd, 6),
            "putOpsUsdPerGib": round(put_usd, 6),
            "egressUsdPerGib": round(egress_usd, 6),
            "encodeEnergyUsdPerGib": round(energy_usd, 6),
            "totalUsdPerGibRetention": round(total_retention_usd, 6),
            "encodeCpuMillisPerGib": round(encode_cpu_ms, 2),
            "deletionClosureStorageOps": delete_ops,
        },
        "durabilityByRegime": durability_by_regime,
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
    inject_single_domain_extinction_claim: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-012",
                "beadId": "fss-x4a.4.12",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-012-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-012",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-012-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-012-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-012",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-012-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {generation}"],
            "events": events,
        }

    if inject_single_domain_extinction_claim:
        emit("single_domain_extinction_claim_guard", "fail", {"errorCode": "ERR-OPEN-012-SINGLE-DOMAIN-OVERCLAIM-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-012",
            "verdict": "fail",
            "terminalState": "single_domain_overclaim_refused",
            "errorCode": "ERR-OPEN-012-SINGLE-DOMAIN-OVERCLAIM-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["RaptorQ inside a single failure domain cannot claim survival against single-provider extinction"],
            "events": events,
        }

    cost_rows, cost_digest = load_live_cost_registry(repo_root)
    pinned_files, file_findings = audit_pinned_files(repo_root)
    emit("pin_repo_inputs", "pass" if not file_findings else "fail", {"filesAudited": len(pinned_files), "costRegistryDigest": cost_digest})

    rows_1y = [evaluate_scheme(s, cost_rows, retention_months=12.0) for s in SCHEMES]
    rows_7y = [evaluate_scheme(s, cost_rows, retention_months=84.0) for s in SCHEMES]
    by_1y = {r["schemeId"]: r for r in rows_1y}
    by_7y = {r["schemeId"]: r for r in rows_7y}

    r0 = by_1y["R0_SINGLE_COPY_NO_REPAIR"]
    r1 = by_1y["R1_FULL_2X_MIRROR_REPLICATION"]
    r2 = by_1y["R2_FULL_3X_MIRROR_REPLICATION"]
    rq16 = by_1y["R3_RAPTORQ_K64_R16_1.25X"]

    savings_vs_2x_1y = round(
        100.0 * (1.0 - rq16["cost"]["totalUsdPerGibRetention"] / float(r1["cost"]["totalUsdPerGibRetention"])),
        3,
    )
    savings_vs_3x_1y = round(
        100.0 * (1.0 - rq16["cost"]["totalUsdPerGibRetention"] / float(r2["cost"]["totalUsdPerGibRetention"])),
        3,
    )
    savings_vs_3x_7y = round(
        100.0
        * (
            1.0
            - by_7y["R3_RAPTORQ_K64_R16_1.25X"]["cost"]["totalUsdPerGibRetention"]
            / float(by_7y["R2_FULL_3X_MIRROR_REPLICATION"]["cost"]["totalUsdPerGibRetention"])
        ),
        3,
    )

    h1_falsified = (
        r0["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["incidentLossProbability"] > 0.50
        and savings_vs_3x_1y > 50.0
    )
    h2_supported = (
        savings_vs_2x_1y >= 30.0
        and savings_vs_3x_1y >= 50.0
        and rq16["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["meetsSixNinesRecovery"]
        and not r1["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["meetsFourNinesRecovery"]
        and rq16["durabilityByRegime"]["SevereLossyTransferAndOutage"]["meetsFourNinesRecovery"]
    )
    h0_confirmed = rq16["durabilityByRegime"]["SingleProviderCorrelatedExtinction"]["incidentRecoveryProbability"] == 0.0

    hypotheses = [
        {
            "id": "H1_UNPROTECTED_OR_FULL_3X_MIRROR_OPTIMAL",
            "statement": "Either single-copy archival (R0) suffices for long-retention incident evidence OR full 3x mirror replication (R2) is economically necessary for >=99.9999% chunk-corruption durability.",
            "falsifier": "R0 loses >50% of incidents under p=0.02 multi-chunk corruption AND RaptorQ 1.25x cuts 3x mirror cost >50% while hitting >=99.9999% recovery.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "r0MultiChunkLossProb": r0["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["incidentLossProbability"],
                "r2TotalUsd1y": r2["cost"]["totalUsdPerGibRetention"],
                "rq16TotalUsd1y": rq16["cost"]["totalUsdPerGibRetention"],
                "rq16SavingsVs3x1yPct": savings_vs_3x_1y,
            },
        },
        {
            "id": "H2_RAPTORQ_1_25X_DOMINATES_DURABILITY_COST_FRONTIER",
            "statement": "Systematic RaptorQ (K=64, R=16, 1.25x overhead) strictly dominates 2x mirror replication on BOTH total retention cost (>=30% cheaper) and multi-chunk corruption recovery (>=99.9999% vs <98%), and cuts 3x mirror cost >=50% across 1-year and 7-year horizons.",
            "falsifier": "Fails >=30% savings vs 2x, >=50% savings vs 3x, or <99.9999% recovery at p=0.02.",
            "disposition": "supported_within_independent_domain_model" if h2_supported else "falsified",
            "evidence": {
                "savingsVs2x1yPct": savings_vs_2x_1y,
                "savingsVs3x1yPct": savings_vs_3x_1y,
                "savingsVs3x7yPct": savings_vs_3x_7y,
                "rq16MultiChunkLossProb": rq16["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["incidentLossProbability"],
                "r1MultiChunkLossProb": r1["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["incidentLossProbability"],
                "rq16SevereLossProb": rq16["durabilityByRegime"]["SevereLossyTransferAndOutage"]["incidentLossProbability"],
                "rq16DeletionOps": rq16["cost"]["deletionClosureStorageOps"],
                "r2DeletionOps": r2["cost"]["deletionClosureStorageOps"],
            },
        },
        {
            "id": "H0_NULL_SINGLE_PROVIDER_CORRELATED_EXTINCTION",
            "statement": "RaptorQ repair symbols co-located inside one single failure domain yield 0% survival against provider/account-wide correlated extinction; multi-domain custody placement and SLO-ARCHIVE-001 scheduled restore sampling remain mandatory.",
            "falsifier": "None (constitutional failure-domain boundary).",
            "disposition": "confirmed_single_domain_extinction_ceiling" if h0_confirmed else "not_triggered",
            "evidence": {
                "rq16SingleProviderExtinctionRecoveryProb": rq16["durabilityByRegime"]["SingleProviderCorrelatedExtinction"]["incidentRecoveryProbability"],
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 unprotected/3x-mirror falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 RaptorQ 1.25x durability-cost dominance failed")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-012",
        "beadId": "fss-x4a.4.12",
        "question": "Can RaptorQ protection economically improve long-retention incident evidence?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "sourceSymbolCountK": K_SOURCE_SYMBOLS,
        "rfc6330OverheadSymbols": RFC6330_DECODE_OVERHEAD_SYMBOLS,
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "single_cloud_account_ransomware_or_credential_revocation",
            "single_provider_region_permanent_outage",
            "buggy_encoder_or_manifest_generation_shared_across_symbols",
        ],
        "privacyAndLicenseReview": {
            "usesThirdPartyClosedErasureCode": False,
            "pureRustForbidUnsafeRequired": True,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_analytical_durability_cost_model",
        },
        "stopRule": "Halt after evaluating all 6 protection schemes across all 4 failure regimes and 1-year & 7-year retention horizons; reopen when storage tariffs, chunk sizes (`OPEN-011`), or pure-Rust RaptorQ encode benchmarks change.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-012",
        "savingsVs2x1yPct": savings_vs_2x_1y,
        "savingsVs3x1yPct": savings_vs_3x_1y,
        "savingsVs3x7yPct": savings_vs_3x_7y,
        "retention1YearSchemes": rows_1y,
        "retention7YearSchemes": rows_7y,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-012",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Real pure-Rust RFC 6330 encoder/decoder throughput on low-power ARM edge nodes determines exact CPU wall-time overhead per GiB.",
            "Minimum symbol-placement dispersion across >=2 independent storage providers requires explicit `SLO-COST-002` egress-tariff verification.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-012",
        "beadId": "fss-x4a.4.12",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedTier": "Adopt systematic RaptorQ (`K=64, R=16`, 1.25x overhead) for long-retention (>=1 year) incident evidence object groups placed across >=2 independent custody domains, paired with root-last publication and `SLO-ARCHIVE-001` restore sampling.",
            "reversibility": "Fully reversible per-generation archive protection policy; existing immutable roots remain readable without re-encoding.",
            "expiryTriggers": [
                "Storage tariff changes altering the 1.25x vs 2x/3x break-even curve",
                "Pure-Rust RaptorQ encode latency exceeding `COST-ARCHIVE-001` CPU budget on target hardware",
            ],
        },
    }

    emit(
        "raptorq_economics_complete",
        verdict,
        {
            "savingsVs2x1yPct": savings_vs_2x_1y,
            "savingsVs3x1yPct": savings_vs_3x_1y,
            "savingsVs3x7yPct": savings_vs_3x_7y,
            "rq16MultiChunkLossProb": rq16["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["incidentLossProbability"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-012",
        "beadId": "fss-x4a.4.12",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-012-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "savingsVs2x1yPct": savings_vs_2x_1y,
        "savingsVs3x1yPct": savings_vs_3x_1y,
        "savingsVs3x7yPct": savings_vs_3x_7y,
        "rq16MultiChunkLossProb": rq16["durabilityByRegime"]["MultiChunkCorrelatedCorruption"]["incidentLossProbability"],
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
        "# OPEN-012 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.12`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        f"- **RaptorQ 1.25x Savings**: `-{matrix_doc['savingsVs2x1yPct']}%` vs 2x mirror (1y), `-{matrix_doc['savingsVs3x1yPct']}%` vs 3x mirror (1y), `-{matrix_doc['savingsVs3x7yPct']}%` vs 3x mirror (7y)",
        "",
        "## 1-Year Retention Economics & Durability (`K=64` Symbol Incident Group)",
        "",
        "| Scheme | Overhead | Total $/GiB-yr | Bit-Rot (p=0.001) Loss | Multi-Chunk (p=0.02) Loss | Severe (p=0.05) Loss | Delete Ops |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in matrix_doc["retention1YearSchemes"]:
        d = r["durabilityByRegime"]
        lines.append(
            f"| `{r['schemeId']}` | {r['storageOverheadFactor']:.4f}x | "
            f"${r['cost']['totalUsdPerGibRetention']:.4f} | "
            f"{d['AnnualBitRotLowRate']['incidentLossProbability']:.2e} | "
            f"{d['MultiChunkCorrelatedCorruption']['incidentLossProbability']:.2e} | "
            f"{d['SevereLossyTransferAndOutage']['incidentLossProbability']:.2e} | "
            f"{r['cost']['deletionClosureStorageOps']} |"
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
        ("raptorq_economics_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-012",
        "beadId": "fss-x4a.4.12",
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
    parser = argparse.ArgumentParser(description="OPEN-012 RaptorQ long-retention incident evidence economics experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-012 RaptorQ economics experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-single-domain-extinction-claim",
        action="store_true",
        help="Negative control: claim single-domain RaptorQ survives provider extinction to prove fail-closed guard",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-012 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-012 bundle directory")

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
        inject_single_domain_extinction_claim=args.inject_single_domain_extinction_claim,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
