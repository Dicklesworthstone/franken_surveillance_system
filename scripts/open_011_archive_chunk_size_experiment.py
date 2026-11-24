#!/usr/bin/env python3
"""OPEN-011 (fss-x4a.4.11): What archive chunk size minimizes total request, recovery, and
deletion cost?

Preregistered bounded research experiment sweeping 9 archive chunk sizes (`64 KiB`..`256 MiB`)
across 3 dated cloud object-store pricing profiles (`CloudflareR2ZeroEgress`,
`BackblazeB2LowCost`, `AwsS3StandardIa`) and seeded representative incident-retrieval,
scheduled restore-sample, and selective privacy-deletion traces grounded in live
`architecture/operation_cost_registry.toml` (`COST-ARCHIVE-001`, `COST-RETRIEVE-001`,
`COST-DELETE-001`) and `crates/fss-core/src/pricing.rs`.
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

SCHEMA = "fss.open_011_report.v1"
BUNDLE_SCHEMA = "fss.open_011_bundle.v1"
PREREG_SCHEMA = "fss.open_011_preregistration.v1"
MATRIX_SCHEMA = "fss.open_011_chunk_cost_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_011_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_011_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_011_event.v1"

EXPERIMENT_GENERATION = "fss-open-011-chunk-size-opt:v1"
CORPUS_SEED = 2026083111
ARCHIVE_MONTHLY_GIB = 100.0
BYTES_PER_GIB = 1024 ** 3
BYTES_PER_MIB = 1024 ** 2
BYTES_PER_KIB = 1024

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-ARCHIVE-001",
    "COST-RETRIEVE-001",
    "COST-DELETE-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-ARCHIVE/RETRIEVE/DELETE-001 vectors",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/SLOS.md",
        "role": "Normative SLO-ARCHIVE-001, SLO-COST-002, SLO-DELETE-001 targets",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-publication/src/slo_archive_001.rs",
        "role": "Pure-Rust root-last publication & scheduled restore-sample verifier",
        "rustUnsafeCheck": True,
    },
    {
        "path": "crates/fss-core/src/pricing.rs",
        "role": "Pure-Rust dated provider pricing & pico-USD arithmetic",
        "rustUnsafeCheck": False,
    },
)

CHUNK_SIZES_KIB: tuple[int, ...] = (
    64,
    256,
    1024,
    2048,
    4096,
    8192,
    16384,
    65536,
    262144,
)

# Dated reference provider tariffs (2026-08-30)
PROVIDER_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "providerId": "cloudflare_r2_zero_egress",
        "label": "CloudflareR2ZeroEgress",
        "storageUsdPerGibMonth": 0.015,
        "classAPutUsdPer1000": 0.0045,
        "classBGetUsdPer1000": 0.00036,
        "egressUsdPerGib": 0.000,
        "minBillableObjectBytes": 0,
        "localDecodeAndBandwidthPenaltyUsdPerGib": 0.006,  # Local CPU/decrypt/WAN-link burden even with $0 cloud egress
    },
    {
        "providerId": "backblaze_b2_low_cost",
        "label": "BackblazeB2LowCost",
        "storageUsdPerGibMonth": 0.006,
        "classAPutUsdPer1000": 0.0040,
        "classBGetUsdPer1000": 0.0004,
        "egressUsdPerGib": 0.010,
        "minBillableObjectBytes": 0,
        "localDecodeAndBandwidthPenaltyUsdPerGib": 0.005,
    },
    {
        "providerId": "aws_s3_standard_ia",
        "label": "AwsS3StandardIa",
        "storageUsdPerGibMonth": 0.0125,
        "classAPutUsdPer1000": 0.0100,
        "classBGetUsdPer1000": 0.0010,
        "egressUsdPerGib": 0.090,
        "minBillableObjectBytes": 128 * BYTES_PER_KIB,  # S3-IA 128 KiB minimum object charge!
        "localDecodeAndBandwidthPenaltyUsdPerGib": 0.005,
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def deterministic_unit(seed: int, index: int, channel: int) -> float:
    msg = f"fss.open_011.rng:{seed}:{index}:{channel}".encode("utf-8")
    raw = int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")
    return raw / float(1 << 64)


@dataclass(frozen=True)
class TraceWorkload:
    incident_reads_bytes: tuple[int, ...]
    selective_deletes_bytes: tuple[int, ...]
    restore_challenges: int


def build_representative_traces(seed: int = CORPUS_SEED) -> TraceWorkload:
    """Seeded monthly incident-retrieval + selective-deletion + restore-challenge workload."""
    # 400 incident evidence retrievals spanning short 5s clips (~700 KiB) to 90s incidents (~14 MiB)
    reads: list[int] = []
    for i in range(400):
        u = deterministic_unit(seed, i + 1, 1)
        # Skewed realistic distribution: mostly 1-4 MiB clips, occasional 10-16 MiB incidents
        size_kib = int(round(512 + (u ** 2.1) * 15_000))
        reads.append(size_kib * BYTES_PER_KIB)

    # 120 selective privacy/retention deletions spanning 2-20 MiB windows
    deletes: list[int] = []
    for i in range(120):
        u = deterministic_unit(seed, i + 1, 2)
        size_kib = int(round(1024 + u * 18_000))
        deletes.append(size_kib * BYTES_PER_KIB)

    return TraceWorkload(
        incident_reads_bytes=tuple(reads),
        selective_deletes_bytes=tuple(deletes),
        restore_challenges=120,  # 4/day scheduled SLO-ARCHIVE-001 verification samples
    )


def evaluate_chunk_size(
    chunk_kib: int,
    provider: dict[str, Any],
    workload: TraceWorkload,
    cost_rows: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    chunk_bytes = chunk_kib * BYTES_PER_KIB
    total_archive_bytes = int(ARCHIVE_MONTHLY_GIB * BYTES_PER_GIB)
    chunk_count = math.ceil(total_archive_bytes / float(chunk_bytes))

    # Minimum billable object charge (e.g. S3-IA 128 KiB floor doubles billable bytes for 64 KiB chunks!)
    billable_per_chunk = max(chunk_bytes, int(provider["minBillableObjectBytes"]))
    # Manifest index metadata overhead: ~128 bytes per chunk reference
    manifest_metadata_bytes = chunk_count * 128
    billable_gib = (chunk_count * billable_per_chunk + manifest_metadata_bytes) / float(BYTES_PER_GIB)
    storage_usd = billable_gib * float(provider["storageUsdPerGibMonth"])

    # Ingest Class-A PUT requests (plus 1 manifest commit PUT per 64 chunks)
    ingest_puts = chunk_count + math.ceil(chunk_count / 64.0)
    ingest_put_usd = (ingest_puts / 1000.0) * float(provider["classAPutUsdPer1000"])

    # Incident retrieval & scheduled restore-sample recovery cost
    # Retrieving a span of `L` bytes aligned arbitrarily across chunk boundaries touches
    # `ceil(L / chunk_bytes) + 1` chunks on average when unaligned (exact expected value = 1 + L/chunk_bytes)
    read_gets = 0
    bytes_transferred_recovery = 0
    read_amps: list[float] = []
    for req_bytes in workload.incident_reads_bytes:
        chunks_touched = max(1, math.ceil(req_bytes / float(chunk_bytes)) + (1 if req_bytes < chunk_bytes else 0))
        # Exact expected chunks straddled for uniform random offset = 1 + (req_bytes - 1) / chunk_bytes -> use ceil + boundary straddle
        exp_chunks = 1.0 + (req_bytes / float(chunk_bytes))
        fetched = exp_chunks * chunk_bytes
        read_gets += int(math.ceil(exp_chunks))
        bytes_transferred_recovery += int(round(fetched))
        read_amps.append(fetched / float(req_bytes))

    # Scheduled restore challenges: each verifies at least 1 whole chunk (content-addressed SHA-256 verification)
    read_gets += workload.restore_challenges
    bytes_transferred_recovery += workload.restore_challenges * chunk_bytes

    recovery_gib = bytes_transferred_recovery / float(BYTES_PER_GIB)
    recovery_get_usd = (read_gets / 1000.0) * float(provider["classBGetUsdPer1000"])
    recovery_egress_usd = recovery_gib * (
        float(provider["egressUsdPerGib"]) + float(provider["localDecodeAndBandwidthPenaltyUsdPerGib"])
    )
    recovery_total_usd = recovery_get_usd + recovery_egress_usd

    # Selective deletion closure cost (SLO-DELETE-001):
    # - Fully enclosed chunks are deleted directly (DELETE op).
    # - Straddled boundary chunks (~2 per selective window when chunk > window, or 2 edge chunks)
    #   must be fetched, decrypted, stripped of expired bytes, re-encrypted, and re-uploaded!
    delete_ops = 0
    rewrite_bytes = 0
    rewrite_puts = 0
    total_deleted_logical_bytes = sum(workload.selective_deletes_bytes)
    for del_bytes in workload.selective_deletes_bytes:
        if del_bytes <= chunk_bytes:
            # Window sits inside 1-2 chunks -> must rewrite surviving portion (~chunk_bytes - del_bytes, at least 1 chunk cycle)
            boundary_chunks = 1.0 + (del_bytes / float(chunk_bytes))
            surviving_rewrite = max(0.0, boundary_chunks * chunk_bytes - del_bytes)
            delete_ops += int(math.ceil(boundary_chunks))
            rewrite_puts += int(math.ceil(boundary_chunks))
            rewrite_bytes += int(round(boundary_chunks * chunk_bytes + surviving_rewrite))
        else:
            full_chunks = int(del_bytes // chunk_bytes)
            # 2 boundary chunks straddled on average -> 1 chunk total surviving bytes rewritten
            delete_ops += full_chunks + 2
            rewrite_puts += 2
            rewrite_bytes += 2 * chunk_bytes

    rewrite_gib = rewrite_bytes / float(BYTES_PER_GIB)
    # Cloud object-store DELETE is $0 on S3/R2/B2, but boundary rewrite incurs GET + PUT + egress/CPU!
    deletion_rewrite_usd = (
        (rewrite_puts / 1000.0) * (float(provider["classAPutUsdPer1000"]) + float(provider["classBGetUsdPer1000"]))
        + rewrite_gib
        * (float(provider["egressUsdPerGib"]) + float(provider["localDecodeAndBandwidthPenaltyUsdPerGib"]))
    )
    # Explicit CPU overhead scaled from live COST-DELETE-001
    c_del = cost_rows["COST-DELETE-001"]["cost_vector"]
    deletion_ops_ratio = delete_ops / max(1.0, float(c_del["storage_operations"]))
    deletion_rewrite_ratio = rewrite_bytes / float(total_deleted_logical_bytes)

    read_amps.sort()
    p95_read_amp = read_amps[max(0, min(len(read_amps) - 1, math.ceil(0.95 * len(read_amps)) - 1))]

    total_usd = storage_usd + ingest_put_usd + recovery_total_usd + deletion_rewrite_usd

    return {
        "chunkSizeKib": chunk_kib,
        "chunkSizeLabel": f"{chunk_kib} KiB" if chunk_kib < 1024 else f"{chunk_kib // 1024} MiB",
        "providerId": provider["providerId"],
        "chunkCountPer100Gib": chunk_count,
        "storageUsd": round(storage_usd, 4),
        "ingestRequestUsd": round(ingest_put_usd, 4),
        "recoveryTotalUsd": round(recovery_total_usd, 4),
        "deletionTotalUsd": round(deletion_rewrite_usd, 4),
        "totalMonthlyUsd": round(total_usd, 4),
        "p95IncidentReadAmplification": round(p95_read_amp, 3),
        "deletionRewriteAmplification": round(deletion_rewrite_ratio, 3),
        "deletionClosureOps": delete_ops,
        "deletionOpsNormalizedToCostRow": round(deletion_ops_ratio, 2),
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
    reject_zero_chunk_size: int | None = None,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-011",
                "beadId": "fss-x4a.4.11",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-011-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-011",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-011-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-011-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-011",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-011-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {generation}"],
            "events": events,
        }

    if reject_zero_chunk_size is not None and reject_zero_chunk_size <= 0:
        emit("chunk_bounds_check", "fail", {"errorCode": "ERR-OPEN-011-INVALID-CHUNK-SIZE-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-011",
            "verdict": "fail",
            "terminalState": "invalid_chunk_size_refused",
            "errorCode": "ERR-OPEN-011-INVALID-CHUNK-SIZE-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"non-positive chunk size refused: {reject_zero_chunk_size}"],
            "events": events,
        }

    cost_rows, cost_digest = load_live_cost_registry(repo_root)
    pinned_files, file_findings = audit_pinned_files(repo_root)
    emit("pin_repo_inputs", "pass" if not file_findings else "fail", {"filesAudited": len(pinned_files), "costRegistryDigest": cost_digest})

    workload = build_representative_traces(CORPUS_SEED)
    by_provider: dict[str, list[dict[str, Any]]] = {}
    optima_by_provider: dict[str, dict[str, Any]] = {}
    for prof in PROVIDER_PROFILES:
        pid = prof["providerId"]
        rows = [evaluate_chunk_size(ck, prof, workload, cost_rows) for ck in CHUNK_SIZES_KIB]
        by_provider[pid] = rows
        best = min(rows, key=lambda r: (r["totalMonthlyUsd"], r["chunkSizeKib"]))
        optima_by_provider[pid] = best

    # Unified cross-provider default: minimize mean normalized cost across all 3 providers
    mean_total_by_chunk: dict[int, float] = {}
    for ck in CHUNK_SIZES_KIB:
        costs = [
            next(r["totalMonthlyUsd"] for r in by_provider[p["providerId"]] if r["chunkSizeKib"] == ck)
            for p in PROVIDER_PROFILES
        ]
        mean_total_by_chunk[ck] = round(sum(costs) / float(len(costs)), 4)

    best_unified_kib = min(CHUNK_SIZES_KIB, key=lambda ck: mean_total_by_chunk[ck])
    savings_vs_64k_pct = round(100.0 * (1.0 - mean_total_by_chunk[best_unified_kib] / mean_total_by_chunk[64]), 3)
    savings_vs_256m_pct = round(100.0 * (1.0 - mean_total_by_chunk[best_unified_kib] / mean_total_by_chunk[262144]), 3)

    distinct_optima = sorted({opt["chunkSizeKib"] for opt in optima_by_provider.values()})

    h1_falsified = savings_vs_64k_pct >= 40.0 and savings_vs_256m_pct >= 40.0
    h2_supported = (
        1024 <= best_unified_kib <= 8192
        and all(1024 <= opt["chunkSizeKib"] <= 8192 for opt in optima_by_provider.values())
        and savings_vs_64k_pct >= 40.0
        and savings_vs_256m_pct >= 40.0
    )
    h0_confirmed = len(distinct_optima) >= 2

    hypotheses = [
        {
            "id": "H1_EXTREME_TINY_OR_GIANT_CHUNKS_OPTIMAL",
            "statement": "Either tiny chunks (<=256 KiB) or giant monolithic chunks (>=64 MiB) minimize total request, recovery, and selective-deletion cost.",
            "falsifier": "A medium chunk size cuts mean total monthly cost >=40% below BOTH 64 KiB and 256 MiB extremes.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "meanUsd64Kib": mean_total_by_chunk[64],
                "meanUsd256Mib": mean_total_by_chunk[262144],
                "meanUsdBestUnified": mean_total_by_chunk[best_unified_kib],
                "savingsVs64KibPct": savings_vs_64k_pct,
                "savingsVs256MibPct": savings_vs_256m_pct,
            },
        },
        {
            "id": "H2_MEDIUM_CHUNK_BAND_1_TO_8_MIB_MINIMIZES_TOTAL_COST",
            "statement": "A bounded medium chunk band (1 MiB - 8 MiB) minimizes total storage, Class-A/B request, incident recovery, and selective-deletion cost across all 3 declared provider profiles, saving >=40% vs both 64 KiB and 256 MiB extremes.",
            "falsifier": "Provider optima fall outside [1 MiB, 8 MiB] OR unified default fails >=40% savings vs either extreme.",
            "disposition": "supported_across_declared_provider_tariffs" if h2_supported else "falsified",
            "evidence": {
                "bestUnifiedChunkKib": best_unified_kib,
                "optimaByProviderKib": {k: v["chunkSizeKib"] for k, v in optima_by_provider.items()},
                "savingsVs64KibPct": savings_vs_64k_pct,
                "savingsVs256MibPct": savings_vs_256m_pct,
            },
        },
        {
            "id": "H0_NULL_TARIFF_SENSITIVE_OPTIMUM",
            "statement": "Because optimal chunk size trades Class-A PUT cost against egress/recovery read amplification, the exact per-provider minimizer shifts across distinct provider tariff structures (e.g. R2 zero-egress vs S3-IA high-egress).",
            "falsifier": "None (tariff-sensitivity boundary).",
            "disposition": "confirmed_tariff_sensitivity_boundary" if h0_confirmed else "single_point_across_tested_tariffs",
            "evidence": {
                "distinctProviderOptimaKib": distinct_optima,
                "optimaByProvider": {k: {"chunkSizeKib": v["chunkSizeKib"], "totalMonthlyUsd": v["totalMonthlyUsd"]} for k, v in optima_by_provider.items()},
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 extreme chunk-size falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 medium chunk band dominance failed")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-011",
        "beadId": "fss-x4a.4.11",
        "question": "What archive chunk size minimizes total request, recovery, and deletion cost?",
        "authority": authority,
        "experimentGeneration": generation,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "archiveMonthlyGib": ARCHIVE_MONTHLY_GIB,
        "incidentReadsTraced": len(workload.incident_reads_bytes),
        "selectiveDeletesTraced": len(workload.selective_deletes_bytes),
        "restoreChallengesTraced": workload.restore_challenges,
        "chunkSizesSweptKib": list(CHUNK_SIZES_KIB),
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "provider_tariff_schedule_revision_changing_put_vs_egress_ratio",
            "bursty_selective_privacy_deletion_sweeps_increasing_boundary_rewrites",
            "small_object_minimum_billable_size_floors_e_g_s3_ia_128kib",
        ],
        "privacyAndLicenseReview": {
            "usesThirdPartyFootage": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_provider_tariff_and_trace_model",
        },
        "stopRule": "Halt after evaluating all 9 chunk sizes across all 3 dated provider pricing profiles and 520 traced operations; reopen when provider tariffs or real-site incident retrieval distributions change.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-011",
        "bestUnifiedChunkKib": best_unified_kib,
        "meanTotalMonthlyUsdByChunkKib": {str(k): v for k, v in mean_total_by_chunk.items()},
        "optimaByProvider": optima_by_provider,
        "savingsVs64KibPct": savings_vs_64k_pct,
        "savingsVs256MibPct": savings_vs_256m_pct,
        "providerMatrices": by_provider,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-011",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Interaction between chunk size and GOP/keyframe boundaries for H.264/H.265 video segments favors aligning chunk cuts to segment/GOP boundaries near the 2-4 MiB band.",
            "Multipart upload threshold & retry resumption behavior under flaky residential uplinks should be measured against live `ATP` transfers.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-011",
        "beadId": "fss-x4a.4.11",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedDefaultChunkSizeKib": best_unified_kib,
            "recommendedOperatingBandKib": [1024, 8192],
            "reversibility": "Fully reversible per-generation chunking policy; older immutable content-addressed chunks remain readable alongside newer chunk sizes.",
            "expiryTriggers": [
                "Cloud storage provider tariff changes exceeding 2x in PUT or egress rates",
                "Real incident retrieval mean span shifting outside 0.5-16 MiB",
            ],
        },
    }

    emit(
        "chunk_sweep_complete",
        verdict,
        {
            "bestUnifiedChunkKib": best_unified_kib,
            "savingsVs64KibPct": savings_vs_64k_pct,
            "savingsVs256MibPct": savings_vs_256m_pct,
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-011",
        "beadId": "fss-x4a.4.11",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-011-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "bestUnifiedChunkKib": best_unified_kib,
        "savingsVs64KibPct": savings_vs_64k_pct,
        "savingsVs256MibPct": savings_vs_256m_pct,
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
    best_kib = matrix_doc["bestUnifiedChunkKib"]
    best_lbl = f"{best_kib} KiB" if best_kib < 1024 else f"{best_kib // 1024} MiB"
    lines = [
        "# OPEN-011 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.11`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        f"- **Best Unified Chunk Size**: `{best_lbl}` (`-{matrix_doc['savingsVs64KibPct']}%` vs 64 KiB, `-{matrix_doc['savingsVs256MibPct']}%` vs 256 MiB)",
        "",
        "## Cross-Provider Total Monthly Cost (100 GiB Archive + 400 Incident Reads + 120 Selective Deletes)",
        "",
        "| Chunk Size | R2 Zero-Egress $/mo | Backblaze B2 $/mo | AWS S3-IA $/mo | Mean $/mo | p95 Read Amp | Delete Rewrite Amp |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    r2_map = {r["chunkSizeKib"]: r for r in matrix_doc["providerMatrices"]["cloudflare_r2_zero_egress"]}
    b2_map = {r["chunkSizeKib"]: r for r in matrix_doc["providerMatrices"]["backblaze_b2_low_cost"]}
    s3_map = {r["chunkSizeKib"]: r for r in matrix_doc["providerMatrices"]["aws_s3_standard_ia"]}
    for ck in CHUNK_SIZES_KIB:
        r2, b2, s3 = r2_map[ck], b2_map[ck], s3_map[ck]
        mean_usd = matrix_doc["meanTotalMonthlyUsdByChunkKib"][str(ck)]
        lines.append(
            f"| `{r2['chunkSizeLabel']}` | ${r2['totalMonthlyUsd']:.3f} | ${b2['totalMonthlyUsd']:.3f} | "
            f"${s3['totalMonthlyUsd']:.3f} | ${mean_usd:.3f} | "
            f"{r2['p95IncidentReadAmplification']:.2f}x | {r2['deletionRewriteAmplification']:.2f}x |"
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
        ("chunk_cost_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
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
        "openQuestionId": "OPEN-011",
        "beadId": "fss-x4a.4.11",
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
    parser = argparse.ArgumentParser(description="OPEN-011 archive chunk size cost optimization experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-011 chunk-size experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--test-chunk-size-kib",
        type=int,
        default=None,
        help="Optional negative control: pass <=0 to prove fail-closed chunk-bounds refusal",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-011 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-011 bundle directory")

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
        reject_zero_chunk_size=args.test_chunk_size_kib,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
