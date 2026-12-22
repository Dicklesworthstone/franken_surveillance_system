#!/usr/bin/env python3
"""FrankenSuite Integration Admission Gate Verifier (`INT-DSR-002`, `INT-EE-002`, `INT-FNX-001`, `INT-FT-004`, `INT-FFS-001`, ...).

Evaluates and emits root-last aggregate admission gate receipts over exact member imports registered
in `architecture/franken_imports.json`.

Enforces:
1. Exact registry membership against live `architecture/franken_imports.json` (refuses duplicates,
   missing rows, wrong gate/mode/owner, changed failure boundary, source drift, tombstones, or
   incompatible proof generations).
2. Immutable FSS/sibling/toolchain/registry fence (git HEAD, `rust-toolchain.toml`, `Cargo.lock`,
   `architecture/franken_imports.json`, `architecture/operation_cost_registry.toml`, live sibling
   commit + `LICENSE` SHA-256).
3. Retained member summary checks for each producer format, plus workspace dependency,
   lockfile and toolchain checks. The E2E scripts run the separate unsafe and concurrency guards.
   Legacy summaries with only counts cannot establish the contents of unretained test logs.
4. Composition & fault matrix (stale member receipt, missing member, unavailable sibling repo,
   source drift, cancellation drain with zero pass root published, tamper detection, rollback/
   deactivation guidance).
5. Root-last aggregate receipt publication (member proof verified first, JSONL flushed/fsynced,
   aggregate gate root written atomically LAST).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import time
import tomllib
from datetime import date, datetime
from typing import Any

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from json_instance_validate import JsonInstanceValidationError, parse_strict_json  # noqa: E402
from qualification_receipt import (  # noqa: E402
    atomic_write_bytes, compiled_tests_passed, read_bundle_bytes, safe_bundle_path, write_json_atomic,
)

GATE_SCHEMA_VERSION = 1
INPUT_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, JsonInstanceValidationError)


@dataclasses.dataclass(frozen=True)
class GateSpec:
    gate_id: str
    bead_id: str
    project: str
    sibling_path: str
    expected_sibling_commit: str
    expected_license_sha256: str
    expected_member_ids: tuple[str, ...]
    expected_owners: tuple[str, ...]
    expected_modes: tuple[str, ...]
    expected_failure_boundaries: tuple[str, ...]
    forbidden_cargo_crates: tuple[str, ...]
    member_artifact_dirs: dict[str, str]
    claim_boundary: str


GATE_SPECS: dict[str, GateSpec] = {
    "INT-AS-001": GateSpec(
        gate_id="INT-AS-001",
        bead_id="fss-x4a.27.56.1",
        project="asupersync",
        sibling_path="/data/projects/asupersync",
        expected_sibling_commit="4a12520dedb342dc2810cbe8af877efaa77e858e",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=(
            "IMP-AS-ATP-001",
            "IMP-AS-CANCEL-001",
            "IMP-AS-LAB-001",
            "IMP-AS-REGION-001",
            "IMP-AS-SUBJECT-001",
        ),
        expected_owners=("fss-transfer", "fss-runtime", "fss-lab", "fss-runtime", "fss-subject"),
        expected_modes=(
            "direct dependency",
            "direct dependency",
            "direct dependency",
            "direct dependency",
            "design transplant",
        ),
        expected_failure_boundaries=(
            "ATP cannot make a non-idempotent external effect exactly-once",
            "Non-cooperative adapters can end Indeterminate rather than Cancelled",
            "External devices and clocks require recorded adapters and cannot inherit full determinism",
            "Foreign blocking code is excluded from production; laboratory oracle invocations have separately owned process-tree drain receipts",
            "Federation and brokerless mobility remain gated until session/lease semantics are qualified",
        ),
        forbidden_cargo_crates=("tokio", "tokio-util", "tokio-stream", "async-std", "smol"),
        member_artifact_dirs={
            "IMP-AS-ATP-001": "qualification-artifacts/imp-as-atp-001",
            "IMP-AS-CANCEL-001": "qualification-artifacts/imp-as-cancel-001",
            "IMP-AS-LAB-001": "qualification-artifacts/imp-as-lab-001",
            "IMP-AS-REGION-001": "qualification-artifacts/imp-as-region-001",
            "IMP-AS-SUBJECT-001": "qualification-artifacts/imp-as-subject-001",
        },
        claim_boundary=(
            "Admits ONLY IMP-AS-ATP-001, IMP-AS-CANCEL-001, IMP-AS-LAB-001, IMP-AS-REGION-001, "
            "and IMP-AS-SUBJECT-001 pinned to asupersync=0.7.0 in first-party pure-Rust "
            "fss-object/fss-runtime with zero rival async runtimes (tokio/async-std/smol). "
            "Does NOT admit IMP-AS-AGENT-001 (separately gated by GATE-115) or brokerless federation."
        ),
    ),
    "INT-DSR-002": GateSpec(
        gate_id="INT-DSR-002",
        bead_id="fss-x4a.27.56.4",
        project="doodlestein_self_releaser",
        sibling_path="/data/projects/doodlestein_self_releaser",
        expected_sibling_commit="d716666bec9885ea6d8787cdf05e64435a860eb7",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-DSR-MATRIX-001",),
        expected_owners=("fss-release",),
        expected_modes=("release tool and design transplant",),
        expected_failure_boundaries=(
            "Unavailable or failing target blocks only the claims/release profile that requires it and remains explicit",
        ),
        forbidden_cargo_crates=("doodlestein_self_releaser", "doodlestein-self-releaser", "dsr"),
        member_artifact_dirs={"IMP-DSR-MATRIX-001": "qualification-artifacts/imp-dsr-matrix-001"},
        claim_boundary=(
            "Admits ONLY IMP-DSR-MATRIX-001 (controlled resumable target-matrix semantics with no "
            "partial release root) for fss-release. Does NOT establish all of doodlestein_self_releaser, "
            "live macOS/Windows native host availability, or public release authority."
        ),
    ),
    "INT-EE-002": GateSpec(
        gate_id="INT-EE-002",
        bead_id="fss-x4a.27.56.7",
        project="eidetic_engine_cli",
        sibling_path="/data/projects/eidetic_engine_cli",
        expected_sibling_commit="23d36d7d2199e1613de7a21af53e28336bcf2903",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-EE-CURATION-001",),
        expected_owners=("fss-memory",),
        expected_modes=("design transplant in first-party fss memory",),
        expected_failure_boundaries=(
            "Uncorroborated or harmful memory is demoted, quarantined, retired, or inverted but never erased from audit history",
        ),
        forbidden_cargo_crates=("eidetic_engine_cli", "eidetic-engine-cli", "eidetic_engine", "eidetic-engine"),
        member_artifact_dirs={"IMP-EE-CURATION-001": "qualification-artifacts/imp-ee-curation-001"},
        claim_boundary=(
            "Admits ONLY IMP-EE-CURATION-001 (immutable proposal/review/apply curation, outcome "
            "provenance, revival conditions, hygiene scoring, and anti-pattern inversion in first-party "
            "fss-search) for fss-memory. Does NOT establish all of eidetic_engine_cli, autonomous policy "
            "mutation, or release authority."
        ),
    ),
    "INT-FNX-001": GateSpec(
        gate_id="INT-FNX-001",
        bead_id="fss-x4a.27.56.13",
        project="franken_networkx",
        sibling_path="/data/projects/franken_networkx",
        expected_sibling_commit="d44946cc88fe76cfac18e0d1a1f48d0dc7a1b127",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FNX-ALG-001", "IMP-FNX-CGSE-001", "IMP-FNX-WITNESS-001"),
        expected_owners=("fss-graph-algorithms", "fss-graph-algorithms", "fss-graph-algorithms"),
        expected_modes=(
            "direct Rust crates after admission",
            "direct Rust crates after admission",
            "direct Rust crates after admission",
        ),
        expected_failure_boundaries=(
            "Only explicitly admitted algorithms/projections enter planning paths",
            "Approximate algorithms require separate IDs and declared error bounds",
            "Instrumentation failure cannot change the selected answer",
        ),
        forbidden_cargo_crates=("franken_networkx", "franken-networkx", "fnx", "fnx-core", "fnx-algorithms"),
        member_artifact_dirs={
            "IMP-FNX-ALG-001": "qualification-artifacts/imp-fnx-alg-001",
            "IMP-FNX-CGSE-001": "qualification-artifacts/imp-fnx-cgse-001",
            "IMP-FNX-WITNESS-001": "qualification-artifacts/imp-fnx-witness-001",
        },
        claim_boundary=(
            "Admits ONLY IMP-FNX-ALG-001, IMP-FNX-CGSE-001, and IMP-FNX-WITNESS-001 in first-party "
            "pure-Rust fss-graph-algorithms verified differentially against pinned franken_networkx "
            "conformance and CGSE corpora. Does NOT admit unlisted sibling features, Python/NetworkX, "
            "or IMP-FNX-EVIDENCE-001 (separately gated by GATE-115)."
        ),
    ),
    "INT-FMCP-001": GateSpec(
        gate_id="INT-FMCP-001",
        bead_id="fss-x4a.27.56.10",
        project="fastmcp_rust",
        sibling_path="/data/projects/fastmcp_rust",
        expected_sibling_commit="17802a32958193883b4417a30ac9ca9809914472",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FMCP-BOUNDARY-001", "IMP-FMCP-REQUEST-001"),
        expected_owners=("fss-mcp", "fss-mcp"),
        expected_modes=(
            "direct dependency after transport qualification",
            "direct dependency after transport qualification",
        ),
        expected_failure_boundaries=(
            "Transport-specific live cancellation may have narrower guarantees until separately qualified",
            "Transport profiles with weaker live cancellation remain disabled or explicitly degraded",
        ),
        forbidden_cargo_crates=("fastmcp_rust", "fastmcp-rust", "fastmcp"),
        member_artifact_dirs={
            "IMP-FMCP-BOUNDARY-001": "qualification-artifacts/imp-fmcp-boundary-001",
            "IMP-FMCP-REQUEST-001": "qualification-artifacts/imp-fmcp-request-001",
        },
        claim_boundary=(
            "Admits ONLY IMP-FMCP-BOUNDARY-001 and IMP-FMCP-REQUEST-001 (bounded capability-scoped "
            "MCP presentation with request-owned regions, explicit cancellation drain, and zero "
            "escape hatches) in first-party pure-Rust fss-runtime/fss-cli."
        ),
    ),
    "INT-FMCP-002": GateSpec(
        gate_id="INT-FMCP-002",
        bead_id="fss-x4a.27.56.11",
        project="fastmcp_rust",
        sibling_path="/data/projects/fastmcp_rust",
        expected_sibling_commit="17802a32958193883b4417a30ac9ca9809914472",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FMCP-SCHEMA-001",),
        expected_owners=("fss-api",),
        expected_modes=("design transplant and direct dependency after schema admission",),
        expected_failure_boundaries=(
            "An operation absent from the capability/effect registry is not exposed",
        ),
        forbidden_cargo_crates=("fastmcp_rust", "fastmcp-rust", "fastmcp"),
        member_artifact_dirs={"IMP-FMCP-SCHEMA-001": "qualification-artifacts/imp-fmcp-schema-001"},
        claim_boundary=(
            "Admits ONLY IMP-FMCP-SCHEMA-001 (registry-derived bounded semantic tools/resources/"
            "prompts with stable schemas, errors, continuation anchors, and taint handling; "
            "unregistered operations refused) in first-party pure-Rust fss-runtime/fss-cli."
        ),
    ),
    "INT-FT-001": GateSpec(
        gate_id="INT-FT-001",
        bead_id="fss-x4a.27.56.16",
        project="frankentorch",
        sibling_path="/data/projects/frankentorch",
        expected_sibling_commit="d57731d88848a351910aaa5f0ab4814c06f8e933",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FTORCH-001",),
        expected_owners=("fss-model-registry",),
        expected_modes=("direct dependency after dedicated operator and package admission",),
        expected_failure_boundaries=(
            "Unknown operators, shapes, numeric modes, licenses, or resource envelopes make the model package unsupported",
        ),
        forbidden_cargo_crates=("frankentorch", "ft-core", "ft-runtime", "torch"),
        member_artifact_dirs={"IMP-FTORCH-001": "qualification-artifacts/imp-ftorch-001"},
        claim_boundary=(
            "Admits ONLY IMP-FTORCH-001 (canonical first-party tensor/model package identity with "
            "typed shapes, dtypes, layouts, aliases, preprocessing, and operator graph) in "
            "first-party pure-Rust fss-core/fss-object/fss-tensor/fss-model-ir."
        ),
    ),
    "INT-FT-002": GateSpec(
        gate_id="INT-FT-002",
        bead_id="fss-x4a.27.56.17",
        project="frankentorch",
        sibling_path="/data/projects/frankentorch",
        expected_sibling_commit="d57731d88848a351910aaa5f0ab4814c06f8e933",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FTORCH-PLAN-001",),
        expected_owners=("fss-model-runtime",),
        expected_modes=("direct dependency after execution-plan admission",),
        expected_failure_boundaries=(
            "A shape/resource/backend tuple without a verified plan is rejected before execution",
        ),
        forbidden_cargo_crates=("frankentorch", "ft-core", "ft-runtime", "torch"),
        member_artifact_dirs={"IMP-FTORCH-PLAN-001": "qualification-artifacts/imp-ftorch-plan-001"},
        claim_boundary=(
            "Admits ONLY IMP-FTORCH-PLAN-001 (frozen shape-specialized execution plan, liveness-based "
            "scratch arena, and static backend dispatch) in first-party pure-Rust fss-model-ir."
        ),
    ),
    "INT-FT-003": GateSpec(
        gate_id="INT-FT-003",
        bead_id="fss-x4a.27.56.18",
        project="frankentorch",
        sibling_path="/data/projects/frankentorch",
        expected_sibling_commit="d57731d88848a351910aaa5f0ab4814c06f8e933",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FTORCH-KERNEL-001",),
        expected_owners=("fss-kernel-cpu",),
        expected_modes=("direct dependency after kernel-family admission",),
        expected_failure_boundaries=(
            "Optimization failure falls back to the qualified scalar/safer implementation and cannot change event semantics silently",
        ),
        forbidden_cargo_crates=("frankentorch", "ft-core", "ft-runtime", "torch"),
        member_artifact_dirs={"IMP-FTORCH-KERNEL-001": "qualification-artifacts/imp-ftorch-kernel-001"},
        claim_boundary=(
            "Admits ONLY IMP-FTORCH-KERNEL-001 (scalar semantic kernels with safe tiled, fused, "
            "SIMD, parallel, and quantized implementations admitted by differential envelopes with "
            "fail-safe scalar fallback) in first-party pure-Rust fss-model-ir/fss-reference. "
            "Does NOT admit unsafe intrinsics, foreign runtimes, or unlisted operators."
        ),
    ),
    "INT-FT-004": GateSpec(
        gate_id="INT-FT-004",
        bead_id="fss-x4a.27.56.19",
        project="frankentorch",
        sibling_path="/data/projects/frankentorch",
        expected_sibling_commit="d57731d88848a351910aaa5f0ab4814c06f8e933",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FTORCH-RECEIPT-001",),
        expected_owners=("fss-model-runtime",),
        expected_modes=("design transplant and direct dependency after receipt admission",),
        expected_failure_boundaries=(
            "A missing or invalid receipt prevents output promotion into derived evidence",
        ),
        forbidden_cargo_crates=("frankentorch", "ft-core", "ft-runtime", "torch"),
        member_artifact_dirs={"IMP-FTORCH-RECEIPT-001": "qualification-artifacts/imp-ftorch-receipt-001"},
        claim_boundary=(
            "Admits ONLY IMP-FTORCH-RECEIPT-001 (receipt-bearing invocation and package-generation "
            "separation across lowering, packing, quantization, calibration, and accelerator variants "
            "in first-party pure-Rust fss-model-ir/fss-core). Does NOT admit unlisted frankentorch "
            "crates, foreign runtimes, or mixed-generation score promotion."
        ),
    ),
    "INT-FFS-001": GateSpec(
        gate_id="INT-FFS-001",
        bead_id="fss-x4a.27.56.8",
        project="frankenfs",
        sibling_path="/data/projects/frankenfs",
        expected_sibling_commit="90c3a9d470c73e5146669aa02d41690fe01110b6",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FFS-PUBLISH-001", "IMP-FFS-REPAIR-001", "IMP-FFS-RQ-001"),
        expected_owners=("fss-publication", "fss-doctor", "fss-custody"),
        expected_modes=(
            "direct dependency after admission",
            "design transplant or direct module",
            "direct dependency through owned primitive",
        ),
        expected_failure_boundaries=(
            "Underlying filesystem/object-store guarantees remain platform/provider specific",
            "Some corruption can be detected but not repaired when independent symbols/replicas are absent",
            "Repair capacity is finite and must never be stated as unconditional durability",
        ),
        forbidden_cargo_crates=("frankenfs", "ffs-fs", "franken-fs"),
        member_artifact_dirs={
            "IMP-FFS-PUBLISH-001": "qualification-artifacts/imp-ffs-publish-001",
            "IMP-FFS-REPAIR-001": "qualification-artifacts/imp-ffs-repair-001",
            "IMP-FFS-RQ-001": "qualification-artifacts/imp-ffs-rq-001",
        },
        claim_boundary=(
            "Admits ONLY IMP-FFS-PUBLISH-001 (staged->visible->durable->protected root-last "
            "publication), IMP-FFS-REPAIR-001 (doctor->sealed repair plan->revalidate->apply), "
            "and IMP-FFS-RQ-001 (RaptorQ protection, refresh, retrievability, and decode drills) "
            "in first-party pure-Rust fss-publication/fss-object."
        ),
    ),
    "INT-FSQL-001": GateSpec(
        gate_id="INT-FSQL-001",
        bead_id="fss-x4a.27.56.15",
        project="frankensqlite",
        sibling_path="/data/projects/frankensqlite",
        expected_sibling_commit="a430002e7976ff3fe86df966e8c44b32296274fc",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=("IMP-FSQL-BOCPD-001", "IMP-FSQL-COMBINE-001", "IMP-FSQL-MVCC-001"),
        expected_owners=("fss-decision", "fss-publication", "fss-ledger"),
        expected_modes=(
            "design transplant or direct module",
            "design transplant or direct module",
            "direct dependency after admission",
        ),
        expected_failure_boundaries=(
            "Model misspecification can misclassify regimes; safe baseline remains valid",
            "Combiner callbacks and expensive work must execute after releasing the combiner boundary",
            "The ledger serializes observed state and plans, not the independently changing physical world",
        ),
        forbidden_cargo_crates=("frankensqlite", "fsqlite", "rusqlite", "libsqlite3-sys"),
        member_artifact_dirs={
            "IMP-FSQL-BOCPD-001": "qualification-artifacts/imp-fsql-bocpd-001",
            "IMP-FSQL-COMBINE-001": "qualification-artifacts/imp-fsql-combine-001",
            "IMP-FSQL-MVCC-001": "qualification-artifacts/imp-fsql-mvcc-001",
        },
        claim_boundary=(
            "Admits ONLY IMP-FSQL-BOCPD-001 (bounded scalar BOCPD with safe-baseline fallback), "
            "IMP-FSQL-COMBINE-001 (deterministic commit combiner releasing boundary before callbacks), "
            "and IMP-FSQL-MVCC-001 (multi-version canonical ledger with semantic read/write witnesses "
            "and SSI dangerous-structure detection) in first-party pure-Rust fss-runtime/fss-ledger. "
            "Does NOT admit IMP-FSQL-AGENT-001 (separately gated by GATE-115) or C SQLite."
        ),
    ),
    "INT-FSEARCH-001": GateSpec(
        gate_id="INT-FSEARCH-001",
        bead_id="fss-x4a.27.56.14",
        project="frankensearch",
        sibling_path="/data/projects/frankensearch",
        expected_sibling_commit="98ed59f274eac09cce9bdbf03350b765a0d25673",
        expected_license_sha256="32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        expected_member_ids=(
            "IMP-FSEARCH-GAUNTLET-001",
            "IMP-FSEARCH-PROGRESS-001",
            "IMP-FSEARCH-QUILL-001",
        ),
        expected_owners=("fss-gauntlet", "fss-search", "fss-search"),
        expected_modes=(
            "design transplant",
            "design transplant in first-party fss-search",
            "direct dependency after admission",
        ),
        expected_failure_boundaries=(
            "Oracle behavior may itself be undesirable; intentional divergences require explicit registry entries",
            "Recall/absence is uncertified unless a coverage certificate exists",
            "Tombstone-dense compaction still re-encodes and provisional deltas are not durable",
        ),
        forbidden_cargo_crates=("frankensearch", "franken-search", "fsearch", "tantivy"),
        member_artifact_dirs={
            "IMP-FSEARCH-GAUNTLET-001": "qualification-artifacts/imp-fsearch-gauntlet-001",
            "IMP-FSEARCH-PROGRESS-001": "qualification-artifacts/imp-fsearch-progress-001",
            "IMP-FSEARCH-QUILL-001": "qualification-artifacts/imp-fsearch-quill-001",
        },
        claim_boundary=(
            "Admits ONLY IMP-FSEARCH-GAUNTLET-001 (pinned-oracle divergence ledger, model-space "
            "identity, same-binary receipts), IMP-FSEARCH-PROGRESS-001 (pre-filtered progressive "
            "retrieval over immutable generations with explicit coverage-certificate boundary), and "
            "IMP-FSEARCH-QUILL-001 (searchable provisional delta, durable seal, ordered ID ranges, "
            "merge=concat) in first-party pure-Rust fss-search/fss-model-ir. Does NOT admit "
            "IMP-FSEARCH-CONTEXT-001 (separately gated by GATE-115)."
        ),
    ),
}


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _git_read(repo_dir: pathlib.Path, *args: str) -> bytes | None:
    if not repo_dir.is_dir():
        return None
    try:
        proc = subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


def _git_rev_parse(repo_dir: pathlib.Path) -> str | None:
    head = _git_read(repo_dir, "rev-parse", "--verify", "HEAD^{commit}")
    if head is None or not re.fullmatch(rb"[a-f0-9]{40}(?:[a-f0-9]{24})?", head.strip()):
        return None
    return head.strip().decode("ascii")


def verify_registry_membership(
    franken_imports_doc: dict[str, Any],
    spec: GateSpec,
) -> tuple[bool, list[str], list[dict[str, Any]]]:
    errors: list[str] = []
    rows = franken_imports_doc.get("imports") if isinstance(franken_imports_doc, dict) else None
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]
        for row in rows
    ):
        return (False, ["ERR-REGISTRY-MALFORMED"], [])

    # Check global duplicate IDs across registry.
    seen_all: set[str] = set()
    for row in rows:
        rid = row.get("id")
        if rid in seen_all:
            errors.append(f"ERR-DUPLICATE-IMPORT-ID:{rid}")
        seen_all.add(rid)

    gate_rows = [r for r in rows if r.get("gate") == spec.gate_id]
    actual_ids = tuple(sorted(r.get("id", "") for r in gate_rows))
    expected_ids = tuple(sorted(spec.expected_member_ids))
    if actual_ids != expected_ids:
        errors.append(f"ERR-MEMBERSHIP-MISMATCH:expected={expected_ids}:actual={actual_ids}")

    by_id = {r["id"]: r for r in gate_rows}
    matched: list[dict[str, Any]] = []
    for idx, mid in enumerate(spec.expected_member_ids):
        row = by_id.get(mid)
        if row is None:
            errors.append(f"ERR-MISSING-MEMBER-ROW:{mid}")
            continue
        if row.get("project") != spec.project:
            errors.append(f"ERR-WRONG-PROJECT:{mid}:{row.get('project')}")
        if row.get("owner") != spec.expected_owners[idx]:
            errors.append(f"ERR-WRONG-OWNER:{mid}:{row.get('owner')}")
        if row.get("mode") != spec.expected_modes[idx]:
            errors.append(f"ERR-WRONG-MODE:{mid}:{row.get('mode')}")
        if row.get("failureBoundary") != spec.expected_failure_boundaries[idx]:
            errors.append(f"ERR-FAILURE-BOUNDARY-DRIFT:{mid}")
        if row.get("status") == "tombstoned":
            errors.append(f"ERR-TOMBSTONED-MEMBER:{mid}")
        elif row.get("status") not in ("censused", "adapter-implemented", "production-admitted"):
            errors.append(f"ERR-INACTIVE-MEMBER:{mid}")
        matched.append(row)

    return (not errors, errors, matched)


def verify_production_closure(repo_root: pathlib.Path, spec: GateSpec) -> tuple[bool, list[str], dict[str, Any]]:
    errors: list[str] = []
    try:
        lock = read_bundle_bytes(repo_root, pathlib.Path("Cargo.lock"))
        lock_doc = tomllib.loads(lock.decode("utf-8"))
        lock_names = {pkg["name"] for pkg in lock_doc["package"]}
        ws_doc = tomllib.loads(read_bundle_bytes(repo_root, pathlib.Path("Cargo.toml")).decode("utf-8"))
        workspace = ws_doc["workspace"]
        dependencies = workspace.get("dependencies", {})
        ws_dep_names = set(dependencies)
        ws_dep_names.update(dep["package"] for dep in dependencies.values()
                            if isinstance(dep, dict) and "package" in dep)
        edition = workspace["package"]["edition"]
        toolchain = read_bundle_bytes(repo_root, pathlib.Path("rust-toolchain.toml"))
        toolchain_channel = tomllib.loads(toolchain.decode("utf-8"))["toolchain"]["channel"]
    except INPUT_ERRORS:
        return False, ["ERR-PRODUCTION-CLOSURE-FAILED-001"], {}
    if not lock_names or not all(isinstance(name, str) and name for name in lock_names):
        errors.append("ERR-EMPTY-OR-INVALID-LOCK")

    for crate in spec.forbidden_cargo_crates:
        if crate in lock_names or crate in ws_dep_names:
            errors.append(f"ERR-FORBIDDEN-SIBLING-CRATE-IN-CLOSURE:{crate}")

    try:
        if not isinstance(toolchain_channel, str) or not re.fullmatch(r"nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}", toolchain_channel):
            raise ValueError("missing nightly date")
        date.fromisoformat(toolchain_channel.removeprefix("nightly-"))
    except ValueError:
        errors.append(f"ERR-TOOLCHAIN-NOT-PINNED-NIGHTLY:{toolchain_channel}")

    # Verify Rust 2024 edition in workspace Cargo.toml.
    if edition != "2024":
        errors.append(f"ERR-EDITION-NOT-2024:{edition}")

    return (
        not errors,
        errors,
        {
            "toolchainChannel": toolchain_channel,
            "workspaceEdition": edition,
            "cargoLockDigest": sha256_prefixed(lock),
            "cargoLockPackages": len(lock_names),
            "siblingCrateAbsent": not any(c in lock_names | ws_dep_names for c in spec.forbidden_cargo_crates),
        },
    )


def find_latest_member_summary(repo_root: pathlib.Path, rel_dir: str) -> pathlib.Path | None:
    d = safe_bundle_path(repo_root, rel_dir)
    if d is None or not d.is_dir():
        return None
    return max(d.glob("summary_*.json"), default=None)


def _positive(value: Any) -> bool:
    return type(value) is int and value > 0


def _member_matches(
    doc: dict[str, Any], spec: GateSpec, row: dict[str, Any], name: str, registry_digest: str,
) -> bool:
    """Check the actual producer format for this import, never select a format by its payload."""
    member = row["id"]
    stamp = re.fullmatch(r"summary_([0-9]{8}T[0-9]{6}Z)\.json", name)
    if not stamp:
        return False
    datetime.strptime(stamp[1], "%Y%m%dT%H%M%SZ")
    if member == "IMP-DSR-MATRIX-001":
        reg = doc["registry"]
        rust = doc["rustVerification"]
        body = {k: v for k, v in doc.items() if k != "proofDigest"}
        return (
            doc["format"] == "imp_dsr_matrix_001_proof.v1" and type(doc["version"]) is int and doc["version"] == 1
            and doc["status"] == "pass" and doc["runId"] == stamp[1]
            and doc["importId"] == reg["importId"] == member
            and doc["gate"] == reg["gate"] == spec.gate_id
            and doc["grantsEffectAuthority"] is False and reg["productionAbsenceVerified"] is True
            and reg["pinnedSiblingCommit"] == spec.expected_sibling_commit
            and reg["pinnedLicenseSha256"] == spec.expected_license_sha256
            and reg["registryDigest"] == registry_digest
            and compiled_tests_passed(rust)
            and doc["proofDigest"] == sha256_prefixed(canonical_json_bytes(body))
        )
    if member == "IMP-EE-CURATION-001":
        return (
            doc["status"] == "pass" and doc["run_id"] == stamp[1]
            and doc["import_id"] == member and doc["gate"] == spec.gate_id
            and doc["sibling_project"] == spec.project and doc["sibling_commit"] == spec.expected_sibling_commit
            and _positive(doc["imp_ee_records"]) and _positive(doc["records_validated"])
            and doc["records_validated"] >= doc["imp_ee_records"]
        )
    if not (
        doc["status"] == "passed" and doc["timestampUtc"] == stamp[1]
        and doc["importId"] == member and doc["gateId"] == spec.gate_id
        and doc["owner"] == row["owner"] and doc["siblingProject"] == spec.project
        and doc["pinnedSiblingCommit"] == spec.expected_sibling_commit
    ):
        return False
    if spec.gate_id == "INT-FNX-001":
        counts = ("admissionContractTestsPassed", "diffSuiteTestsPassed", "jsonlRecordCount")
        digests = ("contractLogSha256", "diffLogSha256", "jsonlSha256")
    elif spec.gate_id == "INT-FT-004":
        counts = ("modelIrTestsPassed", "coreTestsPassed", "totalTestsPassed", "jsonlRecordCount")
        digests = ("jsonlSha256",)
        if doc["totalTestsPassed"] != doc["modelIrTestsPassed"] + doc["coreTestsPassed"]:
            return False
    else:
        counts = ("suitesPassed", "testsPassed")
        if spec.gate_id in ("INT-FMCP-001", "INT-FMCP-002", "INT-FT-003"):
            digests = ("logSha256",)
        elif spec.gate_id in ("INT-FT-001", "INT-FT-002"):
            digests = ()  # These producers retain counts only.
        else:
            counts += ("jsonlRecordCount",)
            digests = ("jsonlSha256",)
    return all(_positive(doc[k]) for k in counts) and all(
        re.fullmatch(r"sha256:[a-f0-9]{64}", doc[k]) for k in digests
    )


def evaluate_int_gate(
    *,
    gate_id: str,
    repo_root: pathlib.Path,
    out_dir: pathlib.Path,
    sibling_override: pathlib.Path | None = None,
    cancelled: bool = False,
    member_summary_overrides: dict[str, pathlib.Path] | None = None,
    require_head_exact: bool = False,
) -> tuple[bool, dict[str, Any], list[dict[str, Any]]]:
    if gate_id not in GATE_SPECS:
        return (False, {"status": "refused", "errorCode": "ERR-UNKNOWN-GATE-ID"}, [])
    spec = GATE_SPECS[gate_id]

    if cancelled:
        return (
            False,
            {
                "gateId": gate_id,
                "status": "cancelled",
                "errorCode": "ERR-CANCELLED-NO-PASS-ROOT-001",
                "passRootPublished": False,
                "guidance": "retry_gate_evaluation_from_clean_fence",
            },
            [],
        )

    durations: dict[str, int] = {}
    started = time.monotonic_ns()
    try:
        registry_bytes = read_bundle_bytes(repo_root, pathlib.Path("architecture/franken_imports.json"))
        franken_doc = parse_strict_json(registry_bytes.decode("utf-8"))
        if not isinstance(franken_doc, dict) or franken_doc.get("schema") != "fss.franken_imports.v3":
            raise ValueError("unsupported import registry")
        costs = read_bundle_bytes(repo_root, pathlib.Path("architecture/operation_cost_registry.toml"))
        tomllib.loads(costs.decode("utf-8"))
    except INPUT_ERRORS:
        return False, {"gateId": gate_id, "status": "refused", "passRootPublished": False,
                       "errorCode": "ERR-REGISTRY-MEMBERSHIP-FAILED-001", "errors": ["ERR-REGISTRY-MALFORMED"]}, []
    registry_digest = sha256_prefixed(registry_bytes)

    reg_ok, reg_errs, matched_rows = verify_registry_membership(franken_doc, spec)
    if not reg_ok:
        return (
            False,
            {
                "gateId": gate_id,
                "status": "refused",
                "errorCode": "ERR-REGISTRY-MEMBERSHIP-FAILED-001",
                "errors": reg_errs,
                "passRootPublished": False,
                "guidance": "repair_franken_imports_membership_or_gate_fence",
            },
            [],
        )

    durations["REGISTRY-MEMBERSHIP"] = (time.monotonic_ns() - started) // 1_000_000
    # Check ancestry against the exact head recorded in the fence, even if HEAD moves.
    started = time.monotonic_ns()
    sib_dir = sibling_override if sibling_override is not None else pathlib.Path(spec.sibling_path)
    sib_head = _git_rev_parse(sib_dir)
    if sib_head is None:
        return (
            False,
            {
                "gateId": gate_id,
                "status": "unavailable",
                "errorCode": "ERR-SIBLING-REPO-UNAVAILABLE-001",
                "siblingPath": str(sib_dir),
                "passRootPublished": False,
                "guidance": "restore_local_sibling_checkout_at_pinned_commit",
            },
            [],
        )
    if (
        _git_read(sib_dir, "cat-file", "-t", spec.expected_sibling_commit) != b"commit\n"
        or _git_read(sib_dir, "merge-base", "--is-ancestor", spec.expected_sibling_commit, sib_head) is None
    ):
        return (
            False,
            {
                "gateId": gate_id,
                "status": "refused",
                "errorCode": "ERR-SIBLING-SOURCE-DRIFT-001",
                "expectedCommit": spec.expected_sibling_commit,
                "observedHead": sib_head,
                "passRootPublished": False,
                "guidance": "requalify_member_imports_at_new_sibling_commit",
            },
            [],
        )
    if require_head_exact and sib_head != spec.expected_sibling_commit:
        return (
            False,
            {
                "gateId": gate_id,
                "status": "refused",
                "errorCode": "ERR-SIBLING-HEAD-DRIFT-001",
                "expectedCommit": spec.expected_sibling_commit,
                "observedHead": sib_head,
                "passRootPublished": False,
                "guidance": "requalify_or_pin_head_commit",
            },
            [],
        )
    lic_bytes = _git_read(sib_dir, "show", f"{spec.expected_sibling_commit}:LICENSE")
    if lic_bytes is None:
        return (
            False,
            {
                "gateId": gate_id,
                "status": "refused",
                "errorCode": "ERR-SIBLING-LICENSE-MISSING-001",
                "passRootPublished": False,
            },
            [],
        )
    lic_sha = hashlib.sha256(lic_bytes).hexdigest()
    if lic_sha != spec.expected_license_sha256:
        return (
            False,
            {
                "gateId": gate_id,
                "status": "refused",
                "errorCode": "ERR-SIBLING-LICENSE-DRIFT-001",
                "expectedLicenseSha256": spec.expected_license_sha256,
                "observedLicenseSha256": lic_sha,
                "passRootPublished": False,
            },
            [],
        )
    sib_commit = spec.expected_sibling_commit
    durations["SIBLING-PIN-AND-LICENSE"] = (time.monotonic_ns() - started) // 1_000_000

    # Verify production closure.
    started = time.monotonic_ns()
    closure_ok, closure_errs, closure_info = verify_production_closure(repo_root, spec)
    if not closure_ok:
        return (
            False,
            {
                "gateId": gate_id,
                "status": "refused",
                "errorCode": "ERR-PRODUCTION-CLOSURE-FAILED-001",
                "errors": closure_errs,
                "passRootPublished": False,
            },
            [],
        )

    durations["PRODUCTION-CLOSURE"] = (time.monotonic_ns() - started) // 1_000_000
    # Verify every member has a passing, compatible retained proof receipt.
    member_receipts: dict[str, dict[str, Any]] = {}
    for row in matched_rows:
        started = time.monotonic_ns()
        mid = row["id"]
        if member_summary_overrides and mid in member_summary_overrides:
            summary_path = member_summary_overrides[mid]
        else:
            summary_path = find_latest_member_summary(repo_root, spec.member_artifact_dirs[mid])
        if summary_path is None or not summary_path.is_file():
            return (
                False,
                {
                    "gateId": gate_id,
                    "status": "refused",
                    "errorCode": "ERR-MISSING-MEMBER-PROOF-001",
                    "missingMemberId": mid,
                    "passRootPublished": False,
                    "guidance": f"run_member_qualification_for_{mid}",
                },
                [],
            )
        try:
            m_bytes = read_bundle_bytes(summary_path.parent, pathlib.Path(summary_path.name))
            m_doc = parse_strict_json(m_bytes.decode("utf-8"))
            if not isinstance(m_doc, dict):
                raise ValueError("invalid receipt")
            status_val = m_doc.get("status")
            if status_val in ("passed", "pass", "ok") and not _member_matches(
                m_doc, spec, row, summary_path.name, registry_digest,
            ):
                raise ValueError("incompatible receipt")
        except INPUT_ERRORS:
            return False, {
                "gateId": gate_id, "status": "refused", "memberId": mid, "passRootPublished": False,
                "errorCode": "ERR-MEMBER-PROOF-NON-PASS-001", "observedStatus": "invalid",
                "guidance": f"run_member_qualification_for_{mid}",
            }, []
        if status_val not in ("passed", "pass", "ok"):
            return (
                False,
                {
                    "gateId": gate_id,
                    "status": "refused",
                    "errorCode": "ERR-MEMBER-PROOF-NON-PASS-001",
                    "memberId": mid,
                    "observedStatus": status_val if status_val in ("failed", "model_only", "cancelled") else "invalid",
                    "passRootPublished": False,
                },
                [],
            )
        member_receipts[mid] = {
            "summaryPath": str(summary_path),
            "summaryDigest": sha256_prefixed(m_bytes),
            "status": status_val,
        }
        durations[f"MEMBER-PROOF-{mid}"] = (time.monotonic_ns() - started) // 1_000_000

    fss_head = _git_rev_parse(repo_root)
    if not fss_head:
        return False, {"gateId": gate_id, "status": "unavailable", "passRootPublished": False,
                       "errorCode": "ERR-PRODUCTION-CLOSURE-FAILED-001"}, []
    fence = {
        "fssCommit": fss_head,
        "siblingProject": spec.project,
        "siblingCommit": sib_commit,
        "observedSiblingHead": sib_head,
        "pinnedCommitIsAncestorOfHead": True,
        "siblingLicenseSha256": lic_sha,
        "frankenImportsDigest": registry_digest,
        "operationCostRegistryDigest": sha256_prefixed(costs),
        "toolchainChannel": closure_info["toolchainChannel"],
        "workspaceEdition": closure_info["workspaceEdition"],
        "cargoLockDigest": closure_info["cargoLockDigest"],
    }
    fence_digest = sha256_prefixed(canonical_json_bytes(fence))

    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_records: list[dict[str, Any]] = []
    checks = [
        ("REGISTRY-MEMBERSHIP", "exact_member_set_verified", fence["frankenImportsDigest"]),
        ("SIBLING-PIN-AND-LICENSE", "sibling_commit_and_license_verified", sha256_prefixed(sib_commit.encode())),
        ("PRODUCTION-CLOSURE", "nightly_edition_and_forbidden_dependencies_checked", closure_info["cargoLockDigest"]),
    ]
    for mid, mrec in sorted(member_receipts.items()):
        checks.append((f"MEMBER-PROOF-{mid}", mrec["status"], mrec["summaryDigest"]))

    repro_slug = gate_id.lower().replace("-", "_")
    for idx, (chk, outcome, digest) in enumerate(checks, start=1):
        jsonl_records.append(
            {
                "test_id": f"{gate_id}::{chk}",
                "phase": "integration_admission_gate",
                "seed": 27560 + idx,
                "schedule_id": f"{repro_slug}-chk-{idx:02d}",
                "anchor_root": fence_digest,
                "authority_scope": f"{gate_id}:{spec.project}:{','.join(spec.expected_owners)}",
                "generations": f"{closure_info['toolchainChannel']};edition={closure_info['workspaceEdition']};sibling={sib_commit[:12]}",
                "expected_outcome": outcome,
                "actual_outcome": outcome,
                "duration_ms": durations[chk],
                "resource_vector": {"member_count": len(spec.expected_member_ids)},
                "artifact_hash": digest,
                "failure_identity": "none",
                "repro_cmd": f"bash scripts/e2e/{repro_slug}_gate.sh --working-tree",
            }
        )

    receipt_body = {
        "schemaVersion": GATE_SCHEMA_VERSION,
        "gateId": gate_id,
        "beadId": spec.bead_id,
        "status": "admitted",
        "passRootPublished": True,
        "exactMemberIds": list(spec.expected_member_ids),
        "matchedRegistryRows": matched_rows,
        "immutableFence": fence,
        "fenceDigest": fence_digest,
        "productionClosure": closure_info,
        "memberReceipts": member_receipts,
        "claimBoundary": spec.claim_boundary,
        "deactivationGuidance": (
            f"Revoke {gate_id} aggregate root and disable dependent consumer feature gates if "
            "sibling commit, registry row, failure boundary, or production closure drifts."
        ),
    }
    aggregate_root = sha256_prefixed(canonical_json_bytes(receipt_body))
    receipt = {**receipt_body, "aggregateGateRoot": aggregate_root}

    # Root-last publication: JSONL flushed & fsynced FIRST, aggregate gate root LAST.
    jsonl_path = out_dir / f"{repro_slug}_events.jsonl"
    atomic_write_bytes(jsonl_path, b"".join(canonical_json_bytes(rec) + b"\n" for rec in jsonl_records))
    receipt_path = out_dir / f"{repro_slug}_gate_receipt.json"
    write_json_atomic(receipt_path, receipt, sort_keys=True)
    return (True, receipt, jsonl_records)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FrankenSuite INT admission gate verifier")
    parser.add_argument("--gate", required=True, choices=sorted(GATE_SPECS.keys()))
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--out-dir", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)
    ok, receipt, records = evaluate_int_gate(
        gate_id=args.gate,
        repo_root=args.repo_root.resolve(),
        out_dir=args.out_dir.resolve(),
    )
    print(
        json.dumps(
            {
                "gateId": args.gate,
                "ok": ok,
                "status": receipt.get("status"),
                "aggregateGateRoot": receipt.get("aggregateGateRoot"),
                "jsonlRecords": len(records),
                "errorCode": receipt.get("errorCode"),
            },
            sort_keys=True,
        )
    )
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
