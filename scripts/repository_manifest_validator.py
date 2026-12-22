#!/usr/bin/env python3
"""REG-REPOSITORY-MANIFEST-001 (`fss-x4a.30.100`) deterministic validator & coverage graph builder.

Validates `architecture/repository_manifest.json` (`fss.repository_manifest.v3`),
the 8 byte-identical root↔docs constitution mirrors, the deep-dive index, ADR
normative heading skeletons, the complete Markdown corpus (101 planning-time
baseline files plus all tracked post-baseline Markdown files under explicit
authority classes), layered integrity manifest coverage (`MANIFEST.sha256` +
`MANIFEST.delta.sha256`), secret-free structured JSONL proof logs, and
root-last atomic proof bundle publication with standalone offline verification.

Stdlib only; never mutates authoritative repository inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import manifest_audit
import qualification_receipt

SCHEMA_SUPPORTED = "fss.repository_manifest.v3"
VALIDATOR_SCHEMA = "fss.reg_repository_manifest_001.proof.v1"
EVENT_LOG_SCHEMA = "fss.reg_repository_manifest_001.event.v1"
RECEIPT_SCHEMA = "fss.reg_repository_manifest_001.receipt.v1"
REQUIREMENT_ID = "REG-REPOSITORY-MANIFEST-001"
BEAD_ID = "fss-x4a.30.100"

EXPECTED_RELEASE_AUTHORITY = "local DSR qualification receipts"
EXPECTED_GENERATED_INTEGRITY = "MANIFEST.sha256"
EXPECTED_DEEP_DIVE_INDEX = "docs/deep-dives/INDEX.md"

MAX_NORMATIVE_ENTRIES = 1024
MAX_CORPUS_FILES = 10000
MAX_EVENTS = 20000

# Stable error/diagnostic identities
ERR_MISSING_MANIFEST = "ERR-REPO-MANIFEST-MISSING-MANIFEST-001"
ERR_MALFORMED = "ERR-REPO-MANIFEST-MALFORMED-001"
ERR_UNKNOWN_VERSION = "ERR-REPO-MANIFEST-UNKNOWN-VERSION-001"
ERR_CONFLICT = "ERR-REPO-MANIFEST-CONFLICT-001"
ERR_DUPLICATE_ENTRY = "ERR-REPO-MANIFEST-DUPLICATE-ENTRY-001"
ERR_PATH_TRAVERSAL = "ERR-REPO-MANIFEST-PATH-TRAVERSAL-001"
ERR_MISSING_FILE = "ERR-REPO-MANIFEST-MISSING-FILE-001"
ERR_BASELINE_REMOVAL = "ERR-REPO-MANIFEST-BASELINE-REMOVAL-001"
ERR_MIRROR_DRIFT = "ERR-REPO-MANIFEST-MIRROR-DRIFT-001"
ERR_DANGLING_REF = "ERR-REPO-MANIFEST-DANGLING-REF-001"
ERR_MISSING_HEADING = "ERR-REPO-MANIFEST-MISSING-HEADING-001"
ERR_UNOWNED_MD = "ERR-REPO-MANIFEST-UNOWNED-MD-001"
ERR_STATUS_OVERCLAIM = "ERR-REPO-MANIFEST-STATUS-OVERCLAIM-001"
ERR_UNMANIFESTED = "ERR-REPO-MANIFEST-UNMANIFESTED-001"
ERR_INTEGRITY_DRIFT = "ERR-REPO-MANIFEST-INTEGRITY-DRIFT-001"
ERR_INPUT_MUTATED = "ERR-REPO-MANIFEST-INPUT-MUTATED-001"
ERR_BOUNDS_EXCEEDED = "ERR-REPO-MANIFEST-BOUNDS-EXCEEDED-001"
ERR_SECRET_LEAK = "ERR-REPO-MANIFEST-SECRET-LEAK-001"

CANONICAL_MIRROR_PAIRS: tuple[tuple[str, str], ...] = (
    ("DEPENDENCY_CONSTITUTION.md", "docs/DEPENDENCY_CONSTITUTION.md"),
    ("GRAPH_ANALYTICS_AND_SENSOR_MESH.md", "docs/GRAPH_ANALYTICS_AND_SENSOR_MESH.md"),
    ("ATP_AND_DISTRIBUTED_EVIDENCE.md", "docs/ATP_AND_DISTRIBUTED_EVIDENCE.md"),
    ("PURE_RUST_MODEL_RUNTIME.md", "docs/PURE_RUST_MODEL_RUNTIME.md"),
    ("LOCAL_QUALIFICATION_AND_RELEASE.md", "docs/LOCAL_QUALIFICATION_AND_RELEASE.md"),
    ("AGENT_COGNITIVE_CONTROL_PLANE.md", "docs/AGENT_COGNITIVE_CONTROL_PLANE.md"),
    ("AGENT_COGNITION_AND_CONTROL.md", "docs/AGENT_COGNITION_AND_CONTROL.md"),
    ("AGENT_OPERATING_MODEL.md", "docs/AGENT_OPERATING_MODEL.md"),
)

# Exact 2026-08-31 embedded baseline from bead fss-x4a.30.100 (74 entries).
BASELINE_NORMATIVE_74: tuple[str, ...] = (
    "README.md",
    "COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md",
    "FRANKENSTACK_DEEP_DIVE.md",
    "ARCHITECTURE.md",
    "AGENTS.md",
    "IMPLEMENTATION_STATUS.md",
    "SECURITY.md",
    "PRIVACY.md",
    "DATA_FORMATS.md",
    "DEVICE_ADAPTER_MATRIX.md",
    "MODEL_REGISTRY.md",
    "DIGITAL_TWIN_AND_CALIBRATION.md",
    "INTEROPERABILITY_LAB.md",
    "DEPENDENCY_CONSTITUTION.md",
    "GRAPH_ANALYTICS_AND_SENSOR_MESH.md",
    "ATP_AND_DISTRIBUTED_EVIDENCE.md",
    "PURE_RUST_MODEL_RUNTIME.md",
    "LOCAL_QUALIFICATION_AND_RELEASE.md",
    "docs/DEPENDENCY_CONSTITUTION.md",
    "docs/ONE_VERSION_UNIVERSE.md",
    "docs/STREAMING_AND_MEDIA_KERNEL.md",
    "docs/PURE_RUST_MODEL_RUNTIME.md",
    "docs/MVCC_EVIDENCE_LEDGER.md",
    "docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md",
    "docs/GRAPH_ALGORITHM_ATLAS.md",
    "docs/GRAPH_ANALYTICS_AND_SENSOR_MESH.md",
    "docs/ATP_AND_DISTRIBUTED_EVIDENCE.md",
    "docs/ATP_ARCHIVE_AND_REPLICATION.md",
    "docs/ATP_MEDIA_GRAPH_AND_REPLICATION.md",
    "docs/DECISION_CARDS_AND_EXPERIMENTS.md",
    "docs/FRANKEN_IMPORT_ADMISSION_GATES.md",
    "docs/PERFORMANCE_AND_MECHANICAL_SYMPATHY.md",
    "docs/LOCAL_QUALIFICATION_AND_RELEASE.md",
    "docs/LOCAL_QUALIFICATION_WITH_DSR.md",
    "docs/RESEARCH_LEDGER.md",
    "docs/deep-dives/INDEX.md",
    "architecture/dependency_allowlist.toml",
    "architecture/dependency_constitution.json",
    "architecture/franken_imports.json",
    "architecture/model_runtime_registry.json",
    "architecture/invariants.json",
    "architecture/graph_algorithms.json",
    "architecture/publication_primitives.json",
    "architecture/decision_cards.json",
    "architecture/operation_cost_registry.toml",
    "architecture/local_qualification.toml",
    "architecture/release_qualification.json",
    "architecture/crate_topology.json",
    "architecture/readiness_dimensions.json",
    "architecture/repository_manifest.json",
    "registries/INVARIANTS.md",
    "registries/IMPORTS.md",
    "registries/GRAPH_ALGORITHMS.md",
    "registries/PUBLICATION_PRIMITIVES.md",
    "registries/DEPENDENCIES.md",
    "registries/QUALIFICATION_LANES.md",
    "registries/OPERATION_COSTS.md",
    "registries/SCHEMAS.md",
    "AGENT_COGNITIVE_CONTROL_PLANE.md",
    "docs/AGENT_COGNITIVE_CONTROL_PLANE.md",
    "architecture/agent_abstraction_stack.json",
    "registries/AGENT_ABSTRACTIONS.md",
    "AGENT_COGNITION_AND_CONTROL.md",
    "AGENT_OPERATING_MODEL.md",
    "docs/AGENT_COGNITION_AND_CONTROL.md",
    "docs/AGENT_OPERATING_MODEL.md",
    "docs/adr/ADR-0011-agent-cognitive-operating-membrane.md",
    "architecture/agent_contracts.json",
    "architecture/agent_operating_model.json",
    "architecture/agent_operations.json",
    "architecture/agent_views.json",
    "registries/AGENT_CONTRACTS.md",
    "registries/AGENT_OPERATIONS.md",
    "registries/AGENT_VIEWS.md",
)

# Exact 101 planning-time Markdown corpus (2026-08-31 snapshot + .github/PULL_REQUEST_TEMPLATE.md).
BASELINE_CORPUS_101: tuple[str, ...] = (
    ".github/PULL_REQUEST_TEMPLATE.md",
    "AGENTS.md",
    "AGENT_COGNITION_AND_CONTROL.md",
    "AGENT_COGNITIVE_CONTROL_PLANE.md",
    "AGENT_OPERATING_MODEL.md",
    "ARCHITECTURE.md",
    "ATP_AND_DISTRIBUTED_EVIDENCE.md",
    "CHANGELOG.md",
    "COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md",
    "CONTRIBUTING.md",
    "DATA_FORMATS.md",
    "DEPENDENCY_CONSTITUTION.md",
    "DEVICE_ADAPTER_MATRIX.md",
    "DIGITAL_TWIN_AND_CALIBRATION.md",
    "FRANKENSTACK_DEEP_DIVE.md",
    "GRAPH_ANALYTICS_AND_SENSOR_MESH.md",
    "IMPLEMENTATION_STATUS.md",
    "INTEROPERABILITY_LAB.md",
    "LOCAL_QUALIFICATION_AND_RELEASE.md",
    "MODEL_REGISTRY.md",
    "PRIVACY.md",
    "PURE_RUST_MODEL_RUNTIME.md",
    "README.md",
    "ROADMAP.md",
    "SECURITY.md",
    "adapters/lab/README.md",
    "docs/AGENT_COGNITION_AND_CONTROL.md",
    "docs/AGENT_COGNITIVE_CONTROL_PLANE.md",
    "docs/AGENT_OPERATING_MODEL.md",
    "docs/ATP_AND_DISTRIBUTED_EVIDENCE.md",
    "docs/ATP_ARCHIVE_AND_REPLICATION.md",
    "docs/ATP_MEDIA_GRAPH_AND_REPLICATION.md",
    "docs/DECISION_CARDS_AND_EXPERIMENTS.md",
    "docs/DEPENDENCY_CONSTITUTION.md",
    "docs/FRANKEN_IMPORT_ADMISSION_GATES.md",
    "docs/GRAPH_ALGORITHM_ATLAS.md",
    "docs/GRAPH_ANALYTICS_AND_SENSOR_MESH.md",
    "docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md",
    "docs/LOCAL_QUALIFICATION_AND_RELEASE.md",
    "docs/LOCAL_QUALIFICATION_WITH_DSR.md",
    "docs/MVCC_EVIDENCE_LEDGER.md",
    "docs/NEGATIVE_EVIDENCE.md",
    "docs/ONE_VERSION_UNIVERSE.md",
    "docs/PERFORMANCE_AND_MECHANICAL_SYMPATHY.md",
    "docs/PERF_LEDGER.md",
    "docs/PRICING_REFERENCE_2026-08-30.md",
    "docs/PURE_RUST_MODEL_RUNTIME.md",
    "docs/REFERENCES.md",
    "docs/RESEARCH_LEDGER.md",
    "docs/SOURCE_CENSUS.md",
    "docs/STREAMING_AND_MEDIA_KERNEL.md",
    "docs/adr/ADR-0001-three-semantic-planes.md",
    "docs/adr/ADR-0002-boundary-processes.md",
    "docs/adr/ADR-0003-manual-drone-flight.md",
    "docs/adr/ADR-0004-model-generations.md",
    "docs/adr/ADR-0005-pure-rust-production-universe.md",
    "docs/adr/ADR-0006-one-version-universe.md",
    "docs/adr/ADR-0007-atp-is-object-plane-not-effect-plane.md",
    "docs/adr/ADR-0008-certified-graph-kernel.md",
    "docs/adr/ADR-0009-local-dsr-release-authority.md",
    "docs/adr/ADR-0010-foreign-runtimes-are-lab-oracles.md",
    "docs/adr/ADR-0011-agent-cognitive-operating-membrane.md",
    "docs/deep-dives/ADJACENT_FRANKEN_PROJECTS.md",
    "docs/deep-dives/ASUPERSYNC.md",
    "docs/deep-dives/DOODLESTEIN_SELF_RELEASER.md",
    "docs/deep-dives/DWARF_FORTRESS_MCP.md",
    "docs/deep-dives/EIDETIC_ENGINE_CLI.md",
    "docs/deep-dives/FASTMCP_RUST.md",
    "docs/deep-dives/FRANKENFS.md",
    "docs/deep-dives/FRANKENGRAPHDB.md",
    "docs/deep-dives/FRANKENSEARCH.md",
    "docs/deep-dives/FRANKENSQLITE.md",
    "docs/deep-dives/FRANKENTORCH.md",
    "docs/deep-dives/FRANKEN_MARKDOWN.md",
    "docs/deep-dives/FRANKEN_NETWORKX.md",
    "docs/deep-dives/INDEX.md",
    "models/lab/README.md",
    "proofs/lean4/README.md",
    "proofs/tla/README.md",
    "registries/AGENT_ABSTRACTIONS.md",
    "registries/AGENT_CONTRACTS.md",
    "registries/AGENT_OPERATIONS.md",
    "registries/AGENT_VIEWS.md",
    "registries/CAPABILITIES.md",
    "registries/CLAIMS.md",
    "registries/DEPENDENCIES.md",
    "registries/DEVICE_ADAPTERS.md",
    "registries/EFFECTS.md",
    "registries/ERRORS.md",
    "registries/GRAPH_ALGORITHMS.md",
    "registries/IMPORTS.md",
    "registries/INVARIANTS.md",
    "registries/MODELS.md",
    "registries/OPERATION_COSTS.md",
    "registries/PUBLICATION_PRIMITIVES.md",
    "registries/QUALIFICATION_LANES.md",
    "registries/RISKS.md",
    "registries/SCHEMAS.md",
    "registries/SLOS.md",
    "registries/TESTS.md",
    "tests/fixtures/replay/README.md",
)

# Explicitly admitted post-baseline root Markdown files; any other root .md fails closed.
POST_BASELINE_ROOT_MD: dict[str, tuple[str, str]] = {
    "BLENDER_TWIN_INTEGRATION_PLAN.md": ("normative_plan_or_adr", "fss-twin-integration"),
    "CLAUDE.md": ("operational_contract", "DOC-062"),
    "DUELING_WIZARDS_REPORT.md": ("research_or_admission_source", "DOC-040"),
    "HANDOFF-CAMERA-LIBERATION.md": ("operational_contract", "fss-flash-safety-net-8th46"),
    "OMP_REVIEW.md": ("research_or_admission_source", "DOC-040"),
    "RUST_TOOLCHAIN_COMPONENT_LINKS.md": ("operational_contract", "DEP-INV-002"),
    "UPGRADE_LOG.md": ("historical_changelog", "DOC-061"),
    "WIZARD_IDEAS_COD.md": ("research_or_admission_source", "DOC-040"),
}

# Directory-prefix ownership policy for Markdown files beyond root.
OWNED_MD_PREFIX_POLICY: dict[str, tuple[str, str, str]] = {
    ".github": ("operational_contract", "DOC-068", "QL-POLICY-001"),
    ".brenner_incident_20261104": ("research_or_admission_source", "DOC-040", "QL-POLICY-001"),
    "adapters": ("fixture_or_readme", "QL-ADAPTER-001", "QL-ADAPTER-001"),
    "architecture": ("operational_contract", "REG-REPOSITORY-MANIFEST-001", "QL-POLICY-001"),
    "crates": ("fixture_or_readme", "FSS-009", "QL-RUST-001"),
    "deliverables": ("explanatory_output", "DOC-040", "QL-POLICY-001"),
    "docs/adr": ("normative_plan_or_adr", "ADR-SUITE", "QL-POLICY-001"),
    "docs/deep-dives": ("research_or_admission_source", "DOC-040", "QL-POLICY-001"),
    "docs": ("operational_contract", "PROGRAM-CLOSURE", "QL-POLICY-001"),
    "evidence": ("research_or_admission_source", "LAB-EVIDENCE", "QL-LAB-001"),
    "experiments": ("research_or_admission_source", "DECISION-CARDS", "QL-LAB-001"),
    "fixtures": ("fixture_or_readme", "QL-LAB-001", "QL-LAB-001"),
    "flash-images": ("fixture_or_readme", "fss-flash-safety-net-8th46", "QL-LAB-001"),
    "models": ("fixture_or_readme", "QL-MODEL-001", "QL-MODEL-001"),
    "proofs": ("fixture_or_readme", "FORMAL-PROOFS", "QL-POLICY-001"),
    "registries": ("machine_mirror", "FSS-009", "QL-POLICY-001"),
    "tests": ("fixture_or_readme", "TEST-E2E-HARNESS-001", "QL-POLICY-001"),
    "tools": ("explanatory_output", "QL-LAB-001", "QL-LAB-001"),
    "website": ("explanatory_output", "SITE-SHOWCASE", "QL-POLICY-001"),
}

# Exact authority classes for root baseline files.
ROOT_BASELINE_AUTHORITY: dict[str, tuple[str, str, str]] = {
    "AGENTS.md": ("operational_contract", "DOC-062", "QL-POLICY-001"),
    "AGENT_COGNITION_AND_CONTROL.md": ("normative_plan_or_adr", "REG-AGENT-CONTRACTS-001", "QL-AGENT-001"),
    "AGENT_COGNITIVE_CONTROL_PLANE.md": ("normative_plan_or_adr", "REG-AGENT-ABSTRACTIONS-001", "QL-AGENT-001"),
    "AGENT_OPERATING_MODEL.md": ("normative_plan_or_adr", "REG-AGENT-OPERATING-MODEL-001", "QL-AGENT-001"),
    "ARCHITECTURE.md": ("normative_plan_or_adr", "FSS-009", "QL-POLICY-001"),
    "ATP_AND_DISTRIBUTED_EVIDENCE.md": ("normative_plan_or_adr", "WP-070", "QL-ARCHIVE-001"),
    "CHANGELOG.md": ("historical_changelog", "DOC-061", "QL-POLICY-001"),
    "COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md": ("normative_plan_or_adr", "GATE-000", "QL-POLICY-001"),
    "CONTRIBUTING.md": ("operational_contract", "DOC-062", "QL-POLICY-001"),
    "DATA_FORMATS.md": ("operational_contract", "REG-SCHEMAS-001", "QL-POLICY-001"),
    "DEPENDENCY_CONSTITUTION.md": ("normative_plan_or_adr", "DEP-INV-001", "QL-POLICY-001"),
    "DEVICE_ADAPTER_MATRIX.md": ("operational_contract", "QL-ADAPTER-001", "QL-ADAPTER-001"),
    "DIGITAL_TWIN_AND_CALIBRATION.md": ("operational_contract", "QL-GEOMETRY-001", "QL-GEOMETRY-001"),
    "FRANKENSTACK_DEEP_DIVE.md": ("research_or_admission_source", "DOC-040", "QL-POLICY-001"),
    "GRAPH_ANALYTICS_AND_SENSOR_MESH.md": ("normative_plan_or_adr", "ADR-0008", "QL-POLICY-001"),
    "IMPLEMENTATION_STATUS.md": ("explanatory_output", "DOC-027", "QL-POLICY-001"),
    "INTEROPERABILITY_LAB.md": ("operational_contract", "QL-LAB-001", "QL-LAB-001"),
    "LOCAL_QUALIFICATION_AND_RELEASE.md": ("normative_plan_or_adr", "ADR-0009", "QL-RELEASE-001"),
    "MODEL_REGISTRY.md": ("operational_contract", "QL-MODEL-001", "QL-MODEL-001"),
    "PRIVACY.md": ("operational_contract", "QL-PRIVACY-001", "QL-PRIVACY-001"),
    "PURE_RUST_MODEL_RUNTIME.md": ("normative_plan_or_adr", "ADR-0005", "QL-MODEL-001"),
    "README.md": ("explanatory_output", "REG-REPOSITORY-MANIFEST-001", "QL-POLICY-001"),
    "ROADMAP.md": ("explanatory_output", "DOC-063", "QL-POLICY-001"),
    "SECURITY.md": ("operational_contract", "DOC-025", "QL-PRIVACY-001"),
}

NON_AUTHORITATIVE_OVERCLAIM_DOCS: tuple[str, ...] = (
    "CHANGELOG.md",
    "ROADMAP.md",
    "IMPLEMENTATION_STATUS.md",
    "docs/RESEARCH_LEDGER.md",
    "docs/SOURCE_CENSUS.md",
)

OVERCLAIM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "github_actions_release_authority",
        re.compile(r"release_authority\s*[:=]\s*[\"']?github_actions", re.IGNORECASE),
    ),
    (
        "unreceipted_status_upgrade",
        re.compile(r"status_upgrade_without_receipt\s*[:=]\s*true", re.IGNORECASE),
    ),
    (
        "source_presence_as_qualified",
        re.compile(r"claim_readiness_from_source_presence\s*[:=]\s*true", re.IGNORECASE),
    ),
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}"),
    re.compile(r"(?i)(?:password|secret|api[_-]?key|token)\s*[:=]\s*[^\s,;\"']{6,}"),
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")

WALK_EXCLUDED_TOP = {
    ".git",
    ".beads",
    ".ee",
    ".claude",
    ".ntm",
    ".ruff_cache",
    "target",
    "dist",
    "secrets",
    "credentials",
    "captures",
    "archive-spool",
    "model-cache",
    "qualification-artifacts",
}
WALK_EXCLUDED_SUB = {
    ("website", "node_modules"),
    ("website", ".next"),
    ("website", "out"),
    ("website", ".wrangler"),
    ("device-fixtures", "private"),
}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sanitize_text(text: str) -> tuple[str, bool]:
    """Redact credential-like patterns before emitting any diagnostic or log string."""
    redacted = text
    hit = False
    for pat in SECRET_PATTERNS:
        new_text, count = pat.subn("[REDACTED_SECRET]", redacted)
        if count:
            hit = True
            redacted = new_text
    return redacted, hit


def _safe_repo_path(repo_root: Path, rel: Any) -> Path | None:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return None
    parts = Path(rel).parts
    if any(p in ("..", "") for p in parts):
        return None
    base = repo_root.resolve()
    cand = (base / rel).resolve()
    try:
        cand.relative_to(base)
    except ValueError:
        return None
    return cand


def _classify_path(rel: str, mirror_targets: set[str]) -> dict[str, str]:
    if rel in mirror_targets:
        return {
            "authorityClass": "machine_mirror",
            "owner": "REG-REPOSITORY-MANIFEST-001",
            "qualificationLane": "QL-POLICY-001",
            "readinessClaimCeiling": "declared_contract_only",
        }
    if rel.startswith("architecture/"):
        return {
            "authorityClass": "machine_registry",
            "owner": "FSS-009",
            "qualificationLane": "QL-POLICY-001",
            "readinessClaimCeiling": "declared_contract_only",
        }
    if rel in ROOT_BASELINE_AUTHORITY:
        cls, owner, lane = ROOT_BASELINE_AUTHORITY[rel]
        ceiling = "explanatory_non_authoritative" if cls in {"explanatory_output", "historical_changelog", "research_or_admission_source"} else "declared_contract_only"
        return {
            "authorityClass": cls,
            "owner": owner,
            "qualificationLane": lane,
            "readinessClaimCeiling": ceiling,
        }
    if "/" not in rel:
        if rel in POST_BASELINE_ROOT_MD:
            cls, owner = POST_BASELINE_ROOT_MD[rel]
            return {
                "authorityClass": cls,
                "owner": owner,
                "qualificationLane": "QL-POLICY-001",
                "readinessClaimCeiling": "explanatory_non_authoritative" if cls != "normative_plan_or_adr" else "declared_contract_only",
            }
        return {
            "authorityClass": "unowned",
            "owner": "UNOWNED",
            "qualificationLane": "UNMAPPED",
            "readinessClaimCeiling": "forbidden",
        }
    if rel == "standalone/fss-graph-integer/README.md":
        # This crate is outside the FSS workspace. Its usage notes carry no
        # qualification claim for the separate registered graph implementation.
        return {
            "authorityClass": "fixture_or_readme",
            "owner": "FSS-009",
            "qualificationLane": "QL-POLICY-001",
            "readinessClaimCeiling": "explanatory_non_authoritative",
        }
    if rel == "docs/RESEARCH_LEDGER.md" or rel == "docs/SOURCE_CENSUS.md":
        return {
            "authorityClass": "research_or_admission_source",
            "owner": "DOC-040",
            "qualificationLane": "QL-POLICY-001",
            "readinessClaimCeiling": "explanatory_non_authoritative",
        }
    if rel.startswith("docs/adr/"):
        cls, owner, lane = OWNED_MD_PREFIX_POLICY["docs/adr"]
        return {"authorityClass": cls, "owner": owner, "qualificationLane": lane, "readinessClaimCeiling": "declared_contract_only"}
    if rel.startswith("docs/deep-dives/"):
        cls, owner, lane = OWNED_MD_PREFIX_POLICY["docs/deep-dives"]
        return {"authorityClass": cls, "owner": owner, "qualificationLane": lane, "readinessClaimCeiling": "explanatory_non_authoritative"}
    top = rel.split("/", 1)[0]
    if top in OWNED_MD_PREFIX_POLICY:
        cls, owner, lane = OWNED_MD_PREFIX_POLICY[top]
        ceiling = "declared_contract_only" if cls in {"machine_mirror", "normative_plan_or_adr", "operational_contract"} else "explanatory_non_authoritative"
        return {"authorityClass": cls, "owner": owner, "qualificationLane": lane, "readinessClaimCeiling": ceiling}
    return {
        "authorityClass": "unowned",
        "owner": "UNOWNED",
        "qualificationLane": "UNMAPPED",
        "readinessClaimCeiling": "forbidden",
    }


def _discover_markdown_files(repo_root: Path, corpus_source: str) -> list[str]:
    if corpus_source == "git" and (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files", "*.md"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            files = sorted({line.strip() for line in proc.stdout.splitlines() if line.strip() and (repo_root / line.strip()).is_file()})
            return files

    found: list[str] = []
    for root, dirs, filenames in os.walk(repo_root):
        rel_dir = Path(root).relative_to(repo_root)
        pruned: list[str] = []
        for d in sorted(dirs):
            parts = (*rel_dir.parts, d) if rel_dir != Path(".") else (d,)
            if parts[0] in WALK_EXCLUDED_TOP:
                continue
            if len(parts) >= 2 and (parts[0], parts[1]) in WALK_EXCLUDED_SUB:
                continue
            pruned.append(d)
        dirs[:] = pruned
        for fn in sorted(filenames):
            if fn.endswith(".md"):
                rel = (rel_dir / fn).as_posix() if rel_dir != Path(".") else fn
                found.append(rel)
    return sorted(set(found))


def _check_adr_skeleton(text: str) -> list[str]:
    missing: list[str] = []
    if "# ADR-" not in text:
        missing.append("# ADR-")
    if "**Status:**" not in text:
        missing.append("**Status:**")
    if not any(h in text for h in ("## Decision", "## Historical decision")):
        missing.append("## Decision|## Historical decision")
    if not any(h in text for h in ("## Rationale", "## Context", "## Why")):
        missing.append("## Rationale|## Context|## Why")
    if not any(h in text for h in ("## Consequences", "## Replacement")):
        missing.append("## Consequences|## Replacement")
    return missing


def validate_repository_manifest(
    repo_root: Path,
    *,
    manifest_rel: str = "architecture/repository_manifest.json",
    integrity_mode: str = "strict",
    corpus_source: str = "auto",
    seed: int = 20260831,
    check_baseline_101: bool = True,
) -> dict[str, Any]:
    """Run complete deterministic REG-REPOSITORY-MANIFEST-001 validation."""
    repo_root = repo_root.resolve()
    if integrity_mode not in {"strict", "presence-with-drift-report"}:
        raise ValueError(f"unsupported integrity_mode: {integrity_mode}")
    if corpus_source not in {"auto", "git", "walk"}:
        raise ValueError(f"unsupported corpus_source: {corpus_source}")

    effective_source = "git" if (corpus_source == "auto" and (repo_root / ".git").exists()) else ("walk" if corpus_source == "auto" else corpus_source)

    findings: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    step_seq = 0
    bytes_read = 0
    files_hashed = 0
    secret_redactions = 0

    def emit_event(step_id: str, target: str, outcome: str, detail: str, diagnostic_id: str | None = None) -> None:
        nonlocal step_seq, secret_redactions
        if len(events) >= MAX_EVENTS:
            return
        step_seq += 1
        safe_target, hit1 = sanitize_text(target)
        safe_detail, hit2 = sanitize_text(detail)
        if hit1 or hit2:
            secret_redactions += 1
        events.append(
            {
                "schemaVersion": EVENT_LOG_SCHEMA,
                "requirementId": REQUIREMENT_ID,
                "beadId": BEAD_ID,
                "seed": seed,
                "stepSeq": step_seq,
                "stepId": step_id,
                "target": safe_target,
                "outcome": outcome,
                "diagnosticId": diagnostic_id,
                "detail": safe_detail,
            }
        )

    def add_finding(code: str, severity: str, path: str, message: str, owner: str, remediation: str) -> None:
        nonlocal secret_redactions
        safe_path, h1 = sanitize_text(path)
        safe_msg, h2 = sanitize_text(message)
        safe_rem, h3 = sanitize_text(remediation)
        if h1 or h2 or h3:
            secret_redactions += 1
            findings.append(
                {
                    "code": ERR_SECRET_LEAK,
                    "severity": "error",
                    "path": safe_path,
                    "message": "secret or credential pattern detected and redacted from diagnostic payload",
                    "owner": "SECURITY-REDACTION",
                    "remediation": "remove credential material from repository paths/manifests before qualification",
                }
            )
        findings.append(
            {
                "code": code,
                "severity": severity,
                "path": safe_path,
                "message": safe_msg,
                "owner": owner,
                "remediation": safe_rem,
            }
        )
        emit_event("finding", safe_path, severity, safe_msg, code)

    manifest_path = _safe_repo_path(repo_root, manifest_rel)
    pre_digests: dict[str, str] = {}
    manifest_doc: dict[str, Any] = {}
    manifest_digest = "absent"

    if manifest_path is None:
        add_finding(
            ERR_PATH_TRAVERSAL,
            "error",
            manifest_rel,
            "manifest path escapes repository root",
            REQUIREMENT_ID,
            "pass a repository-relative path inside repo_root",
        )
    elif not manifest_path.is_file():
        add_finding(
            ERR_MISSING_MANIFEST,
            "error",
            manifest_rel,
            f"missing repository manifest: {manifest_rel}",
            REQUIREMENT_ID,
            "restore architecture/repository_manifest.json from clean snapshot",
        )
    else:
        raw = manifest_path.read_bytes()
        bytes_read += len(raw)
        files_hashed += 1
        manifest_digest = sha256_bytes(raw)
        pre_digests[manifest_rel] = manifest_digest
        emit_event("load_manifest", manifest_rel, "ok", f"bytes={len(raw)} digest={manifest_digest}")
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("top-level repository manifest must be a JSON object")
            manifest_doc = parsed
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            add_finding(
                ERR_MALFORMED,
                "error",
                manifest_rel,
                f"malformed repository manifest JSON: {exc}",
                REQUIREMENT_ID,
                "repair JSON syntax and schema in architecture/repository_manifest.json",
            )

    # 1. Schema version, top-level invariants, and bounds
    schema_val = manifest_doc.get("schema")
    if manifest_doc:
        if not isinstance(schema_val, str) or schema_val != SCHEMA_SUPPORTED:
            add_finding(
                ERR_UNKNOWN_VERSION,
                "error",
                manifest_rel,
                f"unsupported repository manifest schema: expected {SCHEMA_SUPPORTED}, observed {schema_val!r}",
                REQUIREMENT_ID,
                f"migrate repository manifest schema to {SCHEMA_SUPPORTED} with versioned ADR",
            )
        if manifest_doc.get("releaseAuthority") != EXPECTED_RELEASE_AUTHORITY:
            add_finding(
                ERR_CONFLICT,
                "error",
                manifest_rel,
                f"releaseAuthority conflict: expected {EXPECTED_RELEASE_AUTHORITY!r}, observed {manifest_doc.get('releaseAuthority')!r}",
                "ADR-0009",
                f"set releaseAuthority to {EXPECTED_RELEASE_AUTHORITY!r}",
            )
        if manifest_doc.get("generatedIntegrity") != EXPECTED_GENERATED_INTEGRITY:
            add_finding(
                ERR_CONFLICT,
                "error",
                manifest_rel,
                f"generatedIntegrity conflict: expected {EXPECTED_GENERATED_INTEGRITY!r}, observed {manifest_doc.get('generatedIntegrity')!r}",
                REQUIREMENT_ID,
                f"set generatedIntegrity to {EXPECTED_GENERATED_INTEGRITY!r}",
            )
        if manifest_doc.get("deepDiveIndex") != EXPECTED_DEEP_DIVE_INDEX:
            add_finding(
                ERR_CONFLICT,
                "error",
                manifest_rel,
                f"deepDiveIndex conflict: expected {EXPECTED_DEEP_DIVE_INDEX!r}, observed {manifest_doc.get('deepDiveIndex')!r}",
                "DOC-040",
                f"set deepDiveIndex to {EXPECTED_DEEP_DIVE_INDEX!r}",
            )
        if not isinstance(manifest_doc.get("canonicalMirrorPolicy"), str) or not manifest_doc.get("canonicalMirrorPolicy", "").strip():
            add_finding(
                ERR_MALFORMED,
                "error",
                manifest_rel,
                "canonicalMirrorPolicy must be a non-empty string",
                REQUIREMENT_ID,
                "declare canonicalMirrorPolicy in architecture/repository_manifest.json",
            )

    normative_raw = manifest_doc.get("normative", []) if manifest_doc else []
    if manifest_doc and not isinstance(normative_raw, list):
        add_finding(
            ERR_MALFORMED,
            "error",
            manifest_rel,
            "normative field must be a JSON array",
            REQUIREMENT_ID,
            "repair normative array in architecture/repository_manifest.json",
        )
        normative_raw = []
    if len(normative_raw) > MAX_NORMATIVE_ENTRIES:
        add_finding(
            ERR_BOUNDS_EXCEEDED,
            "error",
            manifest_rel,
            f"normative entry count {len(normative_raw)} exceeds bound {MAX_NORMATIVE_ENTRIES}",
            REQUIREMENT_ID,
            "keep normative manifest bounded within MAX_NORMATIVE_ENTRIES",
        )

    tombstones_raw = manifest_doc.get("tombstones", []) if manifest_doc else []
    tombstoned_normative: set[str] = set()
    if isinstance(tombstones_raw, list):
        for entry in tombstones_raw:
            if isinstance(entry, dict) and isinstance(entry.get("path"), str) and isinstance(entry.get("reason"), str) and entry["reason"].strip():
                tombstoned_normative.add(entry["path"])
            elif isinstance(entry, str) and entry.strip():
                tombstoned_normative.add(entry.strip())

    # 2. Validate normative list: uniqueness, path safety, existence, digests, coverage graph nodes
    mirror_targets = {doc for _, doc in CANONICAL_MIRROR_PAIRS}
    seen_normative: set[str] = set()
    normative_nodes: list[dict[str, Any]] = []
    normative_digests: dict[str, str] = {}

    for item in normative_raw[:MAX_NORMATIVE_ENTRIES]:
        if not isinstance(item, str) or not item:
            add_finding(
                ERR_MALFORMED,
                "error",
                manifest_rel,
                f"invalid normative entry: {item!r}",
                REQUIREMENT_ID,
                "ensure every normative entry is a non-empty relative path string",
            )
            continue
        if item in seen_normative:
            add_finding(
                ERR_DUPLICATE_ENTRY,
                "error",
                item,
                f"duplicate normative manifest entry: {item}",
                REQUIREMENT_ID,
                f"remove duplicate entry {item} from architecture/repository_manifest.json",
            )
            continue
        seen_normative.add(item)

        resolved = _safe_repo_path(repo_root, item)
        if resolved is None:
            add_finding(
                ERR_PATH_TRAVERSAL,
                "error",
                item,
                f"normative entry escapes repository root or uses unsafe separators: {item}",
                REQUIREMENT_ID,
                "use clean repository-relative POSIX paths only",
            )
            continue
        if not resolved.is_file():
            add_finding(
                ERR_MISSING_FILE,
                "error",
                item,
                f"normative target file missing on disk: {item}",
                REQUIREMENT_ID,
                f"restore {item} or supersede it via versioned tombstone entry",
            )
            continue

        raw_bytes = resolved.read_bytes()
        bytes_read += len(raw_bytes)
        files_hashed += 1
        digest = sha256_bytes(raw_bytes)
        normative_digests[item] = digest
        pre_digests[item] = digest
        meta = _classify_path(item, mirror_targets)
        normative_nodes.append(
            {
                "path": item,
                "sha256": digest,
                "byteCount": len(raw_bytes),
                "authorityClass": meta["authorityClass"],
                "owner": meta["owner"],
                "qualificationLane": meta["qualificationLane"],
                "inBaseline20260831": item in BASELINE_NORMATIVE_74,
                "knowledgeState": "observed_local_bytes",
                "provenanceClass": "direct_source",
                "readinessClaimCeiling": meta["readinessClaimCeiling"],
            }
        )

    # Versioned evolution against embedded 2026-08-31 baseline (74 entries)
    baseline_set = set(BASELINE_NORMATIVE_74)
    added_since_baseline = sorted(seen_normative - baseline_set)
    removed_since_baseline = sorted(baseline_set - seen_normative)
    undocumented_removals = [p for p in removed_since_baseline if p not in tombstoned_normative]
    for rem in undocumented_removals:
        add_finding(
            ERR_BASELINE_REMOVAL,
            "error",
            rem,
            f"2026-08-31 baseline normative entry removed without tombstone: {rem}",
            REQUIREMENT_ID,
            f"restore {rem} or record an explicit tombstone in architecture/repository_manifest.json",
        )

    # 3. Verify all 8 canonical root↔docs byte-identical mirrors
    mirror_edges: list[dict[str, Any]] = []
    for root_rel, doc_rel in CANONICAL_MIRROR_PAIRS:
        root_p = _safe_repo_path(repo_root, root_rel)
        doc_p = _safe_repo_path(repo_root, doc_rel)
        in_norm = root_rel in seen_normative and doc_rel in seen_normative
        if not in_norm:
            add_finding(
                ERR_MIRROR_DRIFT,
                "error",
                f"{root_rel} <-> {doc_rel}",
                f"canonical mirror pair not both listed in repository_manifest.json normative array",
                REQUIREMENT_ID,
                f"include both {root_rel} and {doc_rel} in architecture/repository_manifest.json",
            )
        if root_p is None or not root_p.is_file() or doc_p is None or not doc_p.is_file():
            add_finding(
                ERR_MIRROR_DRIFT,
                "error",
                f"{root_rel} <-> {doc_rel}",
                f"canonical mirror file missing on disk",
                REQUIREMENT_ID,
                f"restore missing mirror member for {root_rel} <-> {doc_rel}",
            )
            mirror_edges.append({"root": root_rel, "mirror": doc_rel, "identical": False})
            continue
        d_root = normative_digests.get(root_rel) or sha256_bytes(root_p.read_bytes())
        d_doc = normative_digests.get(doc_rel) or sha256_bytes(doc_p.read_bytes())
        identical = d_root == d_doc
        mirror_edges.append({"root": root_rel, "mirror": doc_rel, "identical": identical, "sha256": d_root})
        if not identical:
            add_finding(
                ERR_MIRROR_DRIFT,
                "error",
                f"{root_rel} <-> {doc_rel}",
                f"canonical mirror byte digest drift: root={d_root} mirror={d_doc}",
                REQUIREMENT_ID,
                f"synchronize {root_rel} and {doc_rel} byte-for-byte",
            )

    # 4. Deep-dive index integrity (no dangling links, no unindexed deep-dives)
    deep_dive_edges: list[dict[str, Any]] = []
    dd_index_path = _safe_repo_path(repo_root, EXPECTED_DEEP_DIVE_INDEX)
    if dd_index_path is None or not dd_index_path.is_file():
        add_finding(
            ERR_MISSING_FILE,
            "error",
            EXPECTED_DEEP_DIVE_INDEX,
            "deep-dive index file missing",
            "DOC-040",
            "restore docs/deep-dives/INDEX.md",
        )
    else:
        dd_text = dd_index_path.read_text(encoding="utf-8", errors="replace")
        linked_in_dd_dir: set[str] = set()
        for match in MD_LINK_RE.finditer(dd_text):
            raw_href = match.group(1).strip()
            if not raw_href or raw_href.startswith(("http://", "https://", "mailto:")):
                continue
            cand = (dd_index_path.parent / raw_href).resolve()
            try:
                rel_target = cand.relative_to(repo_root).as_posix()
            except ValueError:
                add_finding(
                    ERR_PATH_TRAVERSAL,
                    "error",
                    EXPECTED_DEEP_DIVE_INDEX,
                    f"deep-dive index link escapes repository root: {raw_href}",
                    "DOC-040",
                    "fix relative link in docs/deep-dives/INDEX.md",
                )
                continue
            exists = cand.is_file()
            deep_dive_edges.append({"source": EXPECTED_DEEP_DIVE_INDEX, "target": rel_target, "exists": exists})
            if not exists:
                add_finding(
                    ERR_DANGLING_REF,
                    "error",
                    EXPECTED_DEEP_DIVE_INDEX,
                    f"dangling link in docs/deep-dives/INDEX.md: {raw_href} -> {rel_target}",
                    "DOC-040",
                    f"restore {rel_target} or repair link in docs/deep-dives/INDEX.md",
                )
            elif rel_target.startswith("docs/deep-dives/"):
                linked_in_dd_dir.add(rel_target)
        dd_dir = repo_root / "docs" / "deep-dives"
        if dd_dir.is_dir():
            for child in sorted(dd_dir.glob("*.md")):
                rel_child = child.relative_to(repo_root).as_posix()
                if rel_child == EXPECTED_DEEP_DIVE_INDEX:
                    continue
                if rel_child not in linked_in_dd_dir:
                    add_finding(
                        ERR_DANGLING_REF,
                        "error",
                        rel_child,
                        f"deep-dive file not indexed in docs/deep-dives/INDEX.md: {rel_child}",
                        "DOC-040",
                        f"add {rel_child} to docs/deep-dives/INDEX.md",
                    )

    # 5. ADR normative skeleton validation
    adr_dir = repo_root / "docs" / "adr"
    adr_checked = 0
    if adr_dir.is_dir():
        for adr in sorted(adr_dir.glob("ADR-*.md")):
            adr_checked += 1
            rel_adr = adr.relative_to(repo_root).as_posix()
            raw_adr = adr.read_bytes()
            bytes_read += len(raw_adr)
            missing_headings = _check_adr_skeleton(raw_adr.decode("utf-8", errors="replace"))
            if missing_headings:
                add_finding(
                    ERR_MISSING_HEADING,
                    "error",
                    rel_adr,
                    f"ADR missing required heading(s): {', '.join(missing_headings)}",
                    "ADR-SUITE",
                    f"restore normative ADR headings ({', '.join(missing_headings)}) in {rel_adr}",
                )

    # 6. Complete Markdown corpus ownership & 101-file baseline reconciliation
    discovered_md = _discover_markdown_files(repo_root, effective_source)
    if len(discovered_md) > MAX_CORPUS_FILES:
        add_finding(
            ERR_BOUNDS_EXCEEDED,
            "error",
            ".",
            f"Markdown corpus count {len(discovered_md)} exceeds bound {MAX_CORPUS_FILES}",
            REQUIREMENT_ID,
            "bound repository Markdown corpus or bump audited bound",
        )
        discovered_md = discovered_md[:MAX_CORPUS_FILES]

    discovered_set = set(discovered_md)
    baseline_101_missing: list[str] = []
    if check_baseline_101:
        for base_md in BASELINE_CORPUS_101:
            if base_md not in discovered_set and base_md not in tombstoned_normative:
                baseline_101_missing.append(base_md)
                add_finding(
                    ERR_MISSING_FILE,
                    "error",
                    base_md,
                    f"planning-time 101-file Markdown corpus member missing: {base_md}",
                    "DOC-SOURCE-SNAPSHOT-INDEX-001",
                    f"restore {base_md} or record an explicit tombstone in repository_manifest.json",
                )

    corpus_rows: list[dict[str, Any]] = []
    authority_counts: Counter[str] = Counter()
    for rel_md in discovered_md:
        meta = _classify_path(rel_md, mirror_targets)
        p_md = repo_root / rel_md
        raw_md = p_md.read_bytes()
        bytes_read += len(raw_md)
        files_hashed += 1
        d_md = normative_digests.get(rel_md) or sha256_bytes(raw_md)
        authority_counts[meta["authorityClass"]] += 1

        if meta["authorityClass"] == "unowned":
            add_finding(
                ERR_UNOWNED_MD,
                "error",
                rel_md,
                f"unowned Markdown file outside registered authority taxonomy: {rel_md}",
                REQUIREMENT_ID,
                f"register {rel_md} with an explicit authority class/owner or move under an owned directory",
            )

        if rel_md in NON_AUTHORITATIVE_OVERCLAIM_DOCS:
            txt_md = raw_md.decode("utf-8", errors="replace")
            for pat_name, pat in OVERCLAIM_PATTERNS:
                if pat.search(txt_md):
                    add_finding(
                        ERR_STATUS_OVERCLAIM,
                        "error",
                        rel_md,
                        f"non-authoritative document contains prohibited status overclaim ({pat_name})",
                        meta["owner"],
                        f"remove unqualified readiness/authority overclaim from {rel_md}",
                    )

        safe_rel_md, md_secret_hit = sanitize_text(rel_md)
        if md_secret_hit:
            secret_redactions += 1
        corpus_rows.append(
            {
                "path": safe_rel_md,
                "sha256": d_md,
                "byteCount": len(raw_md),
                "authorityClass": meta["authorityClass"],
                "owner": meta["owner"],
                "qualificationLane": meta["qualificationLane"],
                "inBaselineCorpus101": rel_md in BASELINE_CORPUS_101,
                "inNormativeManifest": rel_md in seen_normative,
                "readinessClaimCeiling": meta["readinessClaimCeiling"],
            }
        )

    # 7. Layered integrity manifest (`MANIFEST.sha256` + `MANIFEST.delta.sha256`) cross-check
    base_manifest_path = repo_root / "MANIFEST.sha256"
    delta_manifest_path = repo_root / "MANIFEST.delta.sha256"
    base_errors: list[str] = []
    delta_errors: list[str] = []
    base_rows = manifest_audit.parse_manifest_rows(base_manifest_path, base_errors)
    delta_rows = manifest_audit.parse_manifest_rows(delta_manifest_path, delta_errors)
    effective_manifest = manifest_audit.merge_layers(base_rows, delta_rows, delta_errors)
    for layer, defects in ((base_manifest_path, base_errors), (delta_manifest_path, delta_errors)):
        for defect in defects:
            add_finding(
                ERR_MALFORMED,
                "error",
                layer.name,
                f"layered integrity manifest parse defect: {defect}",
                REQUIREMENT_ID,
                "repair the named manifest layer and verify the effective inventory against ADR-0013",
            )

    layered_digest_drifts: list[dict[str, str]] = []
    for rel_norm in sorted(normative_digests):
        recorded_hex = effective_manifest.get(rel_norm)
        observed_hex = normative_digests[rel_norm].removeprefix("sha256:")
        if recorded_hex is None:
            add_finding(
                ERR_UNMANIFESTED,
                "error",
                rel_norm,
                f"normative file missing from layered MANIFEST.sha256 + MANIFEST.delta.sha256: {rel_norm}",
                REQUIREMENT_ID,
                f"append {observed_hex}  {rel_norm} to MANIFEST.delta.sha256",
            )
        elif recorded_hex != observed_hex:
            drift_rec = {
                "path": rel_norm,
                "expectedSha256": f"sha256:{recorded_hex}",
                "observedSha256": f"sha256:{observed_hex}",
                "layer": "delta" if rel_norm in delta_rows else "base",
                "remediation": f"refresh MANIFEST.delta.sha256 row for {rel_norm} after verifying clean ownership",
            }
            layered_digest_drifts.append(drift_rec)
            if integrity_mode == "strict":
                add_finding(
                    ERR_INTEGRITY_DRIFT,
                    "error",
                    rel_norm,
                    f"layered manifest digest mismatch for normative file {rel_norm}: expected {recorded_hex}, observed {observed_hex}",
                    REQUIREMENT_ID,
                    drift_rec["remediation"],
                )
            else:
                emit_event(
                    "recorded_manifest_drift",
                    rel_norm,
                    "recorded_drift",
                    f"expected={recorded_hex} observed={observed_hex}",
                    ERR_INTEGRITY_DRIFT,
                )

    # 8. Post-scan immutability verification of authoritative inputs
    input_mutations: list[str] = []
    for rel_checked, expected_d in sorted(pre_digests.items()):
        p_check = repo_root / rel_checked
        if not p_check.is_file() or sha256_bytes(p_check.read_bytes()) != expected_d:
            input_mutations.append(rel_checked)
            add_finding(
                ERR_INPUT_MUTATED,
                "error",
                rel_checked,
                f"authoritative input mutated during read-only validation: {rel_checked}",
                REQUIREMENT_ID,
                "re-run against a clean immutable snapshot",
            )

    findings.sort(key=lambda f: (f["code"], f["path"], f["message"]))
    error_count = sum(1 for f in findings if f["severity"] == "error")
    status = "pass" if error_count == 0 else "fail"

    coverage_graph = {
        "schemaVersion": "fss.reg_repository_manifest_001.coverage_graph.v1",
        "requirementId": REQUIREMENT_ID,
        "beadId": BEAD_ID,
        "manifestPath": manifest_rel,
        "manifestDigest": manifest_digest,
        "manifestSchema": schema_val,
        "normativeNodes": sorted(normative_nodes, key=lambda n: n["path"]),
        "mirrorEdges": mirror_edges,
        "deepDiveEdges": deep_dive_edges,
        "baselineEvolution": {
            "baselineDate": "2026-08-31",
            "baselineNormativeCount": len(BASELINE_NORMATIVE_74),
            "activeNormativeCount": len(seen_normative),
            "addedSinceBaseline": added_since_baseline,
            "removedSinceBaseline": removed_since_baseline,
            "tombstoned": sorted(tombstoned_normative),
        },
    }
    corpus_index = {
        "schemaVersion": "fss.reg_repository_manifest_001.corpus_index.v1",
        "requirementId": REQUIREMENT_ID,
        "corpusSource": effective_source,
        "baselineCorpus101Count": len(BASELINE_CORPUS_101),
        "baselineCorpus101Missing": sorted(baseline_101_missing),
        "activeMarkdownCount": len(corpus_rows),
        "authorityClassCounts": dict(sorted(authority_counts.items())),
        "files": corpus_rows,
    }
    negative_evidence = {
        "layeredManifestIntegrityMode": integrity_mode,
        "layeredManifestDigestDrifts": layered_digest_drifts,
        "secretRedactionsApplied": secret_redactions,
        "inputMutationsObserved": input_mutations,
        "nonAuthoritativeDocumentsNeverUpgradeReadiness": True,
    }
    summary = {
        "schemaVersion": VALIDATOR_SCHEMA,
        "requirementId": REQUIREMENT_ID,
        "beadId": BEAD_ID,
        "status": status,
        "integrityMode": integrity_mode,
        "corpusSource": effective_source,
        "seed": seed,
        "manifestDigest": manifest_digest,
        "normativeCount": len(seen_normative),
        "baselineNormativeCount": len(BASELINE_NORMATIVE_74),
        "addedSinceBaseline": added_since_baseline,
        "mirrorPairsChecked": len(CANONICAL_MIRROR_PAIRS),
        "mirrorPairsIdentical": sum(1 for m in mirror_edges if m.get("identical")),
        "deepDiveLinksChecked": len(deep_dive_edges),
        "adrFilesChecked": adr_checked,
        "markdownCorpusCount": len(corpus_rows),
        "baselineCorpus101Present": len(BASELINE_CORPUS_101) - len(baseline_101_missing),
        "errorCount": error_count,
        "recordedDriftCount": len(layered_digest_drifts),
        "coverageGraphDigest": sha256_bytes(canonical_json(coverage_graph).encode("utf-8")),
        "corpusIndexDigest": sha256_bytes(canonical_json(corpus_index).encode("utf-8")),
        "findingsDigest": sha256_bytes(canonical_json(findings).encode("utf-8")),
        "operationCostVector": {
            "filesHashed": files_hashed,
            "bytesRead": bytes_read,
            "eventsEmitted": len(events),
            "boundedLimitNormative": MAX_NORMATIVE_ENTRIES,
            "boundedLimitCorpus": MAX_CORPUS_FILES,
        },
        "obligationCleanup": {
            "authoritativeInputsUnchanged": len(input_mutations) == 0,
            "orphanedTempFiles": 0,
            "terminalState": "completed_clean",
        },
        "negativeEvidence": negative_evidence,
        "reproductionCommand": (
            f"python3 scripts/repository_manifest_validator.py validate "
            f"--integrity-mode {integrity_mode} --corpus-source {corpus_source} --seed {seed}"
        ),
    }

    return {
        "summary": summary,
        "coverage_graph": coverage_graph,
        "corpus_index": corpus_index,
        "findings": findings,
        "events": events,
    }


def write_proof_bundle(result: dict[str, Any], bundle_dir: Path) -> dict[str, Any]:
    """Persist proof bundle root-last using qualification_receipt.atomic_write_bytes."""
    bundle_dir = bundle_dir.resolve()
    bundle_dir.mkdir(parents=True, exist_ok=True)

    artifact_payloads: dict[str, bytes] = {
        "coverage_graph.json": (json.dumps(result["coverage_graph"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "corpus_index.json": (json.dumps(result["corpus_index"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "findings.json": (json.dumps(result["findings"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "events.jsonl": "".join(canonical_json(ev) + "\n" for ev in result["events"]).encode("utf-8"),
        "summary.json": (json.dumps(result["summary"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    artifact_digests: dict[str, str] = {}
    for rel_name, payload in sorted(artifact_payloads.items()):
        qualification_receipt.atomic_write_bytes(bundle_dir / rel_name, payload)
        artifact_digests[rel_name] = sha256_bytes(payload)

    bundle_root_hasher = hashlib.sha256()
    for rel_name in sorted(artifact_digests):
        bundle_root_hasher.update(rel_name.encode("utf-8"))
        bundle_root_hasher.update(b"\0")
        bundle_root_hasher.update(artifact_digests[rel_name].encode("utf-8"))
        bundle_root_hasher.update(b"\n")
    bundle_digest = "sha256:" + bundle_root_hasher.hexdigest()

    receipt = {
        "schemaVersion": RECEIPT_SCHEMA,
        "requirementId": REQUIREMENT_ID,
        "beadId": BEAD_ID,
        "status": result["summary"]["status"],
        "integrityMode": result["summary"]["integrityMode"],
        "manifestDigest": result["summary"]["manifestDigest"],
        "publicationOrder": "root_last",
        "artifacts": artifact_digests,
        "bundleDigest": bundle_digest,
        "reproductionCommand": result["summary"]["reproductionCommand"],
    }
    qualification_receipt.atomic_write_bytes(
        bundle_dir / "receipt.json",
        (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return receipt


def verify_bundle(bundle_dir: Path) -> tuple[bool, list[str]]:
    """Standalone offline proof-bundle verifier with strict path containment."""
    errors: list[str] = []
    bundle_dir = bundle_dir.resolve()
    receipt_path = qualification_receipt.safe_bundle_path(bundle_dir, "receipt.json")
    if receipt_path is None or not receipt_path.is_file():
        return False, ["missing or unsafe receipt.json"]

    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, [f"corrupt receipt.json: {exc}"]

    if not isinstance(receipt, dict) or receipt.get("schemaVersion") != RECEIPT_SCHEMA:
        errors.append(f"unexpected receipt schemaVersion: {receipt.get('schemaVersion')!r}")
    if receipt.get("publicationOrder") != "root_last":
        errors.append("receipt missing publicationOrder=root_last")

    artifacts = receipt.get("artifacts")
    required_files = {"coverage_graph.json", "corpus_index.json", "findings.json", "events.jsonl", "summary.json"}
    if not isinstance(artifacts, dict):
        return False, errors + ["receipt artifacts must be an object"]

    missing_required = sorted(required_files - set(artifacts.keys()))
    if missing_required:
        errors.append(f"missing required artifacts in receipt: {', '.join(missing_required)}")

    recomputed = hashlib.sha256()
    for rel_name in sorted(artifacts.keys()):
        expected_digest = artifacts[rel_name]
        safe_path = qualification_receipt.safe_bundle_path(bundle_dir, rel_name)
        if safe_path is None:
            errors.append(f"unsafe or escaping artifact path: {rel_name!r}")
            continue
        if not safe_path.is_file():
            errors.append(f"declared artifact missing: {rel_name}")
            continue
        raw = safe_path.read_bytes()
        observed = sha256_bytes(raw)
        if observed != expected_digest:
            errors.append(f"artifact digest mismatch for {rel_name}: expected {expected_digest}, observed {observed}")
        text_raw = raw.decode("utf-8", errors="replace")
        if rel_name == "events.jsonl":
            for idx, line in enumerate(text_raw.splitlines(), 1):
                if not line.strip():
                    continue
                _, leaked = sanitize_text(line)
                if leaked:
                    errors.append(f"secret pattern detected in events.jsonl line {idx}")
                try:
                    ev = json.loads(line)
                    if not isinstance(ev, dict) or ev.get("schemaVersion") != EVENT_LOG_SCHEMA:
                        errors.append(f"invalid event schema at events.jsonl line {idx}")
                except json.JSONDecodeError:
                    errors.append(f"corrupt JSON at events.jsonl line {idx}")
        else:
            _, leaked_art = sanitize_text(text_raw)
            if leaked_art:
                errors.append(f"secret pattern detected in artifact {rel_name}")
        recomputed.update(rel_name.encode("utf-8"))
        recomputed.update(b"\0")
        recomputed.update(observed.encode("utf-8"))
        recomputed.update(b"\n")

    expected_bundle_digest = receipt.get("bundleDigest")
    observed_bundle_digest = "sha256:" + recomputed.hexdigest()
    if expected_bundle_digest != observed_bundle_digest:
        errors.append(f"bundleDigest mismatch: expected {expected_bundle_digest}, observed {observed_bundle_digest}")

    summary_path = qualification_receipt.safe_bundle_path(bundle_dir, "summary.json")
    if summary_path is not None and summary_path.is_file():
        try:
            summary_doc = json.loads(summary_path.read_text(encoding="utf-8"))
            if summary_doc.get("status") != receipt.get("status"):
                errors.append(f"receipt/summary status mismatch: {receipt.get('status')} vs {summary_doc.get('status')}")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"corrupt summary.json: {exc}")

    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="REG-REPOSITORY-MANIFEST-001 deterministic validator & proof bundle verifier"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate repository_manifest.json and Markdown corpus ownership")
    p_val.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_val.add_argument("--manifest", default="architecture/repository_manifest.json")
    p_val.add_argument(
        "--integrity-mode",
        choices=("strict", "presence-with-drift-report"),
        default="strict",
    )
    p_val.add_argument("--corpus-source", choices=("auto", "git", "walk"), default="auto")
    p_val.add_argument("--seed", type=int, default=20260831)
    p_val.add_argument("--skip-baseline-101", action="store_true")
    p_val.add_argument("--bundle-dir", type=Path, default=None)
    p_val.add_argument("--format", choices=("json", "text"), default="json")

    p_ver = sub.add_parser("verify-bundle", help="Standalone offline verification of a retained proof bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    p_ver.add_argument("--format", choices=("json", "text"), default="json")

    args = parser.parse_args(argv)

    if args.cmd == "validate":
        res = validate_repository_manifest(
            args.repo_root,
            manifest_rel=args.manifest,
            integrity_mode=args.integrity_mode,
            corpus_source=args.corpus_source,
            seed=args.seed,
            check_baseline_101=not args.skip_baseline_101,
        )
        receipt = None
        if args.bundle_dir is not None:
            receipt = write_proof_bundle(res, args.bundle_dir)
        out = {"summary": res["summary"], "findings": res["findings"], "receipt": receipt}
        if args.format == "json":
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            s = res["summary"]
            print(
                f"REG-REPOSITORY-MANIFEST-001 status={s['status']} normative={s['normativeCount']} "
                f"mirrors={s['mirrorPairsIdentical']}/{s['mirrorPairsChecked']} "
                f"md_corpus={s['markdownCorpusCount']} errors={s['errorCount']} "
                f"recorded_drifts={s['recordedDriftCount']}"
            )
            for f in res["findings"]:
                print(f"  [{f['severity']}] {f['code']} {f['path']}: {f['message']}")
        return 0 if res["summary"]["status"] == "pass" else 1

    ok, errs = verify_bundle(args.bundle_dir)
    payload = {"status": "pass" if ok else "fail", "bundleDir": str(args.bundle_dir), "errors": errs}
    if args.format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"verify-bundle status={payload['status']} errors={len(errs)}")
        for err in errs:
            print(f"  - {err}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
