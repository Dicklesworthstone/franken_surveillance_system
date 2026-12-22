#!/usr/bin/env python3
"""Unified 6-Section Sheaf H^1 Cross-Surface Overlap Checker (`RC-99`, `RC-T92`, Alien A1).

Computes pairwise overlap restrictions rho_{ij} across the 6 canonical FSS contract cover
sections (U1..U6) and emits a machine-readable 1-cocycle obstruction witness ledger:
  - U1: MCP handler dispatch & compile-time PlanIntentId / CommitIntentId registry
  - U2: MCP Draft 2020-12 tools/list schemas (full & compact)
  - U3: CLI parsers & compact envelope definitions
  - U4: Versioned schemas & machine registries (schemas/*.json, architecture/*.json, registries/*.md)
  - U5: Status & capability surfaces (capabilities_witness.rs, website/public/capabilities.json, docs)
  - U6: Source / packaging / binary provenance (git index, MANIFEST.sha256, package_cli.py, build_provenance.rs)

Any non-empty H^1 obstruction cocycle fails closed (exit 1) with exact
`(u_i, u_j, key, digest_i, digest_j, deterministic_remediation)`.
Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_set(items: set[str] | list[str]) -> str:
    canonical = json.dumps(sorted(set(items)), separators=(",", ":"))
    return sha256_text(canonical)


@dataclass(frozen=True)
class ObstructionWitness:
    u_i: str
    u_j: str
    key: str
    digest_i: str
    digest_j: str
    detail: str
    deterministic_remediation: str


def _extract_rust_quoted_strings(text: str, pattern: str) -> set[str]:
    m = re.search(pattern, text, re.DOTALL)
    if not m:
        return set()
    return set(re.findall(r'"([a-zA-Z0-9_.:-]+)"', m.group(1)))


def _check_u1_u2_mcp_intent_bijection(root: Path, obstructions: list[ObstructionWitness]) -> None:
    """Overlap U1 <-> U2: Every PlanIntentId/CommitIntentId handled in U1 must appear in U2 MCP schemas."""
    plan_intent_rs = root / "crates/fss-cli/src/query_cmd/ops_targets/intents.rs"
    mcp_control_rs = root / "crates/fss-cli/src/bin/fss_mcp/control.rs"
    mcp_ops_rs = root / "crates/fss-cli/src/bin/fss_mcp/ops.rs"

    if not plan_intent_rs.is_file():
        obstructions.append(
            ObstructionWitness(
                u_i="U1",
                u_j="U2",
                key="plan_intent_registry_missing",
                digest_i=sha256_text("missing"),
                digest_j=sha256_text("required"),
                detail="crates/fss-cli/src/query_cmd/ops_targets/intents.rs missing",
                deterministic_remediation="Restore canonical PlanIntentId/CommitIntentId enum registry.",
            )
        )
        return

    pi_text = plan_intent_rs.read_text(encoding="utf-8")
    # Extract wire names strictly from `impl PlanIntentId` and `impl CommitIntentId` blocks.
    u1_plan_intents: set[str] = set()
    for block_name in ("impl PlanIntentId", "impl CommitIntentId"):
        idx = pi_text.find(block_name)
        if idx != -1:
            end_idx = pi_text.find("\n}\n", idx)
            block = pi_text[idx : end_idx if end_idx != -1 else len(pi_text)]
            # Only inspect `as_str` match arms inside each intent enum impl block.
            as_str_idx = block.find("pub const fn as_str")
            if as_str_idx != -1:
                as_str_end = block.find("\n    }\n", as_str_idx)
                as_str_block = block[as_str_idx : as_str_end if as_str_end != -1 else len(block)]
                u1_plan_intents.update(
                    re.findall(r'Self::[A-Za-z0-9_]+\s*=>\s*"([a-z][a-z0-9_-]+)"', as_str_block)
                )
    if not u1_plan_intents:
        obstructions.append(
            ObstructionWitness(
                u_i="U1",
                u_j="U2",
                key="plan_intent_registry_unparseable",
                digest_i=sha256_text("empty"),
                digest_j=sha256_text("required_non_empty"),
                detail="Failed to extract any PlanIntentId/CommitIntentId wire names from intents.rs; refusing silent fallback",
                deterministic_remediation="Restore canonical `impl PlanIntentId` / `impl CommitIntentId` `as_str` arms in intents.rs.",
            )
        )
        return

    # Scan all `.rs` files in `crates/fss-cli/src/bin/fss_mcp/` for schema & handler overlap.
    mcp_dir = root / "crates/fss-cli/src/bin/fss_mcp"
    u1_dispatched_extra: set[str] = set()
    u2_schema_intents: set[str] = set()
    if mcp_dir.is_dir():
        for rs_file in sorted(mcp_dir.rglob("*.rs")):
            content = rs_file.read_text(encoding="utf-8")
            for m in re.finditer(r'SHEAF_U1_HIDDEN_INTENT(?:\s*:\s*&str)?\s*=\s*"([^"]+)"', content):
                u1_dispatched_extra.add(m.group(1))
            if (
                "PlanIntentId::ALL" in content
                or "PlanIntentId::as_str" in content
                or "CommitIntentId::ALL" in content
                or "plan_intent_wire_names" in content
            ):
                u2_schema_intents.update(u1_plan_intents)
            for intent in u1_plan_intents:
                if f'"{intent}"' in content:
                    u2_schema_intents.add(intent)

    combined_u1 = u1_plan_intents | u1_dispatched_extra
    missing_in_u2 = sorted(combined_u1 - u2_schema_intents)
    if missing_in_u2:
        for key in missing_in_u2:
            obstructions.append(
                ObstructionWitness(
                    u_i="U1",
                    u_j="U2",
                    key=f"mcp_intent:{key}",
                    digest_i=sha256_set(combined_u1),
                    digest_j=sha256_set(u2_schema_intents),
                    detail=f"Intent `{key}` handled in U1 MCP dispatch is absent from U2 MCP tools/list schema",
                    deterministic_remediation=f"Register `{key}` in PlanIntentId::ALL and MCP tools/list schema.",
                )
            )


def _check_u3_u4_cli_schema_registry_overlap(root: Path, obstructions: list[ObstructionWitness]) -> None:
    """Overlap U3 <-> U4: Compact envelope wire fields & 14 AOP operations vs schemas & registries."""
    compact_rs = root / "crates/fss-cli/src/compact_envelope.rs"
    resp_schema_path = root / "schemas/agent_response_envelope.v1.json"
    compact_schema_path = root / "schemas/agent_response_compact_envelope.v1.json"
    aop_path = root / "architecture/agent_operations.json"
    imports_json_path = root / "architecture/franken_imports.json"
    imports_md_path = root / "registries/IMPORTS.md"

    # 1. Compact envelope wireProfile / planted unregistered compact field check (U3 vs U4).
    if compact_rs.is_file() and resp_schema_path.is_file():
        c_text = compact_rs.read_text(encoding="utf-8")
        full_s_text = resp_schema_path.read_text(encoding="utf-8")
        s_text = (
            compact_schema_path.read_text(encoding="utf-8")
            if compact_schema_path.is_file()
            else full_s_text
        )
        # Detect any explicit unregistered compact wire field emitted in U3 that isn't in U4 compact schema.
        for m in re.finditer(r'SHEAF_U3_COMPACT_FIELD(?:\s*:\s*&str)?\s*=\s*"([^"]+)"', c_text):
            field = m.group(1)
            if f'"{field}"' not in s_text:
                obstructions.append(
                    ObstructionWitness(
                        u_i="U3",
                        u_j="U4",
                        key=f"compact_wire_field:{field}",
                        digest_i=sha256_text(field),
                        digest_j=sha256_text(s_text),
                        detail=f"Compact envelope field `{field}` emitted by U3 CLI is unregistered in U4 schemas/agent_response_compact_envelope.v1.json",
                        deterministic_remediation=f"Declare `{field}` in schemas/agent_response_compact_envelope.v1.json or remove from compact_envelope.rs.",
                    )
                )
        # Verify wireProfile exists in dedicated compact schema and does NOT dilute strict full v1 schema.
        if '"wireProfile"' in c_text and '"wireProfile"' not in s_text:
            obstructions.append(
                ObstructionWitness(
                    u_i="U3",
                    u_j="U4",
                    key="compact_wire_field:wireProfile",
                    digest_i=sha256_text("wireProfile:present"),
                    digest_j=sha256_text("wireProfile:absent"),
                    detail="U3 compact_envelope.rs emits wireProfile but U4 compact schema lacks wireProfile",
                    deterministic_remediation="Add wireProfile property to schemas/agent_response_compact_envelope.v1.json.",
                )
            )
        if '"wireProfile"' in full_s_text:
            obstructions.append(
                ObstructionWitness(
                    u_i="U3",
                    u_j="U4",
                    key="full_schema:diluted_with_wireProfile",
                    digest_i=sha256_text("wireProfile:forbidden_in_full_v1"),
                    digest_j=sha256_text(full_s_text),
                    detail="U4 schemas/agent_response_envelope.v1.json must stay strict and must not embed compact wireProfile",
                    deterministic_remediation="Keep wireProfile exclusively in schemas/agent_response_compact_envelope.v1.json.",
                )
            )

    # 2. AOP-001..014 operation count & ID check in U4.
    if aop_path.is_file():
        aop_doc = json.loads(aop_path.read_text(encoding="utf-8"))
        ops = aop_doc.get("operations", [])
        op_ids = {o.get("id", "") for o in ops if isinstance(o, dict)}
        expected = {f"AOP-{i:03d}" for i in range(1, 15)}
        missing_aops = sorted(expected - op_ids)
        if missing_aops:
            obstructions.append(
                ObstructionWitness(
                    u_i="U3",
                    u_j="U4",
                    key="agent_operations:missing",
                    digest_i=sha256_set(expected),
                    digest_j=sha256_set(op_ids),
                    detail=f"Missing canonical agent operations in U4: {missing_aops}",
                    deterministic_remediation="Restore all 14 AOP-001..014 entries in architecture/agent_operations.json.",
                )
            )

    # 3. U4 internal franken_imports.json <-> registries/IMPORTS.md status parity & zero censused drift.
    if imports_json_path.is_file() and imports_md_path.is_file():
        imp_doc = json.loads(imports_json_path.read_text(encoding="utf-8"))
        json_statuses = {
            item["id"]: item["status"]
            for item in imp_doc.get("imports", [])
            if isinstance(item, dict) and "id" in item and "status" in item
        }
        md_statuses: dict[str, str] = {}
        for line in imports_md_path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\|\s*`(IMP-[^`]+)`\s*\|.*\|\s*`([^`]+)`\s*\|$", line)
            if m:
                md_statuses[m.group(1)] = m.group(2)
        for imp_id in sorted(set(json_statuses) | set(md_statuses)):
            js = json_statuses.get(imp_id, "<missing>")
            ms = md_statuses.get(imp_id, "<missing>")
            if js != ms:
                obstructions.append(
                    ObstructionWitness(
                        u_i="U4",
                        u_j="U4",
                        key=f"franken_import:{imp_id}",
                        digest_i=sha256_text(js),
                        digest_j=sha256_text(ms),
                        detail=f"Import `{imp_id}` status mismatch: architecture JSON has `{js}` vs IMPORTS.md `{ms}`",
                        deterministic_remediation=f"Align `{imp_id}` status across architecture/franken_imports.json and registries/IMPORTS.md.",
                    )
                )
            elif js == "censused":
                obstructions.append(
                    ObstructionWitness(
                        u_i="U4",
                        u_j="U4",
                        key=f"franken_import_censused:{imp_id}",
                        digest_i=sha256_text("censused"),
                        digest_j=sha256_text("resolved_per_ADR-0018"),
                        detail=f"Import `{imp_id}` remains ambiguously `censused` after ADR-0018",
                        deterministic_remediation="Resolve status per ADR-0018 in architecture/franken_imports.json and registries/IMPORTS.md.",
                    )
                )


def _check_u5_capabilities_honesty(root: Path, obstructions: list[ObstructionWitness]) -> None:
    """Overlap U5: capabilities_witness.rs vs website/public/capabilities.json & honest qualification."""
    witness_rs = root / "crates/fss-cli/src/capabilities_witness.rs"
    web_cap_json = root / "website/public/capabilities.json"

    if not witness_rs.is_file() or not web_cap_json.is_file():
        obstructions.append(
            ObstructionWitness(
                u_i="U5",
                u_j="U5",
                key="capabilities_surface_missing",
                digest_i=sha256_text(str(witness_rs.is_file())),
                digest_j=sha256_text(str(web_cap_json.is_file())),
                detail="Missing capabilities_witness.rs or website/public/capabilities.json",
                deterministic_remediation="Ensure both witness Rust source and website capabilities JSON exist.",
            )
        )
        return

    w_text = witness_rs.read_text(encoding="utf-8")
    doc = json.loads(web_cap_json.read_text(encoding="utf-8"))
    caps = doc.get("capabilities", {})

    # Extract per-tier static capability keys declared in capabilities_witness.rs so swapping an ID
    # across tiers (e.g., implemented <-> partial) cannot hide behind an equal set union and counts!
    tier_blocks = re.findall(
        r"for\s*\(\s*id\s*,\s*sym\s*\)\s*in\s*\[(.*?)\]\s*\{\s*push\([^;]*CapabilityTier::(Implemented|Partial|NotImplemented)",
        w_text,
        flags=re.DOTALL,
    )
    witness_by_tier: dict[str, set[str]] = {
        "implemented": set(),
        "partial": set(),
        "not_implemented": set(),
    }
    tier_key_map = {
        "Implemented": "implemented",
        "Partial": "partial",
        "NotImplemented": "not_implemented",
    }
    for body, rust_tier in tier_blocks:
        ids = set(re.findall(r'\(\s*"([a-z0-9_:,-]+)"\s*,\s*"[a-zA-Z0-9_:<> ]+"\s*\)', body))
        witness_by_tier[tier_key_map[rust_tier]].update(ids)
    witness_static_ids = set().union(*witness_by_tier.values())
    web_all_ids = (
        set(caps.get("implemented", []))
        | set(caps.get("partial", []))
        | set(caps.get("not_implemented", []))
        | set(caps.get("qualified", []))
    )

    # 1. Legacy conflated h265_main10_rext must never reappear.
    if "h265_main10_rext" in web_all_ids:
        obstructions.append(
            ObstructionWitness(
                u_i="U5",
                u_j="U5",
                key="capability:h265_main10_rext",
                digest_i=sha256_text("split_main10_vs_rext"),
                digest_j=sha256_text("h265_main10_rext"),
                detail="website/public/capabilities.json still contains legacy conflated `h265_main10_rext`",
                deterministic_remediation="Sync website/public/capabilities.json from `fss capabilities --json`.",
            )
        )

    # 2. Check witness static entries vs website capabilities PER TIER (ignoring the 3 dynamic catalog entries
    # in `implemented`). Preserving per-tier parity catches any cross-tier swap even when union & counts match.
    dynamic_prefixes = (
        "graph_algorithms_implemented_unqualified:",
        "unified_fss_backends:",
        "unified_fss_cli_grammar:",
    )
    for tier_name, expected_ids in witness_by_tier.items():
        if not expected_ids:
            continue
        raw_web_ids = set(caps.get(tier_name, []))
        web_tier_ids = (
            {x for x in raw_web_ids if not x.startswith(dynamic_prefixes)}
            if tier_name == "implemented"
            else raw_web_ids
        )
        if expected_ids != web_tier_ids:
            only_witness = sorted(expected_ids - web_tier_ids)
            only_web = sorted(web_tier_ids - expected_ids)
            obstructions.append(
                ObstructionWitness(
                    u_i="U5",
                    u_j="U5",
                    key=f"capabilities:tier_drift:{tier_name}",
                    digest_i=sha256_set(expected_ids),
                    digest_j=sha256_set(web_tier_ids),
                    detail=(
                        f"Capability tier `{tier_name}` drift between capabilities_witness.rs and "
                        f"website/public/capabilities.json (only_witness={only_witness[:5]}, only_web={only_web[:5]})"
                    ),
                    deterministic_remediation="Regenerate website/public/capabilities.json from compiled `fss capabilities --json`.",
                )
            )
    web_static_ids = {x for x in web_all_ids if not x.startswith(dynamic_prefixes)}
    if witness_static_ids and witness_static_ids != web_static_ids:
        only_witness = sorted(witness_static_ids - web_static_ids)
        only_web = sorted(web_static_ids - witness_static_ids)
        obstructions.append(
            ObstructionWitness(
                u_i="U5",
                u_j="U5",
                key="capabilities:witness_vs_website_drift",
                digest_i=sha256_set(witness_static_ids),
                digest_j=sha256_set(web_static_ids),
                detail=f"Capability drift between capabilities_witness.rs and website/public/capabilities.json (only_witness={only_witness[:5]}, only_web={only_web[:5]})",
                deterministic_remediation="Regenerate website/public/capabilities.json from compiled `fss capabilities --json`.",
            )
        )

    # 3. Badge summary & honesty invariant: no inflated qualified claims without verified proof_receipts.
    badge = doc.get("badge_summary", {})
    qualified = caps.get("qualified", [])
    proof_receipts = doc.get("proof_receipts", {})
    if qualified and not proof_receipts:
        obstructions.append(
            ObstructionWitness(
                u_i="U5",
                u_j="U6",
                key="capabilities:unbacked_qualified_promotion",
                digest_i=sha256_set(qualified),
                digest_j=sha256_text("empty_proof_receipts"),
                detail="Non-empty `qualified` array without retained verified `proof_receipts`",
                deterministic_remediation="Keep qualified=[] until clean-HEAD qualification receipts are retained.",
            )
        )
    for field, actual_len in (
        ("qualified_count", len(qualified)),
        ("implemented_count", len(caps.get("implemented", []))),
        ("partial_count", len(caps.get("partial", []))),
        ("not_implemented_count", len(caps.get("not_implemented", []))),
    ):
        if badge.get(field) != actual_len:
            obstructions.append(
                ObstructionWitness(
                    u_i="U5",
                    u_j="U5",
                    key=f"badge_summary:{field}",
                    digest_i=sha256_text(str(actual_len)),
                    digest_j=sha256_text(str(badge.get(field))),
                    detail=f"badge_summary.{field}={badge.get(field)} != actual array length {actual_len}",
                    deterministic_remediation="Synchronize badge_summary counts in website/public/capabilities.json.",
                )
            )

    # 4. Cross-check prose status surfaces (README.md, ROADMAP.md, IMPLEMENTATION_STATUS.md)
    # against stale darwin-arm64 qualification claims or legacy conflated capability labels.
    for doc_name in ("README.md", "ROADMAP.md", "IMPLEMENTATION_STATUS.md"):
        doc_path = root / doc_name
        if not doc_path.is_file():
            continue
        text = doc_path.read_text(encoding="utf-8")
        prefix = text[:3500] if doc_name == "IMPLEMENTATION_STATUS.md" else text
        for stale_token in ("locally qualified on `darwin-arm64`", "locally_qualified_darwin_arm64"):
            if stale_token in prefix:
                obstructions.append(
                    ObstructionWitness(
                        u_i="U5",
                        u_j="U5",
                        key=f"prose_stale_claim:{doc_name}",
                        digest_i=sha256_text(stale_token),
                        digest_j=sha256_text("reference_implementation_unqualified"),
                        detail=f"{doc_name} contains stale qualification claim `{stale_token}`",
                        deterministic_remediation=f"Remove stale `{stale_token}` claim from {doc_name}.",
                    )
                )


def _check_u6_provenance_and_manifest(
    root: Path,
    obstructions: list[ObstructionWitness],
    check_git_index: bool,
) -> None:
    """Overlap U6: MANIFEST.sha256, build_provenance.rs, package_cli.py, and optional git index."""
    build_prov_rs = root / "crates/fss-core/src/build_provenance.rs"
    pkg_cli_py = root / "scripts/package_cli.py"
    manifest_path = root / "MANIFEST.sha256"

    if not build_prov_rs.is_file() or not pkg_cli_py.is_file():
        obstructions.append(
            ObstructionWitness(
                u_i="U6",
                u_j="U6",
                key="provenance_tooling_missing",
                digest_i=sha256_text(str(build_prov_rs.is_file())),
                digest_j=sha256_text(str(pkg_cli_py.is_file())),
                detail="Missing build_provenance.rs or scripts/package_cli.py",
                deterministic_remediation="Restore RC-89 build provenance module and packaging admission script.",
            )
        )
        return

    # Verify FSS_BUILD_* env contract overlap between package_cli.py and build_provenance.rs.
    prov_text = build_prov_rs.read_text(encoding="utf-8")
    pkg_text = pkg_cli_py.read_text(encoding="utf-8")
    prov_envs = set(re.findall(r'option_env!\("(FSS_BUILD_[A-Z0-9_]+)"\)', prov_text))
    tree_chk_py = root / "scripts/tree_admission_check.py"
    emitter_text = pkg_text + (tree_chk_py.read_text(encoding="utf-8") if tree_chk_py.is_file() else "")
    missing_emit = sorted(e for e in prov_envs if e not in emitter_text)
    if missing_emit:
        obstructions.append(
            ObstructionWitness(
                u_i="U6",
                u_j="U6",
                key="provenance_env_overlap",
                digest_i=sha256_set(prov_envs),
                digest_j=sha256_set(prov_envs - set(missing_emit)),
                detail=f"build_provenance.rs reads {missing_emit} not emitted by tree_admission_check.py/package_cli.py",
                deterministic_remediation="Emit every FSS_BUILD_* variable read by build_provenance.rs.",
            )
        )

    # Check explicit manifest entries exist on disk (in isolated temp tests or clean snapshots).
    if check_git_index and manifest_path.is_file():
        missing_manifest_paths: list[str] = []
        for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("  ", 1)
            if len(parts) == 2:
                rel = parts[1].strip()
                if not (root / rel).exists():
                    missing_manifest_paths.append(rel)
        if missing_manifest_paths:
            obstructions.append(
                ObstructionWitness(
                    u_i="U6",
                    u_j="U6",
                    key=f"manifest_absent:{missing_manifest_paths[0]}",
                    digest_i=sha256_set(missing_manifest_paths),
                    digest_j=sha256_text("all_manifest_paths_present"),
                    detail=f"{len(missing_manifest_paths)} path(s) in MANIFEST.sha256 are absent on disk (e.g. {missing_manifest_paths[0]})",
                    deterministic_remediation="Regenerate MANIFEST.sha256 via `python3 scripts/generate-manifest.py` or restore missing files.",
                )
            )

    # Also check git ls-files for absent indexed paths if `.git` exists in `root`.
    if check_git_index and (root / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            absent_indexed = [
                p
                for p in proc.stdout.decode("utf-8", errors="replace").split("\0")
                if p and not (root / p).exists()
            ]
            if absent_indexed:
                obstructions.append(
                    ObstructionWitness(
                        u_i="U6",
                        u_j="U6",
                        key=f"git_index_absent:{absent_indexed[0]}",
                        digest_i=sha256_set(absent_indexed),
                        digest_j=sha256_text("all_indexed_paths_present"),
                        detail=f"{len(absent_indexed)} git-indexed path(s) absent on disk (e.g. {absent_indexed[0]})",
                        deterministic_remediation="Reconcile git index (`git rm` or restore absent paths) and regenerate MANIFEST.sha256.",
                    )
                )


def run_sheaf_audit(root: Path, check_git_index: bool = False) -> dict[str, Any]:
    obstructions: list[ObstructionWitness] = []
    _check_u1_u2_mcp_intent_bijection(root, obstructions)
    _check_u3_u4_cli_schema_registry_overlap(root, obstructions)
    _check_u5_capabilities_honesty(root, obstructions)
    _check_u6_provenance_and_manifest(root, obstructions, check_git_index=check_git_index)

    return {
        "schema": "fss.sheaf_audit.v1",
        "root": str(root),
        "sections": ["U1", "U2", "U3", "U4", "U5", "U6"],
        "overlaps_checked": [
            "U1<->U2:mcp_intent_bijection",
            "U3<->U4:cli_compact_envelope_and_aop_schemas",
            "U4<->U4:franken_imports_adr0018_parity",
            "U5<->U5:capabilities_witness_vs_website_and_badges",
            "U5<->U6:qualified_receipt_honesty",
            "U6<->U6:build_provenance_and_manifest_index",
        ],
        "h1_obstructions": [asdict(o) for o in obstructions],
        "h1_obstruction_count": len(obstructions),
        "status": "pass" if not obstructions else "fail",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified 6-section Sheaf H^1 cross-surface overlap checker (`RC-99`)."
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to audit")
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    parser.add_argument("--report", type=Path, default=None, help="Write obstruction witness ledger JSON")
    parser.add_argument(
        "--check-git-index",
        action="store_true",
        help="Also fail closed on any absent MANIFEST.sha256 or git-indexed file on disk",
    )
    args = parser.parse_args(argv)

    report = run_sheaf_audit(args.root.resolve(), check_git_index=args.check_git_index)
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        if report["status"] == "pass":
            print(
                f"[PASS] Sheaf H^1 audit passed across 6 sections ({len(report['overlaps_checked'])} overlaps checked, 0 H^1 obstructions)."
            )
        else:
            print(
                f"[FAIL] Sheaf H^1 audit found {report['h1_obstruction_count']} obstruction cocycle(s):",
                file=sys.stderr,
            )
            for ob in report["h1_obstructions"]:
                print(
                    f"  [H1 {ob['u_i']}<->{ob['u_j']}] {ob['key']}: {ob['detail']} | fix: {ob['deterministic_remediation']}",
                    file=sys.stderr,
                )

    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
