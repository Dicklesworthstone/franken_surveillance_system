#!/usr/bin/env python3
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import agent_abstraction_checker
import capability_registry_checker
import dependency_audit
import dependency_authority
import dependency_constitution_checker
import dependency_registry_checker
import device_adapter_checker
import frozen_registry_checker
import knowledge_state_checker
import media_hydration_profile_checker
import no_zero_cargo_theater_checker
import provenance_registry_checker
import robot_docs_checker
import schema_validate
import slo_validate


MANIFEST_FILES = {Path("MANIFEST.sha256"), Path("MANIFEST.delta.sha256")}
EXCLUDED_TOP_LEVEL = {
    ".git",
    ".ee",
    ".beads",
    ".claude",
    ".ntm",
    ".pytest_cache",
    ".ruff_cache",
    ".agent_mail.db",
    "target",
    "dist",
    "secrets",
    "credentials",
    "captures",
    "archive-spool",
    "model-cache",
}
EXCLUDED_PREFIXES = {
    Path("device-fixtures/private"),
    Path("qualification-artifacts"),
    # Keep policy scans aligned with manifest_audit.py / generate-manifest.py on web build outputs.
    *(Path("website") / name for name in ("node_modules", ".next", "out", ".wrangler", ".ruff_cache")),
    Path("website/art/estate/assets"),
    Path("website/art/estate/build"),
}
TEXT_SUFFIXES = {".md", ".json", ".toml", ".py", ".sh", ".yml", ".yaml", ".rs"}
errors: list[str] = []
notes: list[str] = []


def fail(message: str) -> None:
    errors.append(message)


def is_excluded_transient(relative: Path) -> bool:
    if relative.parts and relative.parts[0].startswith("storage.sqlite3"):
        return True
    if len(relative.parts) >= 2 and relative.parts[0] == "website" and relative.parts[1].startswith(".next"):
        return True
    return False


def included(path: Path) -> bool:
    relative = path.relative_to(ROOT)
    if relative in MANIFEST_FILES:
        return False
    if path.name == ".DS_Store" or "__pycache__" in relative.parts or "node_modules" in relative.parts or ".next" in relative.parts or path.suffix in {".pyc", ".pyo"}:
        return False
    if relative.parts and relative.parts[0] in EXCLUDED_TOP_LEVEL:
        return False
    if is_excluded_transient(relative):
        return False
    return not any(relative == prefix or prefix in relative.parents for prefix in EXCLUDED_PREFIXES)


def source_files(suffix: str | None = None) -> list[Path]:
    files: list[Path] = []
    excluded_anywhere = {"__pycache__", "node_modules", ".next"}
    for dirpath, dirnames, filenames in os.walk(ROOT):
        current = Path(dirpath)
        rel_dir = current.relative_to(ROOT)
        is_root = rel_dir == Path(".")
        pruned: list[str] = []
        for name in dirnames:
            if is_root and name in EXCLUDED_TOP_LEVEL:
                continue
            if name in excluded_anywhere:
                continue
            rel_child = Path(name) if is_root else rel_dir / name
            if rel_child in EXCLUDED_PREFIXES or is_excluded_transient(rel_child):
                continue
            pruned.append(name)
        dirnames[:] = pruned
        for name in filenames:
            if suffix is not None and not name.endswith(suffix):
                continue
            candidate = current / name
            if candidate.is_file() and included(candidate) and (suffix is None or candidate.suffix == suffix):
                files.append(candidate)
    return sorted(files)


def load_json(relative: str) -> dict[str, Any]:
    path = ROOT / relative
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail(f"cannot parse {relative}: {exc}")
        return {}
    if not isinstance(value, dict):
        fail(f"top-level JSON value must be an object: {relative}")
        return {}
    return value


def load_toml(relative: str) -> dict[str, Any]:
    path = ROOT / relative
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail(f"cannot parse {relative}: {exc}")
        return {}
    if not isinstance(value, dict):
        fail(f"top-level TOML value must be a table: {relative}")
        return {}
    return value


def authority_json(relative: str) -> dict[str, Any]:
    """Dependency-authority inputs are read bounded, strict and symlink-refusing (dependency_authority)."""
    value, _raw, problems = dependency_authority.load_json_document(ROOT / relative, relative, ROOT)
    for problem in problems:
        fail(f"{problem.code}: {problem.message}")
    return value if isinstance(value, dict) else {}


def authority_toml(relative: str) -> dict[str, Any]:
    value, _raw, problems = dependency_authority.load_toml_document(ROOT / relative, relative, ROOT)
    for problem in problems:
        fail(f"{problem.code}: {problem.message}")
    return value if isinstance(value, dict) else {}


def unique_rows(rows: Any, field: str, relative: str) -> dict[str, dict[str, Any]]:
    if not isinstance(rows, list):
        fail(f"{relative} must contain a list for its registry rows")
        return {}
    result: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            fail(f"{relative} row {index} is not an object")
            continue
        identifier = row.get(field)
        if not isinstance(identifier, str) or not identifier:
            fail(f"{relative} row {index} lacks string {field}")
            continue
        if identifier in result:
            fail(f"duplicate {field} {identifier} in {relative}")
        result[identifier] = row
    return result


def markdown_table_rows(relative: str, regex: str) -> dict[str, tuple[str, ...]]:
    path = ROOT / relative
    if not path.is_file():
        fail(f"missing Markdown registry: {relative}")
        return {}
    matches = re.findall(regex, path.read_text(encoding="utf-8"), flags=re.MULTILINE)
    result: dict[str, tuple[str, ...]] = {}
    for match in matches:
        values = (match,) if isinstance(match, str) else tuple(match)
        identifier = values[0]
        if identifier in result:
            fail(f"duplicate Markdown registry ID {identifier} in {relative}")
        result[identifier] = values[1:]
    return result


def compare_ids(machine: dict[str, Any], markdown: dict[str, Any], label: str) -> None:
    missing_markdown = sorted(set(machine) - set(markdown))
    missing_machine = sorted(set(markdown) - set(machine))
    if missing_markdown:
        fail(f"{label} IDs missing from Markdown: {', '.join(missing_markdown)}")
    if missing_machine:
        fail(f"{label} IDs missing from machine registry: {', '.join(missing_machine)}")


def resolve_markdown_links() -> None:
    link_pattern = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")
    for path in source_files(".md"):
        text = path.read_text(encoding="utf-8")
        for raw_target in link_pattern.findall(text):
            target = raw_target.strip()
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            if not target or target.startswith(("#", "http://", "https://", "mailto:", "data:")):
                continue
            target = target.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue
            # Markdown titles after a URL are unsupported in repository-local links by policy.
            if " \"" in target or " '" in target:
                target = target.split(" ", 1)[0]
            candidate = (path.parent / target).resolve()
            try:
                candidate.relative_to(ROOT.resolve())
            except ValueError:
                fail(f"Markdown link escapes repository in {path.relative_to(ROOT)}: {raw_target}")
                continue
            if not candidate.exists():
                fail(f"broken Markdown link in {path.relative_to(ROOT)}: {raw_target}")


def validate_local_json_schema_refs(schema_files: set[str]) -> None:
    """Resolve repository-local JSON Schema references and their JSON Pointer fragments."""
    by_relative = {relative: load_json(relative) for relative in sorted(schema_files)}

    def resolve_pointer(document: Any, pointer: str, origin: str, ref: str) -> None:
        if not pointer:
            return
        if not pointer.startswith("/"):
            fail(f"unsupported non-pointer JSON Schema fragment in {origin}: {ref}")
            return
        current: Any = document
        for raw_token in pointer[1:].split("/"):
            token = raw_token.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict) and token in current:
                current = current[token]
            elif isinstance(current, list) and token.isdigit() and int(token) < len(current):
                current = current[int(token)]
            else:
                fail(f"unresolved JSON Schema pointer in {origin}: {ref}")
                return

    def walk(value: Any, origin: str) -> None:
        if isinstance(value, dict):
            ref = value.get("$ref")
            if isinstance(ref, str) and not ref.startswith(("http://", "https://")):
                file_part, separator, fragment = ref.partition("#")
                target_relative = origin if not file_part else (Path(origin).parent / file_part).as_posix()
                target = by_relative.get(target_relative)
                if target is None:
                    fail(f"unresolved local JSON Schema file reference in {origin}: {ref}")
                elif separator:
                    resolve_pointer(target, fragment, origin, ref)
            for child in value.values():
                walk(child, origin)
        elif isinstance(value, list):
            for child in value:
                walk(child, origin)

    for relative, schema in by_relative.items():
        walk(schema, relative)


def canonical_mirror_policy() -> None:
    pairs = {
        "DEPENDENCY_CONSTITUTION.md": "docs/DEPENDENCY_CONSTITUTION.md",
        "GRAPH_ANALYTICS_AND_SENSOR_MESH.md": "docs/GRAPH_ANALYTICS_AND_SENSOR_MESH.md",
        "ATP_AND_DISTRIBUTED_EVIDENCE.md": "docs/ATP_AND_DISTRIBUTED_EVIDENCE.md",
        "PURE_RUST_MODEL_RUNTIME.md": "docs/PURE_RUST_MODEL_RUNTIME.md",
        "LOCAL_QUALIFICATION_AND_RELEASE.md": "docs/LOCAL_QUALIFICATION_AND_RELEASE.md",
        "AGENT_COGNITION_AND_CONTROL.md": "docs/AGENT_COGNITION_AND_CONTROL.md",
        "AGENT_COGNITIVE_CONTROL_PLANE.md": "docs/AGENT_COGNITIVE_CONTROL_PLANE.md",
        "AGENT_OPERATING_MODEL.md": "docs/AGENT_OPERATING_MODEL.md",
    }
    for canonical, mirror in pairs.items():
        canonical_path = ROOT / canonical
        mirror_path = ROOT / mirror
        if not canonical_path.is_file() or not mirror_path.is_file():
            fail(f"canonical/mirror pair is incomplete: {canonical} <-> {mirror}")
            continue
        if canonical_path.read_bytes() != mirror_path.read_bytes():
            fail(f"canonical/mirror drift: {canonical} <-> {mirror}")


def dependency_policy_consistency(
    dependency_constitution: dict[str, Any],
    local_qualification: dict[str, Any],
    toolchain: dict[str, Any],
    dependency_policy: dict[str, Any],
    authority_state: Any,
) -> None:
    """Checks the constitution production values, toolchain components and allowlist flags.

    None of the expected values is written here: the production values are the authority's pinned
    baseline for the constitution generation, the components are the ones registered in
    architecture/local_qualification.toml, and the 16 flags are derived by
    dependency_authority.expected_policy_flags from the constitution and local qualification contract.
    """
    production = dependency_constitution.get("production") if isinstance(dependency_constitution.get("production"), dict) else {}
    pinned = dependency_authority.PINNED_CONSTITUTION_PRODUCTION.get(dependency_constitution.get("generation"))
    if pinned is None:
        fail(f"dependency constitution generation is not pinned: {dependency_constitution.get('generation')!r}")
    else:
        for key, expected in pinned.items():
            value = production.get(key)
            if type(value) is not type(expected) or value != expected:
                fail(f"dependency constitution JSON mismatch for production.{key}")

    components = toolchain.get("components") if isinstance(toolchain.get("components"), list) else []
    lq_toolchain = local_qualification.get("toolchain") if isinstance(local_qualification.get("toolchain"), dict) else {}
    registered = lq_toolchain.get("components") if isinstance(lq_toolchain.get("components"), list) else None
    if registered is None:
        fail("architecture/local_qualification.toml must register [toolchain].components")
    elif sorted(map(str, components)) != sorted(map(str, registered)):
        fail(f"rust-toolchain.toml components {sorted(map(str, components))} differ from the registered components {sorted(map(str, registered))}")
    accepted_channel = lq_toolchain.get("channel")
    if not isinstance(accepted_channel, str) or not accepted_channel:
        fail("architecture/local_qualification.toml must register the accepted [toolchain].channel")
    elif toolchain.get("channel") != accepted_channel:
        fail(f"rust-toolchain.toml channel {toolchain.get('channel')!r} differs from the accepted channel {accepted_channel!r} in architecture/local_qualification.toml")

    policy = dependency_policy.get("policy") if isinstance(dependency_policy.get("policy"), dict) else {}
    expected_flags = dependency_authority.expected_policy_flags(authority_state)
    if expected_flags is None:
        fail("dependency policy flags cannot be derived from the constitution and the local qualification contract")
        return
    for key, expected in expected_flags.items():
        if policy.get(key) is not expected:
            fail(f"dependency constitution machine policy mismatch for {key}")


def cargo_policy(dependency_policy: dict[str, Any]) -> None:
    root_cargo = load_toml("Cargo.toml")
    rust_lints = root_cargo.get("workspace", {}).get("lints", {}).get("rust", {})
    if rust_lints.get("unsafe_code") != "forbid":
        fail("Cargo workspace must set workspace.lints.rust.unsafe_code = 'forbid'")

    findings: list[dependency_audit.Finding] = []
    manifests, member_names, member_map = dependency_audit.expand_workspace_members(ROOT, root_cargo, findings)
    rows = dependency_audit.enumerate_dependencies(ROOT, manifests, member_names, member_map, dependency_policy, findings)
    source_census = dependency_audit.rust_source_audit(findings, root=ROOT, manifests=manifests)
    dependency_audit.serde_durable_bytes_audit(findings, root=ROOT, direct_rows=rows, manifests=manifests, policy=dependency_policy)
    dependency_audit.build_script_network_audit(findings, root=ROOT, manifests=manifests)
    dependency_audit.manifest_source_override_audit(findings, root=ROOT, manifests=manifests)

    forbidden = set(dependency_policy.get("forbidden", {}).get("crates", []))
    lock_path = ROOT / "Cargo.lock"
    if not lock_path.exists() and not lock_path.is_symlink():
        fail("Cargo.lock is required for locked/offline qualification")
    else:
        data, problems = dependency_authority.read_input_bytes(lock_path, "Cargo.lock", ROOT)
        text = None
        if data is not None:
            text, problems = dependency_authority.decode_utf8(data, "Cargo.lock")
        for problem in problems:
            fail(f"invalid Cargo.lock: {problem.message}")
        if text is not None:
            try:
                lock = tomllib.loads(text)
                for package in lock.get("package", []):
                    name = package.get("name") if isinstance(package, dict) else None
                    if isinstance(name, str) and name in forbidden:
                        fail(f"DEP-AUD-030: forbidden crate is reachable in Cargo.lock: {name}")
            except Exception as exc:
                fail(f"invalid Cargo.lock: {exc}")
        # The dependency-class census (bounded lock graph, import gates, pending decisions) runs in the
        # policy lane too, so an oversized or odd Cargo.lock fails here and not only in the audit.
        dependency_audit.audit_dependency_classes(findings, ROOT, dependency_policy, member_names, [], direct=rows)

    for finding in findings:
        if finding.code not in dependency_audit.DIAGNOSTIC_REGISTRY:
            fail(f"unregistered dependency audit diagnostic code: {finding.code} ({finding.path})")
        if finding.severity == "error":
            fail(f"{finding.code}: {finding.message} ({finding.path})")


def qualify_offline_policy() -> None:
    """DEP-AUD-027 (fss-x4a.26.3): scripts/qualify.sh and scripts/release_qualify.sh must seal every
    cargo invocation offline and forbid rustup toolchain auto-install.

    Cargo/rustup sealing only (--offline plus top-level CARGO_NET_OFFLINE=true and
    RUSTUP_AUTO_INSTALL=0 exports); this is not OS-level network isolation. A missing script fails
    closed."""
    findings: list[dependency_audit.Finding] = []
    for script in ("scripts/qualify.sh", "scripts/release_qualify.sh"):
        dependency_audit.qualify_offline_audit(findings, ROOT / script, root=ROOT)
    for finding in findings:
        fail(f"{finding.code}: {finding.message} ({finding.path})")


def qualify_doctest_policy() -> None:
    """DEP-AUD-028 (fss-tgwit): the rust lane of scripts/qualify.sh must record a
    `cargo test --workspace --doc` step, because `cargo test --all-targets` never runs doctests.
    A missing script fails closed."""
    findings: list[dependency_audit.Finding] = []
    dependency_audit.qualify_doctest_audit(findings, ROOT / "scripts/qualify.sh", root=ROOT)
    for finding in findings:
        fail(f"{finding.code}: {finding.message} ({finding.path})")


def diagnostic_policy() -> None:
    errors_path = ROOT / "registries/ERRORS.md"
    if not errors_path.is_file():
        fail("registries/ERRORS.md is missing")
        return
    text = errors_path.read_text(encoding="utf-8")

    err_matches = re.findall(r"^\| `(ERR-[A-Z0-9-]+)` \| (.*?) \| (.*?) \|$", text, flags=re.MULTILINE)
    seen_err: set[str] = set()
    for err_id, meaning, retry in err_matches:
        if err_id in seen_err:
            fail(f"duplicate error ID in registries/ERRORS.md: {err_id}")
        seen_err.add(err_id)
        if not re.fullmatch(r"ERR-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]{3}", err_id):
            fail(f"invalid error ID format in registries/ERRORS.md: {err_id}")

    dep_aud_matches = re.findall(
        r"^\| `(DEP-AUD-[0-9]{3})` \| `?([a-z]+)`? \| (.*?) \| (.*?) \| (.*?) \| (.*?) \|$",
        text,
        flags=re.MULTILINE,
    )
    seen_dep_aud: dict[str, tuple[str, str]] = {}
    for code, severity, trigger, remediation, gate, retry in dep_aud_matches:
        if code in seen_dep_aud:
            fail(f"duplicate DEP-AUD diagnostic ID in registries/ERRORS.md: {code}")
        seen_dep_aud[code] = (severity, trigger)
        if not re.fullmatch(r"DEP-AUD-[0-9]{3}", code):
            fail(f"invalid DEP-AUD diagnostic ID format: {code}")

    registry_codes = set(dependency_audit.DIAGNOSTIC_REGISTRY.keys())
    markdown_codes = set(seen_dep_aud.keys())

    for code in sorted(registry_codes - markdown_codes):
        fail(f"DEP-AUD diagnostic emitted by dependency_audit is missing from registries/ERRORS.md: {code}")
    for code in sorted(markdown_codes - registry_codes):
        fail(f"registries/ERRORS.md registers unknown DEP-AUD diagnostic: {code}")

    for code in sorted(registry_codes & markdown_codes):
        diag = dependency_audit.DIAGNOSTIC_REGISTRY[code]
        sev, trig = seen_dep_aud[code]
        if diag.severity != sev:
            fail(f"DEP-AUD diagnostic {code} severity mismatch: code={diag.severity}, markdown={sev}")
        if diag.trigger != trig:
            fail(f"DEP-AUD diagnostic {code} trigger mismatch: code={diag.trigger!r}, markdown={trig!r}")


# fss-rir2v: every non-test Rust constant whose name contains DOMAIN and whose value is an
# `fss.*.vN` tag must be registered (backticked domain column) in registries/DIGEST_DOMAINS.md or
# registries/SCHEMAS.md. Domains used to be registered only after a pinned count tripped.
DIGEST_DOMAIN_REGISTRIES = ("registries/DIGEST_DOMAINS.md", "registries/SCHEMAS.md")
# Explicit baseline of domains that were unregistered when the check landed (63 at 027e153). It
# may only shrink: an entry that is registered or no longer defined in code is itself a failure.
# Every baseline domain is now registered, so it is empty; keep the mechanism and never refill it.
DIGEST_DOMAIN_BASELINE_ALLOWLIST: frozenset[str] = frozenset()
# Inline `.text("fss.*.vN")` encoder tags are in scope too (fss-bja6m): they are digest domains
# exactly like named constants, but were invisible to the const-only scan. Baseline of the 86
# unregistered inline tags at landing (2026-10-12). It may only shrink: an entry that is registered
# or no longer emitted in code is itself a failure. Retire entries by registering durable domains
# in registries/DIGEST_DOMAINS.md / SCHEMAS.md and removing them here.
DIGEST_DOMAIN_INLINE_BASELINE_ALLOWLIST: frozenset[str] = frozenset({
    "fss.agent_follow_anchor_token.v1",
    "fss.agent_follow_item.v1",
    "fss.agent_query.decision.v1",
    "fss.agent_query.request.v1",
    "fss.agent_query.scope.v1",
    "fss.agent_query.selection.v1",
    "fss.agent_query.sensor_integrity.v1",
    "fss.datagram_recording_interpretation.v1",
    "fss.detector_cascade_process_cache.v1",
    "fss.evidence_export.failure_domain.v1",
    "fss.export_package_file_approval.v1",
    "fss.framed_screened_jpeg.reference.v1",
    "fss.hevc.collection.picture.v1",
    "fss.http-webhook-observation.v1",
    "fss.http_check_frames.v1",
    "fss.http_recoverable_capture_plan.v1",
    "fss.http_wire_namespace.v1",
    "fss.http_wire_scope.v1",
    "fss.injected_gap_witness.v1",
    "fss.lab.replay.transcript.v1",
    "fss.lab.self_test.matrix.v1",
    "fss.local_box_tracks.v1",
    "fss.local_track_seed.v1",
    "fss.mock_model_output.v1",
    "fss.mock_model_spec.v1",
    "fss.packet_fault_journal.v1",
    "fss.recorded_activity_decision.v1",
    "fss.recorded_activity_plan.v1",
    "fss.recorded_decode_refusal_key.v1",
    "fss.recorded_detection_contract.v1",
    "fss.recorded_event_proposal.v1",
    "fss.recorded_executor_source_profile.v1",
    "fss.recorded_luma_key.v2",
    "fss.recorded_model_importer.v1",
    "fss.recorded_model_run_key.v1",
    "fss.recording_reconstruction_result.v1",
    "fss.reference.activity_basis.v1",
    "fss.reference.activity_pixels.v1",
    "fss.reference.activity_receipt.v1",
    "fss.reference.pixel_content.v1",
    "fss.reference.planned_scalar_profile.v1",
    "fss.reference.scalar_memory_receipt.v1",
    "fss.reference_alert_outcome.v1",
    "fss.reference_anchor_position_cell_semantics.v1",
    "fss.reference_bound_context_hydration.v1",
    "fss.reference_bound_situation_publication.v1",
    "fss.reference_context_frontier.v1",
    "fss.reference_coordination_outcome.v1",
    "fss.reference_investigation_validity.v1",
    "fss.reference_meaningful_delta_identity.v1",
    "fss.reference_projection_identity.source_omissions.v1",
    "fss.reference_projection_identity.v1",
    "fss.reference_publication_lineage_proof.v1",
    "fss.reference_publication_lineage_subject.v1",
    "fss.reference_unknown_presence_policy.v2",
    "fss.retention_capsule_timing.v1",
    "fss.rgb-detection-result.reference.v1",
    "fss.rgb-inference-model.reference.v1",
    "fss.rgb-inference.reference.v1",
    "fss.rgb-tensor-result.reference.v1",
    "fss.rgb-tracking-input.reference.v1",
    "fss.rgb-tracking-proposal.reference.v1",
    "fss.rgb-weight-import.reference.v1",
    "fss.rtsp_datagram_avc_interpretation.v1",
    "fss.rtsp_datagram_namespace.v1",
    "fss.rtsp_datagram_scope.v1",
    "fss.rtsp_reconnect_cli_plan.v1",
    "fss.screened_jpeg.reference.v1",
    "fss.screening_policy.reference.v1",
    "fss.screening_report.reference.v1",
    "fss.tutk_ingest.limits.v1",
    "fss.virtual_mjpeg.rectangle.v1",
})
DIGEST_DOMAIN_ENCODER_RE = re.compile(r'\.text\(\s*"(fss\.[A-Za-z0-9_.\-]*?\.v[0-9]+)"')
DIGEST_DOMAIN_CONST_RE = re.compile(
    r'^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?const[ \t]+([A-Z0-9_]*DOMAIN[A-Z0-9_]*)[ \t]*:[^=;]*=\s*b?"'
    r'(fss\.[A-Za-z0-9_.\-]*?\.v[0-9]+)(?![A-Za-z0-9_.\-])',
    re.MULTILINE,
)
CFG_TEST_MODULE_RE = re.compile(r"#\[cfg\(test\)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z0-9_]+\s*\{")


def _digest_registry_rows(root: Path) -> list[tuple[str, list[str]]]:
    """Retain source and multiplicity until producer checks have completed."""
    rows = []
    for relative in DIGEST_DOMAIN_REGISTRIES:
        path = root / relative
        if not path.is_file():
            fail(f"{relative} is missing")
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            cells = [cell.strip() for cell in line.strip().split("|")[1:-1]]
            if len(cells) >= 2 and cells[0].startswith("`") and cells[1].startswith("`"):
                rows.append((relative, [cell.strip("`") for cell in cells]))
    return rows


def registered_digest_domain_names(root: Path = ROOT) -> set[str]:
    """Backticked names in the second column of the digest-domain and schema registry tables."""
    return {cells[1] for _, cells in _digest_registry_rows(root)}


def _observer_window_problems(
    rows: list[tuple[str, list[str]]], encoders: list[tuple[str, str, int]]
) -> list[str]:
    """Check the v1 cursor protocol against both its declarations and its Rust emitters."""
    prefix = "fss.agent_report_catalog.observer_window."
    sites = [(tag, path) for tag, path, _ in encoders if tag.startswith(prefix)]
    if not sites and not any(cells[1].startswith(prefix) for _, cells in rows):
        return []
    problems = []
    for module, function, suffixes in (
        ("window", "query", ("index", "index-entry", "lifecycle")),
        ("window_result", "WindowPlan::new", ("scope", "selection", "stream")),
        ("window_result", "WindowPlan::finish", ("request", "decision")),
    ):
        owner = f"fss-reference::agent_report_catalog::{module}::{function}"
        source = f"crates/fss-reference/src/agent_report_catalog/{module}.rs"
        for suffix in suffixes:
            tag = f"{prefix}{suffix}.v1"
            stable_id = f"SCHEMA-DOMAIN-OBSERVER-WINDOW-{suffix.upper()}-001"
            declarations = [
                (registry, cells[:4]) for registry, cells in rows
                if cells[0] == stable_id or cells[1] == tag
            ]
            expected = [stable_id, tag, owner, "derived metadata"]
            if declarations != [("registries/DIGEST_DOMAINS.md", expected)]:
                problems.append(
                    f"{tag} requires one {stable_id} derived metadata declaration owned by {owner}"
                )
            paths = [path for name, path in sites if name == tag]
            if paths != [source]:
                problems.append(f"{tag} expected encoder in {source}, found {paths}")
    return problems


def _without_cfg_test_modules(text: str) -> str:
    """Blank inline `#[cfg(test)] mod name { ... }` bodies, keeping line numbers."""
    out: list[str] = []
    position = 0
    for match in CFG_TEST_MODULE_RE.finditer(text):
        if match.start() < position:
            continue
        depth = 0
        end = len(text)
        for index in range(match.end() - 1, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    end = index + 1
                    break
        out.append(text[position:match.start()])
        out.append("".join("\n" if ch == "\n" else " " for ch in text[match.start():end]))
        position = end
    out.append(text[position:])
    return "".join(out)


def is_test_rust_path(relative: Path) -> bool:
    name = relative.name
    return (
        any(part in ("tests", "benches") for part in relative.parts)
        or name == "tests.rs"
        or name.endswith("_tests.rs")
        or name.endswith("_test.rs")
    )


def digest_domain_constants(root: Path = ROOT) -> list[tuple[str, str, int, str]]:
    """(domain, path, line, constant) of every non-test DOMAIN constant with an fss.*.vN value."""
    found: list[tuple[str, str, int, str]] = []
    crates = root / "crates"
    if not crates.is_dir():
        return found
    for path in sorted(crates.rglob("*.rs")):
        relative = path.relative_to(root)
        if "target" in relative.parts or is_test_rust_path(relative):
            continue
        source = path.read_text(encoding="utf-8")
        # Blanking test modules only adds spaces. Neither required literal
        # can appear as a result of that pass.
        if "DOMAIN" not in source or "fss." not in source:
            continue
        text = _without_cfg_test_modules(source)
        for match in DIGEST_DOMAIN_CONST_RE.finditer(text):
            line = text.count("\n", 0, match.start(1)) + 1
            found.append((match.group(2), relative.as_posix(), line, match.group(1)))
    return found


def inline_encoder_digest_domains(root: Path = ROOT) -> list[tuple[str, str, int]]:
    """(domain, path, line) of the first inline `.text("fss.*.vN")` encoder tag per file.

    Non-test crate code only (cfg(test) module bodies blanked; tests/ and *_tests.rs skipped).
    Comment lines whose prefix before `.text(` contains `//` are skipped so documented examples
    do not fire. One finding per (domain, file): registration is per domain, not per use.
    """
    found: list[tuple[str, str, int]] = []
    crates = root / "crates"
    if not crates.is_dir():
        return found
    for path in sorted(crates.rglob("*.rs")):
        relative = path.relative_to(root)
        if "target" in relative.parts or is_test_rust_path(relative):
            continue
        source = path.read_text(encoding="utf-8")
        if ".text(" not in source or "fss." not in source:
            continue
        text = _without_cfg_test_modules(source)
        seen_domains: set[str] = set()
        lines = text.splitlines()
        for match in DIGEST_DOMAIN_ENCODER_RE.finditer(text):
            domain = match.group(1)
            if domain in seen_domains:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            line = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            prefix = line[: max(line.find(".text"), 0)]
            if "//" in prefix:
                continue
            seen_domains.add(domain)
            found.append((domain, relative.as_posix(), line_no))
    return found


def digest_domain_registration_policy(
    root: Path = ROOT, allowlist: frozenset[str] | None = None
) -> list[str]:
    """Problems: unregistered domains (constants or inline encoder tags) outside the allowlist,
    and stale allowlist rows. The default allowlist is the union of the const baseline (empty) and
    the inline-tag baseline; each may only shrink."""
    if allowlist is None:
        allowlist = DIGEST_DOMAIN_BASELINE_ALLOWLIST | DIGEST_DOMAIN_INLINE_BASELINE_ALLOWLIST
    allowed = allowlist
    rows = _digest_registry_rows(root)
    registered = {cells[1] for _, cells in rows}
    encoders = inline_encoder_digest_domains(root)
    problems = _observer_window_problems(rows, encoders)
    unregistered_in_code: set[str] = set()
    for domain, relative, line, constant in digest_domain_constants(root):
        if domain in registered:
            continue
        unregistered_in_code.add(domain)
        if domain not in allowed:
            problems.append(
                f"DIGEST-DOMAIN-UNREGISTERED: {relative}:{line}: {constant} = {domain!r} has no row in "
                "registries/DIGEST_DOMAINS.md or registries/SCHEMAS.md; register it with an accurate "
                "description and bump the digest-domain count pins"
            )
    for domain, relative, line in encoders:
        if domain in registered:
            continue
        unregistered_in_code.add(domain)
        if domain not in allowed:
            problems.append(
                f"DIGEST-DOMAIN-UNREGISTERED: {relative}:{line}: inline encoder tag {domain!r} has "
                "no row in registries/DIGEST_DOMAINS.md or registries/SCHEMAS.md; register it with "
                "an accurate description and bump the digest-domain count pins"
            )
    for domain in sorted(allowed - unregistered_in_code):
        problems.append(
            f"DIGEST-DOMAIN-ALLOWLIST-STALE: {domain!r} is registered or no longer defined in code; "
            "remove it from the digest-domain baseline allowlists in scripts/check-policy.py"
        )
    return problems


def check_digest_domain_registration(root: Path = ROOT) -> None:
    for problem in digest_domain_registration_policy(root):
        fail(problem)


def workflow_policy() -> None:
    workflows = sorted((ROOT / ".github/workflows").glob("*.y*ml"))
    if not workflows:
        fail("at least one portable workflow specification is required")
        return
    forbidden_fragments = [
        "actions/setup-python",
        "dtolnay/rust-toolchain",
        "actions-rs/toolchain",
        "rustup toolchain",
        "rustup override",
        "cargo fmt",
        "cargo check",
        "cargo clippy",
        "cargo test",
        "python3 scripts/check-policy.py",
    ]
    uses_line_pattern = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*(.*)$")
    action_pattern = re.compile(r"^([^@\s#\"']+)@([0-9a-f]{40})\s+#\s*(\S+)")
    allowed_actions = {
        "actions/checkout": {"11bd71901bbe5b1630ceea73d27597364c9af683"},
        # Reviewed 2026-10-16: actions/upload-artifact v4, pinned full-length
        # provenance SHA already in use across the workflow set.
        "actions/upload-artifact": {"ea165f8d65b6e75b540449e92b4886f43607fa02"},
    }
    for path in workflows:
        text = path.read_text(encoding="utf-8")
        if "scripts/qualify.sh" not in text and "scripts/release_qualify.sh" not in text:
            fail(f"workflow does not delegate to repository qualifier: {path.relative_to(ROOT)}")
        lowered = text.lower()
        if "local" not in lowered or "authoritative" not in lowered or "supplement" not in lowered:
            fail(f"workflow does not declare local-authoritative/supplementary role: {path.relative_to(ROOT)}")
        for fragment in forbidden_fragments:
            if fragment in text:
                fail(f"workflow contains unique setup/qualification logic ({fragment}): {path.relative_to(ROOT)}")
        for line_number, line in enumerate(text.splitlines(), 1):
            uses_match = uses_line_pattern.match(line)
            if uses_match:
                rest = uses_match.group(1).strip()
                pinned = action_pattern.match(rest)
                if not pinned:
                    fail(f"unpinned or comment-lacking workflow action at {path.relative_to(ROOT)}:{line_number}: {line.strip()}")
                else:
                    action_name = pinned.group(1)
                    ref = pinned.group(2)
                    if action_name not in allowed_actions or ref not in allowed_actions[action_name]:
                        fail(f"unreviewed workflow action at {path.relative_to(ROOT)}:{line_number}: {action_name}@{ref}")


def validate_manifest() -> int:
    manifest_path = ROOT / "MANIFEST.sha256"
    if not manifest_path.is_file():
        fail("MANIFEST.sha256 is missing")
        return 0
    entries: dict[str, str] = {}
    line_pattern = re.compile(r"([0-9a-f]{64})  ([^\r\n]+)")
    for line_number, line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), 1):
        match = line_pattern.fullmatch(line)
        if match is None:
            fail(f"malformed MANIFEST.sha256 line {line_number}")
            continue
        expected_digest, relative_text = match.groups()
        relative = Path(relative_text)
        if relative.is_absolute() or ".." in relative.parts:
            fail(f"unsafe manifest path: {relative_text}")
            continue
        if relative_text in entries:
            fail(f"duplicate manifest path: {relative_text}")
            continue
        entries[relative_text] = expected_digest
        path = ROOT / relative
        if not path.is_file():
            fail(f"manifest target missing: {relative_text}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected_digest:
            fail(f"manifest digest mismatch: {relative_text}")
    expected_paths = {
        path.relative_to(ROOT).as_posix()
        for path in source_files()
        if path != manifest_path
    }
    for relative in sorted(expected_paths - set(entries)):
        fail(f"source file missing from manifest: {relative}")
    for relative in sorted(set(entries) - expected_paths):
        fail(f"manifest lists excluded or unknown file: {relative}")
    return len(entries)


def check_slo_policy(root: Path = ROOT) -> None:
    slo_valid, slo_findings, _ = slo_validate.validate_slos(root)
    if not slo_valid:
        reported_error = False
        for finding in slo_findings:
            if finding.severity == "error":
                fail(f"{finding.code}: {finding.message} ({finding.path})")
                reported_error = True
            else:
                notes.append(f"{finding.code}: {finding.message} ({finding.path})")
        if not reported_error:
            fail(f"SLO-VAL-FAILED: slo_validate reported validation failure with {len(slo_findings)} non-error finding(s)")


def _domain_and_receipt_checks() -> None:
    check_digest_domain_registration(ROOT)
    theater_report = no_zero_cargo_theater_checker.audit_directory(ROOT / "scripts")
    for violation in theater_report["violations"]:
        fail(f"zero-Cargo proof theater: {violation}")


def _source_scan(scripts: str, root: str, policy: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    # Interpreter.call supplies an independent namespace. Load the same
    # file from this checkout, with its own diagnostic accumulators.
    import importlib
    import sys
    from pathlib import Path

    sys.path.insert(0, scripts)
    checker = importlib.import_module("check-policy")
    checker.ROOT = Path(root)
    if policy is None:
        checker._domain_and_receipt_checks()
    else:
        checker.cargo_policy(policy)
    return checker.errors, checker.notes


def _isolated_scan(policy: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    from concurrent import interpreters

    with closing(interpreters.create()) as worker:
        return worker.call(_source_scan, str(Path(__file__).resolve().parent), str(ROOT), policy)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate FSS constitutional repository policy")
    parser.add_argument("--skip-manifest", action="store_true", help="used only while regenerating the manifest")
    args = parser.parse_args()

    # Only independent, read-only Python scans run concurrently. Keep
    # tool invocations and the optional JSON Schema extension on the
    # main interpreter. All work belongs to this process, even when an
    # outer drill enforces its deadline. Join on every return or error.
    if sys.version_info >= (3, 14) and (os.process_cpu_count() or 1) > 1:
        with ThreadPoolExecutor(max_workers=2) as pool:
            return _check(args, pool)
    return _check(args, None)


def _check(args: argparse.Namespace, pool: ThreadPoolExecutor | None) -> int:
    dependency_policy, policy_problems = dependency_authority.load_policy_document(ROOT / "architecture/dependency_allowlist.toml", ROOT)
    dependency_policy = dependency_policy or {}
    cargo = pool.submit(_isolated_scan, dependency_policy) if pool else None
    domains = pool.submit(_isolated_scan, None) if pool else None
    json_files = source_files(".json")
    toml_files = source_files(".toml")
    for path in json_files:
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            fail(f"invalid JSON {path.relative_to(ROOT)}: {exc}")
    for path in toml_files:
        try:
            tomllib.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            fail(f"invalid TOML {path.relative_to(ROOT)}: {exc}")

    required = [
        "README.md",
        "COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md",
        "FRANKENSTACK_DEEP_DIVE.md",
        "ARCHITECTURE.md",
        "IMPLEMENTATION_STATUS.md",
        "AGENTS.md",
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
        "AGENT_COGNITION_AND_CONTROL.md",
        "AGENT_COGNITIVE_CONTROL_PLANE.md",
        "AGENT_OPERATING_MODEL.md",
        "docs/AGENT_COGNITION_AND_CONTROL.md",
        "docs/AGENT_COGNITIVE_CONTROL_PLANE.md",
        "docs/AGENT_OPERATING_MODEL.md",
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
        "docs/PERFORMANCE_AND_MECHANICAL_SYMPATHY.md",
        "docs/RESEARCH_LEDGER.md",
        "docs/LOCAL_QUALIFICATION_AND_RELEASE.md",
        "docs/LOCAL_QUALIFICATION_WITH_DSR.md",
        'docs/adr/ADR-0001-three-semantic-planes.md',
        'docs/adr/ADR-0002-boundary-processes.md',
        'docs/adr/ADR-0003-manual-drone-flight.md',
        'docs/adr/ADR-0004-model-generations.md',
        'docs/adr/ADR-0005-pure-rust-production-universe.md',
        'docs/adr/ADR-0006-one-version-universe.md',
        'docs/adr/ADR-0007-atp-is-object-plane-not-effect-plane.md',
        'docs/adr/ADR-0008-certified-graph-kernel.md',
        'docs/adr/ADR-0009-local-dsr-release-authority.md',
        'docs/adr/ADR-0010-foreign-runtimes-are-lab-oracles.md',
        'docs/adr/ADR-0011-agent-cognitive-operating-membrane.md',
        'docs/adr/ADR-0012-dependency-and-stable-id-authority.md',
        'docs/adr/ADR-0013-layered-repository-integrity-manifest.md',
        "docs/FRANKEN_IMPORT_ADMISSION_GATES.md",
        "docs/deep-dives/INDEX.md",
        "architecture/dependency_allowlist.toml",
        "architecture/dependency_constitution.json",
        "architecture/dependencies.json",
        "architecture/franken_imports.json",
        "architecture/model_runtime_registry.json",
        "architecture/agent_contracts.json",
        "architecture/agent_abstraction_stack.json",
        "architecture/agent_operating_model.json",
        "architecture/agent_operations.json",
        "architecture/agent_views.json",
        "architecture/invariants.json",
        "architecture/graph_algorithms.json",
        "architecture/publication_primitives.json",
        "architecture/decision_cards.json",
        "architecture/operation_cost_registry.toml",
        "architecture/crate_topology.json",
        "architecture/local_qualification.toml",
        "architecture/release_qualification.json",
        "architecture/readiness_dimensions.json",
        "architecture/repository_manifest.json",
        "registries/INVARIANTS.md",
        "registries/IMPORTS.md",
        "registries/GRAPH_ALGORITHMS.md",
        "registries/PUBLICATION_PRIMITIVES.md",
        "registries/DEPENDENCIES.md",
        "registries/QUALIFICATION_LANES.md",
        "registries/OPERATION_COSTS.md",
        "registries/AGENT_CONTRACTS.md",
        "registries/AGENT_ABSTRACTIONS.md",
        "registries/AGENT_OPERATIONS.md",
        "registries/AGENT_VIEWS.md",
        "registries/SCHEMAS.md",
        "scripts/dependency_audit.py",
        "scripts/release_artifacts.py",
        "scripts/release_qualify.sh",
        "MANIFEST.sha256",
        "Cargo.lock",
    ]
    for relative in required:
        if not (ROOT / relative).is_file():
            fail(f"missing required file: {relative}")

    # fss-x4a.1.10..1.18: every ADR must exist and carry the normative skeleton (status,
    # decision, rationale, consequences), so the assimilation beads' source snapshots stay
    # byte-pinned by the manifest and structurally covered by this gate.
    adr_files = sorted((ROOT / "docs" / "adr").glob("ADR-*.md")) if (ROOT / "docs" / "adr").is_dir() else []
    if not adr_files:
        fail("docs/adr declares no ADR files")
    # Heading families, not exact spellings: the committed ADRs legitimately vary (Historical/
    # Why/Replacement in ADR-0002, Context in ADR-0011/0012), but each must record a status,
    # a decision, the reasoning behind it, and its consequences.
    rationale_family = ("## Rationale", "## Context", "## Why")
    consequences_family = ("## Consequences", "## Replacement")
    for adr in adr_files:
        text = adr.read_text(encoding="utf-8")
        decision_family = ("## Decision", "## Historical decision")
        for heading in ("# ADR-", "**Status:**"):
            if heading not in text:
                fail(f"ADR {adr.relative_to(ROOT)} is missing its '{heading}' section")
        if not any(family in text for family in decision_family):
            fail(f"ADR {adr.relative_to(ROOT)} is missing its decision section")
        if not any(family in text for family in rationale_family):
            fail(f"ADR {adr.relative_to(ROOT)} is missing its rationale/context section")
        if not any(family in text for family in consequences_family):
            fail(f"ADR {adr.relative_to(ROOT)} is missing its consequences section")

    repository_manifest = load_json("architecture/repository_manifest.json")
    normative_rows = repository_manifest.get("normative", [])
    if not isinstance(normative_rows, list):
        fail("repository manifest normative field must be a list")
        normative_rows = []
    normative: set[str] = set()
    for relative in normative_rows:
        if not isinstance(relative, str) or not relative:
            fail(f"invalid normative manifest entry: {relative!r}")
            continue
        if relative in normative:
            fail(f"duplicate normative manifest entry: {relative}")
        normative.add(relative)
        if not (ROOT / relative).is_file():
            fail(f"normative manifest target missing: {relative}")
    required_normative = {
        "README.md",
        "COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md",
        "FRANKENSTACK_DEEP_DIVE.md",
        "DEPENDENCY_CONSTITUTION.md",
        "GRAPH_ANALYTICS_AND_SENSOR_MESH.md",
        "ATP_AND_DISTRIBUTED_EVIDENCE.md",
        "PURE_RUST_MODEL_RUNTIME.md",
        "LOCAL_QUALIFICATION_AND_RELEASE.md",
        "AGENT_COGNITION_AND_CONTROL.md",
        "AGENT_COGNITIVE_CONTROL_PLANE.md",
        "AGENT_OPERATING_MODEL.md",
        "docs/AGENT_COGNITION_AND_CONTROL.md",
        "docs/AGENT_COGNITIVE_CONTROL_PLANE.md",
        "docs/AGENT_OPERATING_MODEL.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "docs/ONE_VERSION_UNIVERSE.md",
        "docs/STREAMING_AND_MEDIA_KERNEL.md",
        "docs/PURE_RUST_MODEL_RUNTIME.md",
        "docs/MVCC_EVIDENCE_LEDGER.md",
        "docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md",
        "docs/GRAPH_ALGORITHM_ATLAS.md",
        "docs/ATP_ARCHIVE_AND_REPLICATION.md",
        "docs/LOCAL_QUALIFICATION_WITH_DSR.md",
        "architecture/dependency_allowlist.toml",
        "architecture/dependency_constitution.json",
        "architecture/dependencies.json",
        "architecture/franken_imports.json",
        "architecture/model_runtime_registry.json",
        "architecture/agent_contracts.json",
        "architecture/agent_abstraction_stack.json",
        "architecture/agent_operating_model.json",
        "architecture/agent_operations.json",
        "architecture/agent_views.json",
        "architecture/invariants.json",
        "architecture/graph_algorithms.json",
        "architecture/publication_primitives.json",
        "architecture/decision_cards.json",
        "architecture/crate_topology.json",
        "architecture/release_qualification.json",
        "registries/INVARIANTS.md",
        "registries/IMPORTS.md",
        "registries/GRAPH_ALGORITHMS.md",
        "registries/PUBLICATION_PRIMITIVES.md",
        "registries/DEPENDENCIES.md",
        "registries/QUALIFICATION_LANES.md",
        "registries/AGENT_CONTRACTS.md",
        "registries/AGENT_ABSTRACTIONS.md",
        "registries/AGENT_OPERATIONS.md",
        "registries/AGENT_VIEWS.md",
        "registries/SCHEMAS.md",
    }
    for relative in sorted(required_normative - normative):
        fail(f"canonical file missing from repository normative manifest: {relative}")
    if repository_manifest.get("releaseAuthority") != "local DSR qualification receipts":
        fail("repository manifest must name local DSR qualification receipts as release authority")

    invariants = unique_rows(load_json("architecture/invariants.json").get("invariants"), "id", "architecture/invariants.json")
    invariant_md = markdown_table_rows(
        "registries/INVARIANTS.md",
        r"^\| `((?:INV)-[A-Z0-9-]+)` \| (.*?) \| `([^`]+)` \|$",
    )
    compare_ids(invariants, invariant_md, "invariant")
    for identifier, row in invariants.items():
        if identifier in invariant_md:
            text, status = invariant_md[identifier]
            if row.get("text") != text.replace("\\|", "|") or row.get("status") != status:
                fail(f"machine and Markdown invariant row disagree: {identifier}")
    texts: dict[str, str] = {}
    for identifier, row in invariants.items():
        text = row.get("text")
        if not isinstance(text, str) or not text:
            fail(f"invariant lacks text: {identifier}")
        elif text in texts:
            fail(f"duplicate invariant semantics: {texts[text]} and {identifier}")
        else:
            texts[text] = identifier

    costs_doc = load_toml("architecture/operation_cost_registry.toml")
    costs = unique_rows(costs_doc.get("operation"), "id", "architecture/operation_cost_registry.toml")
    cost_md = markdown_table_rows(
        "registries/OPERATION_COSTS.md",
        r"^\| `((?:COST)-[A-Z0-9-]+)` \|",
    )
    compare_ids(costs, cost_md, "operation-cost")
    slo_md = markdown_table_rows(
        "registries/SLOS.md",
        r"^\| `((?:SLO)-[A-Z0-9-]+)` \|",
    )
    for cost_id, cost_row in costs.items():
        for slo_id in cost_row.get("slo_ids", []):
            if slo_id not in slo_md:
                fail(f"operation-cost {cost_id} references unregistered SLO: {slo_id}")

    algorithms = unique_rows(load_json("architecture/graph_algorithms.json").get("algorithms"), "id", "architecture/graph_algorithms.json")
    algorithm_md = markdown_table_rows(
        "registries/GRAPH_ALGORITHMS.md",
        r"^\| `((?:ALG)-[A-Z0-9-]+)` \| `([^`]+)` \| .* \| `([^`]+)` \| `([^`]+)` \|$",
    )
    compare_ids(algorithms, algorithm_md, "graph algorithm")
    required_algorithm_fields = {"name", "owner", "projection", "decision", "authoritativeness", "tieBreak", "complexityWitness", "exactness", "gate", "status"}
    for identifier, row in algorithms.items():
        missing = sorted(required_algorithm_fields - row.keys())
        if missing:
            fail(f"algorithm {identifier} lacks fields: {', '.join(missing)}")
        if identifier in algorithm_md:
            name, exactness, gate = algorithm_md[identifier]
            if (row.get("name"), row.get("exactness"), row.get("gate")) != (name, exactness, gate):
                fail(f"machine and Markdown graph algorithm row disagree: {identifier}")

    publications = unique_rows(load_json("architecture/publication_primitives.json").get("primitives"), "id", "architecture/publication_primitives.json")
    publication_md = markdown_table_rows(
        "registries/PUBLICATION_PRIMITIVES.md",
        r"^\| `((?:PUB)-[A-Z0-9-]+)` \| `([^`]+)` \| `([^`]+)` \| .* \| `([^`]+)` \|$",
    )
    compare_ids(publications, publication_md, "publication primitive")
    for identifier, row in publications.items():
        if identifier in publication_md:
            name, owner, status = publication_md[identifier]
            if (row.get("name"), row.get("owner"), row.get("status")) != (name, owner, status):
                fail(f"machine and Markdown publication row disagree: {identifier}")

    imports = unique_rows(authority_json("architecture/franken_imports.json").get("imports"), "id", "architecture/franken_imports.json")
    import_md = markdown_table_rows(
        "registries/IMPORTS.md",
        r"^\| `((?:IMP)-[A-Z0-9-]+)` \| `([^`]+)` \| (.*?) \| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \|$",
    )
    compare_ids(imports, import_md, "Franken import")
    required_import_fields = {"project", "mechanism", "mode", "owner", "substituteProhibition", "referenceModel", "failureBoundary", "gate", "source", "status"}
    for identifier, row in imports.items():
        missing = sorted(required_import_fields - row.keys())
        if missing:
            fail(f"import {identifier} lacks fields: {', '.join(missing)}")
        if identifier in import_md:
            project, mechanism, owner, gate, status = import_md[identifier]
            expected = (row.get("project"), row.get("mechanism"), row.get("owner"), row.get("gate"), row.get("status"))
            if expected != (project, mechanism.replace("\\|", "|"), owner, gate, status):
                fail(f"machine and Markdown import row disagree: {identifier}")

    agent_contracts = load_json("architecture/agent_contracts.json")
    if agent_contracts.get("semanticProtocol") != "fss/1":
        fail("agent contract umbrella must freeze semantic protocol fss/1")
    if agent_contracts.get("primaryReadSurface") != "SituationCapsule":
        fail("agent contract umbrella must name SituationCapsule as primary read surface")
    if agent_contracts.get("gate") != "GATE-115" or agent_contracts.get("qualificationLane") != "QL-AGENT-001":
        fail("agent contract umbrella must bind GATE-115 and QL-AGENT-001")
    canonical_response_composition = {
        "primaryDriverPublication": "SituationCapsule",
        "innerWorldProjection": "SituationFrame",
        "worldModel": "WorldEnvelope",
        "controlProjection": "SituationCapsule.controlEnvelope",
    }
    contract_response = agent_contracts.get("responseComposition", {})
    for key, expected in canonical_response_composition.items():
        if contract_response.get(key) != expected:
            fail(f"agent contract response composition mismatch for {key}: {contract_response.get(key)!r}")
    world_doctrine = agent_contracts.get("worldEnvelopeDoctrine", {})
    for field in ("evidenceEnvelope", "possibilityEnvelope", "controlEnvelope", "monotonicity", "decisionRule"):
        if not isinstance(world_doctrine.get(field), str) or not world_doctrine[field]:
            fail(f"agent WorldEnvelope doctrine lacks {field}")
    facet_contract = agent_contracts.get("subsystemProjectionContract", {})
    if facet_contract.get("name") != "CognitiveFacet" or facet_contract.get("owner") != "fss-agent-core":
        fail("agent subsystem projection contract must be the fss-agent-core-owned CognitiveFacet")
    expected_facet_coordinates = {
        "facet_identity", "semantic_owner", "basis_anchor_and_high_water", "scope_and_validity",
        "knowledge_cells", "coverage_and_health", "contradictions_and_unknowns", "evidence_handles",
        "open_obligations_and_indeterminate_effects", "resource_state_and_cost", "affordance_seeds",
        "invalidators_and_degradation", "proof_and_continuation",
    }
    if set(facet_contract.get("requiredCoordinates", [])) != expected_facet_coordinates:
        fail("CognitiveFacet required coordinates disagree with the semantic narrow waist")
    for field in ("compositionRule", "forbidden"):
        if not isinstance(facet_contract.get(field), str) or not facet_contract[field]:
            fail(f"CognitiveFacet contract lacks {field}")

    knowledge_states = unique_rows(agent_contracts.get("knowledgeStates"), "id", "architecture/agent_contracts.json")
    provenance_classes = unique_rows(agent_contracts.get("provenanceClasses"), "id", "architecture/agent_contracts.json")
    expected_knowledge_names = [
        "known", "estimated", "unknown", "conflicted", "stale",
        "not_observable", "redacted", "indeterminate", "not_applicable",
    ]
    if [row.get("name") for row in knowledge_states.values()] != expected_knowledge_names:
        fail("agent knowledge-state registry order/names disagree with the canonical nine-state universe")
    expected_provenance_names = [
        "observed", "derived", "predicted", "remembered",
        "operator_asserted", "vendor_claimed", "policy",
    ]
    if [row.get("name") for row in provenance_classes.values()] != expected_provenance_names:
        fail("agent provenance registry order/names disagree with the canonical seven-class universe")
    contract_md = (ROOT / "registries/AGENT_CONTRACTS.md").read_text(encoding="utf-8")
    for identifier, row in {**knowledge_states, **provenance_classes}.items():
        if f"`{identifier}`" not in contract_md or f"`{row.get('name')}`" not in contract_md:
            fail(f"agent contract Markdown lacks {identifier} / {row.get('name')}")

    capability_ids = set(re.findall(r"^\| `(CAP-[A-Z0-9-]+)` \|", (ROOT / "registries/CAPABILITIES.md").read_text(encoding="utf-8"), flags=re.MULTILINE))

    agent_doc = load_json("architecture/agent_abstraction_stack.json")
    agent_abstraction_registry_result = agent_abstraction_checker.validate_agent_abstraction_registry(ROOT)
    if not agent_abstraction_registry_result.passed:
        for err in agent_abstraction_registry_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")
    if agent_doc.get("constitutionalRole") != "orthogonal_control_membrane" or agent_doc.get("gate") != "GATE-115":
        fail("agent abstraction stack must declare the orthogonal control membrane and GATE-115")
    canonical_tower_lines = [
        "L10 Workspace and handoff",
        "L9  Learning and memory",
        "L8  Outcome and episode",
        "L7  Plan and effect",
        "L6  Affordance frontier",
        "L5  Investigation and hypotheses",
        "L4  Situation capsule",
        "L3  Derived beliefs",
        "L2  World facts and coverage",
        "L1  Source evidence",
        "L0  Runtime authority and custody",
    ]
    for relative in (
        "AGENT_COGNITION_AND_CONTROL.md",
        "AGENT_COGNITIVE_CONTROL_PLANE.md",
        "AGENT_OPERATING_MODEL.md",
    ):
        text = (ROOT / relative).read_text(encoding="utf-8")
        positions = [text.find(line) for line in canonical_tower_lines]
        if any(position < 0 for position in positions) or positions != sorted(positions):
            fail(f"{relative} does not render the one canonical agent abstraction tower")
    stack_response = agent_doc.get("responseComposition", {})
    for key, expected in canonical_response_composition.items():
        if stack_response.get(key) != expected:
            fail(f"agent abstraction response composition mismatch for {key}: {stack_response.get(key)!r}")
    if (
        "WorldEnvelope" not in set(agent_doc.get("semanticObjectSchemas", []))
        and "fss.agent_world_envelope.v1" not in set(agent_doc.get("semanticObjectSchemas", []))
    ):
        fail("agent abstraction stack must include the WorldEnvelope semantic schema")

    agent_operations = unique_rows(load_json("architecture/agent_operations.json").get("operations"), "id", "architecture/agent_operations.json")
    agent_operation_md = markdown_table_rows(
        "registries/AGENT_OPERATIONS.md",
        r"^\| `((?:AOP)-[A-Z0-9-]+)` \| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \| (yes|no) \| (yes|no) \| `([^`]+)` \| `([^`]+)` \|$",
    )
    compare_ids(agent_operations, agent_operation_md, "agent operation")
    required_agent_operation_fields = {"name", "purpose", "mode", "owner", "defaultView", "effectful", "durable", "requiredCapabilities", "inputSchema", "requestPayloadSchema", "outputSchema", "responsePayloadSchemas", "retryClasses", "gate", "status"}
    for identifier, row in agent_operations.items():
        missing = sorted(required_agent_operation_fields - row.keys())
        if missing:
            fail(f"agent operation {identifier} lacks fields: {', '.join(missing)}")
        if identifier in agent_operation_md:
            name, owner, mode, view, request_payload, effectful, durable, gate, status = agent_operation_md[identifier]
            expected=(row.get("name"),row.get("owner"),row.get("mode"),row.get("defaultView"),row.get("requestPayloadSchema"),"yes" if row.get("effectful") else "no","yes" if row.get("durable") else "no",row.get("gate"),row.get("status"))
            if expected != (name, owner, mode, view, request_payload, effectful, durable, gate, status):
                fail(f"machine and Markdown agent operation row disagree: {identifier}")
    if set(agent_doc.get("operationRefs", [])) != set(agent_operations):
        fail("agent abstraction operationRefs and agent operation registry disagree")
    if set(agent_contracts.get("publicOperationIds", [])) != set(agent_operations):
        fail("agent contract publicOperationIds and operation registry disagree")
    for identifier, row in agent_operations.items():
        if row.get("defaultView") not in {view.get("id") for view in load_json("architecture/agent_views.json").get("views", []) if isinstance(view, dict)}:
            fail(f"agent operation {identifier} references unknown default view: {row.get('defaultView')}")
        for capability in row.get("requiredCapabilities", []):
            if capability not in capability_ids:
                fail(f"agent operation {identifier} references unregistered capability: {capability}")

    frozen_registry_result = frozen_registry_checker.validate_frozen_registry(ROOT)
    if not frozen_registry_result.passed:
        for err in frozen_registry_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    capability_registry_result = capability_registry_checker.validate_capability_registry(ROOT)
    if not capability_registry_result.passed:
        for err in capability_registry_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    for error in media_hydration_profile_checker.validate_media_profile(ROOT):
        fail(error)

    knowledge_state_registry_result = knowledge_state_checker.validate_knowledge_state_registry(ROOT)
    if not knowledge_state_registry_result.passed:
        for err in knowledge_state_registry_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    provenance_registry_result = provenance_registry_checker.validate_provenance_registry(ROOT)
    if not provenance_registry_result.passed:
        for err in provenance_registry_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    provenance_wiring_result = provenance_registry_checker.validate_laundering_wiring(ROOT)
    if not provenance_wiring_result.passed:
        for err in provenance_wiring_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    device_adapter_registry_result = device_adapter_checker.validate_device_adapter_registry(ROOT)
    if not device_adapter_registry_result.passed:
        for err in device_adapter_registry_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    dependency_registry_result = dependency_registry_checker.validate_dependency_registry(ROOT)
    if not dependency_registry_result.passed:
        for err in dependency_registry_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    dependency_constitution_result = dependency_constitution_checker.validate_dependency_constitution(ROOT)
    if not dependency_constitution_result.passed:
        for err in dependency_constitution_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")

    robot_docs_result = robot_docs_checker.validate_robot_docs(ROOT)
    if not robot_docs_result.passed:
        for err in robot_docs_result.errors:
            fail(f"[{err.code}] {err.file_path} ({err.target}): {err.message}")



    agent_views = unique_rows(load_json("architecture/agent_views.json").get("views"), "id", "architecture/agent_views.json")
    agent_view_md = markdown_table_rows(
        "registries/AGENT_VIEWS.md",
        r"^\| `((?:AVIEW)-[A-Z0-9-]+)` \| `([^`]+)` \| `([^`]+)` \| .* \| ([0-9]+) \| ([0-9]+) \| `([^`]+)` \| `([^`]+)` \|$",
    )
    compare_ids(agent_views, agent_view_md, "agent view")
    required_agent_view_fields = {"name", "purpose", "targetTokens", "maximumTokens", "requiredSections", "owner", "gate", "status"}
    for identifier, row in agent_views.items():
        missing = sorted(required_agent_view_fields - row.keys())
        if missing:
            fail(f"agent view {identifier} lacks fields: {', '.join(missing)}")
        if identifier in agent_view_md:
            name, owner, target, maximum, gate, status = agent_view_md[identifier]
            if (row.get("name"),row.get("owner"),str(row.get("targetTokens")),str(row.get("maximumTokens")),row.get("gate"),row.get("status")) != (name,owner,target,maximum,gate,status):
                fail(f"machine and Markdown agent view row disagree: {identifier}")

    brief_view = agent_views.get("AVIEW-002", {})
    if brief_view.get("targetTokens") != 800 or brief_view.get("maximumTokens") != 1600:
        fail("AVIEW-002 brief must target 800 tokens with a 1,600-token hard maximum")

    if set(agent_contracts.get("publicViewIds", [])) != set(agent_views):
        fail("agent contract publicViewIds and view registry disagree")
    if set(agent_doc.get("viewRefs", [])) != set(agent_views):
        fail("agent abstraction viewRefs and view registry disagree")

    agent_operating_model = load_json("architecture/agent_operating_model.json")
    if agent_operating_model.get("primaryReadSurface") != "situation_capsule":
        fail("agent operating model must name situation_capsule as primary driver publication")
    response_composition = agent_operating_model.get("responseComposition", {})
    for key, expected in canonical_response_composition.items():
        if response_composition.get(key) != expected:
            fail(f"agent operating-model response composition mismatch for {key}: {response_composition.get(key)!r}")
    if response_composition.get("boundedMaterialization") != "ContextPack + SemanticCompressionReceipt":
        fail("agent operating model must name ContextPack + SemanticCompressionReceipt as bounded materialization")
    if response_composition.get("semanticPayload") != "AgentCognitiveEnvelope":
        fail("agent operating model must name AgentCognitiveEnvelope as the semantic payload")
    if response_composition.get("transportEnvelope") != "AgentResponseEnvelope":
        fail("agent operating model must name AgentResponseEnvelope as the transport envelope")
    if agent_operating_model.get("qualificationLane") != "QL-AGENT-001":
        fail("agent operating model must use QL-AGENT-001")
    if agent_operating_model.get("semanticProtocol") != "fss/1":
        fail("agent operating model must use semantic protocol fss/1")
    if set(agent_operating_model.get("knowledgeStateRefs", [])) != set(knowledge_states):
        fail("agent operating model knowledge-state references disagree with umbrella")
    if set(agent_operating_model.get("provenanceClassRefs", [])) != set(provenance_classes):
        fail("agent operating model provenance references disagree with umbrella")

    decisions = unique_rows(load_json("architecture/decision_cards.json").get("decisionFamily"), "id", "architecture/decision_cards.json")
    for identifier, row in decisions.items():
        for field in ("purpose", "hardClamp", "safeFallback", "promotion", "status"):
            if not isinstance(row.get(field), str) or not row[field]:
                fail(f"decision family {identifier} lacks {field}")
    if "DEC-AGENT-ROBUST-001" not in decisions:
        fail("agent robust-control WorldEnvelope decision card is missing")
    decision_doc_text = (ROOT / "docs/DECISION_CARDS_AND_EXPERIMENTS.md").read_text(encoding="utf-8")
    for identifier in sorted(identifier for identifier in decisions if identifier.startswith("DEC-AGENT-")):
        if f"`{identifier}`" not in decision_doc_text:
            fail(f"agent decision-card documentation lacks {identifier}")
    tests_text = (ROOT / "registries/TESTS.md").read_text(encoding="utf-8")
    slos_text = (ROOT / "registries/SLOS.md").read_text(encoding="utf-8")
    if "TEST-AGENT-WORLD-ENVELOPE-001" not in tests_text:
        fail("agent WorldEnvelope qualification family is missing")
    if "SLO-AGENT-ROBUSTNESS-001" not in slos_text:
        fail("agent WorldEnvelope robustness SLO is missing")

    check_slo_policy(ROOT)

    release_doc = load_json("architecture/release_qualification.json")
    lanes = unique_rows(release_doc.get("lanes"), "id", "architecture/release_qualification.json")
    lane_md = markdown_table_rows(
        "registries/QUALIFICATION_LANES.md",
        r"^\| `((?:QL)-[A-Z0-9-]+)` \| `([^`]+)` \| `([^`]+)` \| (.*?) \| `([^`]+)` \|$",
    )
    compare_ids(lanes, lane_md, "qualification lane")
    if release_doc.get("releaseAuthority") != "local_dsr":
        fail("release qualification authority must be local_dsr")
    if release_doc.get("hostedActionsRole") != "portable_supplementary_specification":
        fail("hosted workflow role must be portable_supplementary_specification")
    for identifier, row in lanes.items():
        if row.get("authority") != "local":
            fail(f"qualification lane is not locally authoritative: {identifier}")

    local_qualification = authority_toml("architecture/local_qualification.toml")
    required_local_values = {
        "authority": "local_dsr_receipt",
        "repository_entrypoint": "scripts/qualify.sh",
        "workflow_yaml_role": "portable_executable_specification_only",
        "github_hosted_required": False,
        "clean_snapshot_required": True,
        "exact_sibling_revision_closure": True,
        "locked_resolution": True,
        "offline_after_provisioning": True,
        "partial_target_matrix_may_publish": False,
        "download_and_verify_after_upload": True,
        "signing_separate_from_build": True,
    }
    for key, expected in required_local_values.items():
        if local_qualification.get(key) != expected:
            fail(f"local qualification policy mismatch for {key}")
    local_lane_ids = {row.get("id") for row in local_qualification.get("lane", []) if isinstance(row, dict)}
    if local_lane_ids != set(lanes):
        fail("local qualification TOML and release qualification JSON lane IDs disagree")

    dependency_constitution = authority_json("architecture/dependency_constitution.json")

    toolchain = load_toml("rust-toolchain.toml").get("toolchain", {})
    channel = toolchain.get("channel")
    if not isinstance(channel, str) or re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", channel) is None:
        fail("rust-toolchain.toml must pin one exact dated nightly")
    if toolchain.get("profile") != "minimal":
        fail("rust-toolchain.toml must use the minimal profile")
    for problem in policy_problems:
        fail(f"{problem.code}: {problem.message}")
    dependency_policy_consistency(dependency_constitution, local_qualification, toolchain, dependency_policy, dependency_authority.load_authority(ROOT))
    if cargo is None:
        cargo_policy(dependency_policy)
    else:
        cargo_errors, cargo_notes = cargo.result()
        errors.extend(cargo_errors)
        notes.extend(cargo_notes)

    model_runtime = load_json("architecture/model_runtime_registry.json")
    model_contracts = unique_rows(model_runtime.get("contracts"), "id", "architecture/model_runtime_registry.json")
    required_model_fields = {"owner", "schema", "invariant", "gate", "status"}
    for identifier, row in model_contracts.items():
        missing = sorted(required_model_fields - row.keys())
        if missing:
            fail(f"model runtime contract {identifier} lacks fields: {', '.join(missing)}")
    runtime = model_runtime.get("runtime", {})
    if runtime.get("productionLanguage") != "rust-2024" or runtime.get("asyncRuntime") != "asupersync":
        fail("model runtime registry must name Rust 2024 and Asupersync production execution")
    if runtime.get("unsafePolicy") != "forbid-without-exceptions" or runtime.get("foreignRuntimePolicy") != "laboratory-oracle-only":
        fail("model runtime registry violates unsafe/foreign-runtime constitution")

    topology = load_json("architecture/crate_topology.json")
    crate_names: set[str] = set()
    crate_status: dict[str, str] = {}
    for layer in topology.get("layers", []):
        if not isinstance(layer, dict):
            fail("crate topology layer is not an object")
            continue
        for crate in layer.get("crates", []):
            if not isinstance(crate, dict):
                fail("crate topology entry is not an object")
                continue
            name = crate.get("name")
            if not isinstance(name, str):
                fail("crate topology entry lacks name")
                continue
            if name in crate_names:
                fail(f"duplicate crate topology name: {name}")
            crate_names.add(name)
            status = crate.get("status")
            if status not in {"skeleton", "planned", "implemented", "qualified"}:
                fail(f"crate topology has invalid status for {name}: {status!r}")
            else:
                crate_status[name] = status
            if crate.get("unsafe") != "forbid":
                fail(f"crate topology does not forbid unsafe: {name}")
    root_cargo = load_toml("Cargo.toml")
    actual_workspace_names: set[str] = set()
    for member in root_cargo.get("workspace", {}).get("members", []):
        if not isinstance(member, str):
            continue
        manifest = ROOT / member / "Cargo.toml"
        if manifest.is_file():
            name = load_toml(f"{member}/Cargo.toml").get("package", {}).get("name")
            if isinstance(name, str):
                actual_workspace_names.add(name)
    for name in sorted(actual_workspace_names - crate_names):
        fail(f"workspace crate absent from crate topology: {name}")
    for name in sorted(actual_workspace_names):
        if crate_status.get(name) not in {"skeleton", "implemented", "qualified"}:
            fail(f"workspace crate is not marked present in crate topology: {name}")

    schema_registry_text = (ROOT / "registries/SCHEMAS.md").read_text(encoding="utf-8")
    schema_rows = re.findall(
        r"^\| `((?:SCHEMA)-[A-Z0-9-]+)` \| `([^`]+)` \| `([^`]+)` \|",
        schema_registry_text,
        flags=re.MULTILINE,
    )
    schema_rules = {
        row["id"]: row["rule"]
        for row in schema_validate.parse_schemas_md(ROOT / "registries/SCHEMAS.md")
    }
    registered_schema_files: set[str] = set()
    for stable_id, schema_name, relative in schema_rows:
        if not relative.startswith("schemas/"):
            continue
        registered_schema_files.add(relative)
        schema_path = ROOT / relative
        if not schema_path.is_file():
            fail(f"{stable_id} references missing schema: {relative}")
            continue
        schema = load_json(relative)
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            fail(f"{stable_id} does not declare JSON Schema Draft 2020-12")
        # A oneOf union of local $defs (e.g. result | refusal) is checked per branch.
        defs = schema.get("$defs", {})
        branches = [
            defs.get(str(b.get("$ref", "")).removeprefix("#/$defs/"), {})
            for b in schema.get("oneOf", [])
            if isinstance(b, dict)
        ] if schema.get("type") is None and isinstance(schema.get("oneOf"), list) else []
        if schema.get("type") != "object" and not (
            branches and all(b.get("type") == "object" for b in branches)
        ):
            fail(f"{stable_id} top-level schema type must be object")

        error = schema_validate.registered_identity_error(schema, schema_name, schema_rules.get(stable_id, ""))
        if error:
            pointer, message = error
            fail(f"{stable_id} {pointer}: {message}")
        if not str(schema.get("$id", "")).endswith("/" + Path(relative).name):
            fail(f"{stable_id} has a nonmatching $id")
    actual_schema_files = {path.relative_to(ROOT).as_posix() for path in source_files(".json") if path.parent == ROOT / "schemas"}
    if registered_schema_files != actual_schema_files:
        for relative in sorted(actual_schema_files - registered_schema_files):
            fail(f"schema file missing from registry: {relative}")
        for relative in sorted(registered_schema_files - actual_schema_files):
            fail(f"schema registry lists unknown file: {relative}")

    registered_schema_names = {schema_name for _, schema_name, _ in schema_rows}
    for identifier, row in agent_operations.items():
        if row.get("inputSchema") != "fss.agent_request_envelope.v1":
            fail(f"agent operation {identifier} must use the universal request envelope")
        if row.get("outputSchema") != "fss.agent_response_envelope.v1":
            fail(f"agent operation {identifier} must use the universal response envelope")
        if row.get("inputSchema") not in registered_schema_names:
            fail(f"agent operation {identifier} input schema is not registered: {row.get('inputSchema')}")
        if row.get("outputSchema") not in registered_schema_names:
            fail(f"agent operation {identifier} output schema is not registered: {row.get('outputSchema')}")
        if row.get("requestPayloadSchema") not in registered_schema_names:
            fail(f"agent operation {identifier} request payload schema is not registered: {row.get('requestPayloadSchema')}")
        response_payloads = row.get("responsePayloadSchemas")
        if not isinstance(response_payloads, list) or not response_payloads:
            fail(f"agent operation {identifier} must declare at least one response payload schema")
        else:
            for schema_name in response_payloads:
                if schema_name not in registered_schema_names:
                    fail(f"agent operation {identifier} response payload schema is not registered: {schema_name}")
    for object_name, schema_name in agent_contracts.get("semanticObjects", {}).items():
        if schema_name not in registered_schema_names:
            fail(f"agent semantic object {object_name} references unregistered schema: {schema_name}")

    expected_envelope_objects = {
        "ContractBasis": "fss.agent_contract_basis.v1",
        "AgentRequestEnvelope": "fss.agent_request_envelope.v1",
        "AgentResponseEnvelope": "fss.agent_response_envelope.v1",
        "AgentCognitiveEnvelope": "fss.agent_cognitive_envelope.v1",
        "AgentSessionCapsule": "fss.agent_session_capsule.v1",
        "WorldEnvelope": "fss.agent_world_envelope.v1",
    }
    for object_name, schema_name in expected_envelope_objects.items():
        if agent_contracts.get("semanticObjects", {}).get(object_name) != schema_name:
            fail(f"agent semantic object {object_name} must map to {schema_name}")
    for legacy_name in ("RequestEnvelope", "ResponseEnvelope", "CognitiveEnvelope", "AgentWorkspaceRevision"):
        if legacy_name in agent_contracts.get("semanticObjects", {}):
            fail(f"agent semantic object registry still contains legacy alias: {legacy_name}")

    contract_basis_schema = load_json("schemas/agent_contract_basis.v1.json")
    required_contract_basis = {
        "semanticProtocol", "schemaCatalogDigest", "ontologyGenerationId",
        "operationRegistryDigest", "viewRegistryDigest", "capabilityRegistryDigest",
        "errorRegistryDigest", "costRegistryDigest", "producerReleaseId",
    }
    if not required_contract_basis.issubset(set(contract_basis_schema.get("required", []))):
        fail("ContractBasis lacks one or more canonical registry/release identities")
    if contract_basis_schema.get("properties", {}).get("semanticProtocol", {}).get("const") != "fss/1":
        fail("ContractBasis must freeze semantic protocol fss/1")

    request_schema = load_json("schemas/agent_request_envelope.v1.json")
    response_schema = load_json("schemas/agent_response_envelope.v1.json")
    universal_request_fields = {
        "contractBasis", "operationId", "requestId", "principalId", "sessionId",
        "missionId", "inputAnchor", "expectedWorkspaceRevision", "viewId", "targetUris",
        "payloadSchema", "payload", "budget", "deadlineNs", "requestedCapabilities",
        "requestedPrivacyProjection", "idempotencyKey", "continuation",
        "expectedDecisionFingerprint", "maxHydrationLevel", "acceptCompression", "taint",
    }
    if not universal_request_fields.issubset(set(request_schema.get("required", []))):
        fail("AgentRequestEnvelope lacks canonical identity/basis/budget/authority/payload fields")
    if request_schema.get("properties", {}).get("contractBasis", {}).get("$ref") != "agent_contract_basis.v1.json":
        fail("AgentRequestEnvelope must reuse ContractBasis")
    universal_response_fields = {
        "contractBasis", "operationId", "requestId", "responseRevision", "principalId",
        "sessionId", "missionId", "inputAnchor", "outputAnchor", "workspaceRevision",
        "effectiveViewId", "effectiveCapabilities", "effectivePrivacyProjection", "outcome",
        "taskState", "errorId", "payloadSchema", "payload", "payloadDigest",
        "epistemicState", "completeness", "budgets", "proofPointers", "affordances",
        "decisionFingerprint", "continuation", "recoveryClass", "safeRetry",
        "resnapshotRequired", "executionBoundary",
    }
    if not universal_response_fields.issubset(set(response_schema.get("required", []))):
        fail("AgentResponseEnvelope lacks canonical basis/lifecycle/effect/recovery/payload fields")
    if response_schema.get("properties", {}).get("contractBasis", {}).get("$ref") != "agent_contract_basis.v1.json":
        fail("AgentResponseEnvelope must reuse ContractBasis")

    canonical_knowledge_names = [row.get("name") for row in knowledge_states.values()]
    cognitive_schema = load_json("schemas/agent_cognitive_envelope.v1.json")
    proposition_states = cognitive_schema.get("properties", {}).get("epistemic", {}).get("properties", {}).get("propositions", {}).get("items", {}).get("properties", {}).get("state", {}).get("enum")
    if proposition_states != canonical_knowledge_names:
        fail("agent cognitive-envelope proposition states disagree with knowledge-state registry")
    next_action_ref = cognitive_schema.get("properties", {}).get("nextActions", {}).get("items", {}).get("$ref")
    if next_action_ref != "agent_affordance.v1.json":
        fail("agent cognitive envelope must reuse the registered AgentAffordance schema")
    for field in ("operationId", "viewId"):
        if field not in cognitive_schema.get("required", []):
            fail(f"agent cognitive envelope must require {field}")

    situation_schema = load_json("schemas/situation_capsule.v1.json")
    required_situation_fields = {
        "situationFrame", "obligations", "resourceState", "affordances",
        "contextPack", "compressionReceipt", "validity", "decisionFingerprint",
    }
    missing_situation_fields = sorted(required_situation_fields - set(situation_schema.get("required", [])))
    if missing_situation_fields:
        fail("SituationCapsule lacks required linked objects: " + ", ".join(missing_situation_fields))

    world_envelope_schema = load_json("schemas/agent_world_envelope.v1.json")
    required_world_fields = {
        "nominalClaimIds", "certifiedCoreClaimIds", "certifiedAbsences",
        "materialAlternativeWorlds", "adversarialResiduals", "commonInvariants",
        "unresolvedDimensions", "collapseAffordanceIds", "coverageBoundaryHandles",
        "selectionWitness", "digest",
    }
    missing_world_fields = sorted(required_world_fields - set(world_envelope_schema.get("required", [])))
    if missing_world_fields:
        fail("WorldEnvelope lacks required evidence/possibility fields: " + ", ".join(missing_world_fields))
    situation_frame_schema = load_json("schemas/agent_situation_frame.v1.json")
    if "worldEnvelope" not in situation_frame_schema.get("required", []):
        fail("SituationFrame must require WorldEnvelope")
    if situation_frame_schema.get("properties", {}).get("worldEnvelope", {}).get("$ref") != "agent_world_envelope.v1.json":
        fail("SituationFrame worldEnvelope must reuse the registered WorldEnvelope schema")
    if "controlEnvelope" not in situation_schema.get("required", []):
        fail("SituationCapsule must require the categorized control envelope")
    required_situation_refs = {
        "situationFrame": "agent_situation_frame.v1.json",
        "contextPack": "semantic_context_pack.v1.json",
        "compressionReceipt": "semantic_compression_receipt.v1.json",
    }
    for field, expected_ref in required_situation_refs.items():
        if situation_schema.get("properties", {}).get(field, {}).get("$ref") != expected_ref:
            fail(f"SituationCapsule {field} must reuse {expected_ref}")
    control_schema = situation_schema.get("properties", {}).get("controlEnvelope", {})
    required_control_fields = {
        "robustAffordanceIds", "conditionalAffordanceIds",
        "informationGatheringAffordanceIds", "waitAffordanceIds",
        "blockedAffordanceIds", "robustInvariants", "branchConditions", "envelopeDigest",
    }
    if not required_control_fields.issubset(set(control_schema.get("required", []))):
        fail("SituationCapsule controlEnvelope lacks canonical control classifications")

    affordance_schema = load_json("schemas/agent_affordance.v1.json")
    required_affordance_robustness = {"worldEnvelopeId", "robustnessClass", "compatibleWorldIds", "unsafeWorldIds"}
    if not required_affordance_robustness.issubset(set(affordance_schema.get("required", []))):
        fail("AgentAffordance must bind its WorldEnvelope and robustness/unsafe-world classification")
    control_plan_schema = load_json("schemas/agent_control_plan.v1.json")
    if "worldEnvelopeDigest" not in control_plan_schema.get("required", []):
        fail("ControlPlan must bind an exact WorldEnvelope digest")
    plan_step = control_plan_schema.get("properties", {}).get("steps", {}).get("items", {})
    if not {"robustnessClass", "supportedWorldIds", "unsafeWorldIds"}.issubset(set(plan_step.get("required", []))):
        fail("ControlPlan steps must declare belief-space robustness and unsafe worlds")

    known_irreversible = [row.get("name") for row in knowledge_states.values() if row.get("mayAuthorizeIrreversibleEffect") is True]
    if known_irreversible != ["known"]:
        fail("only known propositions may authorize an irreversible effect premise")
    for identifier, row in knowledge_states.items():
        for field in ("maySupportPlanning", "mayAuthorizeIrreversibleEffect", "requiresExplicitAssumptions"):
            if not isinstance(row.get(field), bool):
                fail(f"knowledge state {identifier} lacks boolean {field}")

    validate_local_json_schema_refs(actual_schema_files)

    # Basic JSON-Schema self-validation when the optional validator is already available.
    try:
        import jsonschema  # type: ignore
    except ImportError:
        notes.append("jsonschema package unavailable; Draft 2020-12 meta-schema validation skipped")
    else:
        for relative in sorted(actual_schema_files):
            schema = load_json(relative)
            try:
                jsonschema.Draft202012Validator.check_schema(schema)
            except Exception as exc:
                fail(f"invalid Draft 2020-12 schema {relative}: {exc}")

    stable_pattern = re.compile(
        r"\b(?:INV|GOAL|NONGOAL|CAP|EFFECT|ERR|SCHEMA|ADR|WP|GATE|TEST|SLO|RISK|OPEN|INT|COST|SEC|PRIV|FORMAL|NEG|FSS|LAB|ADP|MOD|ALG|PUB|DEC|DEP|REL|FMT|TRACE|ATP|IMP|QL|MODEL|XFER|GRAPH|AGT|AOP|AVIEW|KSTATE|PROV)(?:-[A-Z0-9]+)*-[0-9]{3}\b"
    )
    stable_ids: set[str] = set()
    for path in source_files(".md"):
        stable_ids.update(stable_pattern.findall(path.read_text(encoding="utf-8")))

    canonical_mirror_policy()
    resolve_markdown_links()
    workflow_policy()
    qualify_offline_policy()
    qualify_doctest_policy()
    diagnostic_policy()
    if domains is None:
        _domain_and_receipt_checks()
    else:
        domain_errors, domain_notes = domains.result()
        errors.extend(domain_errors)
        notes.extend(domain_notes)

    manifest_entries = 0 if args.skip_manifest else validate_manifest()

    if errors:
        print("policy check failed", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        for note in notes:
            print(f"note: {note}", file=sys.stderr)
        return 1

    print(
        "policy check passed: "
        f"{len(json_files)} JSON files, {len(toml_files)} TOML files, "
        f"{len(stable_ids)} stable IDs, {len(invariants)} invariants, "
        f"{len(imports)} imports, {len(algorithms)} graph algorithms, "
        f"{len(publications)} publication primitives, {len(agent_doc['layers'])} agent layers, "
        f"{len(agent_operations)} agent operations, {len(agent_views)} agent views, {len(lanes)} local lanes, "
        f"{manifest_entries} manifest entries"
    )
    for note in notes:
        print(f"note: {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
