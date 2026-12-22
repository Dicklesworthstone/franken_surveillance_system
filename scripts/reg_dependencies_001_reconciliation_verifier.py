#!/usr/bin/env python3
"""REG-DEPENDENCIES-001 (fss-x4a.30.88): Reconcile dependency constitution classes registry row by row.

Builds and verifies the deterministic aggregate coverage manifest uniting:
  - All 5 embedded 2026-08-31 snapshot rows (`DEP-OWNED-001`, `DEP-FUND-001`,
    `DEP-LAB-001`, `DEP-ORACLE-001`, `DEP-EXCEPTION-001`) plus the versioned v2
    expansion (`DEP-CLOSURE-001`) in `architecture/dependencies.json` and
    `registries/DEPENDENCIES.md`;
  - All 5 dependency classes (`DEP-CLASS-F0..F4`) in
    `architecture/dependency_constitution.json` and byte-identical mirrors
    `DEPENDENCY_CONSTITUTION.md` / `docs/DEPENDENCY_CONSTITUTION.md`;
  - All 10 constitutional invariants (`DEP-INV-001..010`) with resolved on-disk
    verifiers, unit/adversarial test suites, and E2E scripts;
  - Allowlist invariants (`architecture/dependency_allowlist.toml`), including
    exact family/project bijection, disjoint laboratory-oracle row split, and
    verification of the ADR-0015 resolution of `fss-ndxis` alongside pending decisions;
  - Live execution of `scripts/dependency_registry_checker.py` (optional skip in
    synthetic fixtures) and root-last 6-file proof bundle publication + offline
    `verify-bundle`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dependency_authority  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA = "fss.reg_dependencies_001_report.v1"
BUNDLE_SCHEMA = "fss.reg_dependencies_001_bundle.v1"
EVENT_SCHEMA = "fss.reg_dependencies_001_event.v1"
COVERAGE_SCHEMA = "fss.reg_dependencies_001_coverage_manifest.v1"
DIGESTS_SCHEMA = "fss.reg_dependencies_001_cross_registry_digests.v1"
VERIFIER_GENERATION = "fss-reg-dependencies-001-verifier:v2"

# The decision is historical. Pin the accepted document and the exact scope
# of its allowlist record, independently of later closure version updates.
ADR_0015_SHA256 = "sha256:cb4f9882e9d71428ed86ab64e5a09dadf2c841f00da35fc0d4d4570c37601f9a"
NDXIS_RESOLUTION_SHA256 = "sha256:ab987538a9f2bbf2f78ff0dba8ec629eb252c8df6c09317ec99d95ae70e0f5e2"

CONTRACT_BASIS = {
    "stableId": "REG-DEPENDENCIES-001",
    "beadId": "fss-x4a.30.88",
    "title": "Reconcile dependency constitution classes registry row by row",
    "authoritativeRegistry": "architecture/dependencies.json",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "humanMirrorRegistry": "registries/DEPENDENCIES.md",
    "humanMirrorConstitution": "DEPENDENCY_CONSTITUTION.md",
    "qualificationLane": "QL-POLICY-001",
    "gateId": "GATE-000",
}

EMBEDDED_SNAPSHOT_ROW_IDS: tuple[str, ...] = (
    "DEP-OWNED-001",
    "DEP-FUND-001",
    "DEP-LAB-001",
    "DEP-ORACLE-001",
    "DEP-EXCEPTION-001",
)
EXPECTED_ACTIVE_V2_ROW_IDS: tuple[str, ...] = EMBEDDED_SNAPSHOT_ROW_IDS + ("DEP-CLOSURE-001",)
EXPECTED_CLASS_IDS: tuple[str, ...] = (
    "DEP-CLASS-F0",
    "DEP-CLASS-F1",
    "DEP-CLASS-F2",
    "DEP-CLASS-F3",
    "DEP-CLASS-F4",
)
EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"DEP-INV-{i:03d}" for i in range(1, 11))

CLASS_ARTIFACT_MATRIX: dict[str, dict[str, Any]] = {
    "DEP-CLASS-F0": {
        "beadId": "fss-x4a.30.88.16",
        "name": "rust-language-and-stdlib",
        "admission": "constitutional",
        "verifier": "scripts/dep_class_f0_rust_language_stdlib_verifier.py",
        "tests": "tests/test_dep_class_f0.py",
        "e2e": "scripts/e2e/dep_class_f0_rust_language_stdlib.sh",
        "lane": "QL-POLICY-001",
    },
    "DEP-CLASS-F1": {
        "beadId": "fss-x4a.30.88.17",
        "name": "asupersync",
        "admission": "INT-AS-001",
        "verifier": "scripts/dep_class_f1_verifier.py",
        "tests": "tests/test_dep_class_f1_asupersync.py",
        "e2e": "scripts/e2e/dep_class_f1_asupersync.sh",
        "lane": "QL-POLICY-001",
    },
    "DEP-CLASS-F2": {
        "beadId": "fss-x4a.30.88.18",
        "name": "franken-suite",
        "admission": "per-mechanism-import-gate",
        "verifier": "scripts/dep_class_f2_verifier.py",
        "tests": "tests/test_dep_class_f2_franken_suite.py",
        "e2e": "scripts/e2e/dep_class_f2_franken_suite.sh",
        "lane": "QL-POLICY-001",
    },
    "DEP-CLASS-F3": {
        "beadId": "fss-x4a.30.88.19",
        "name": "fundamental-rust-data-shape",
        "admission": "DEP-record-and-transitive-audit",
        "verifier": "scripts/dep_class_f3_verifier.py",
        "tests": "tests/test_dep_class_f3_fundamental.py",
        "e2e": "scripts/e2e/dep_class_f3_fundamental.sh",
        "lane": "QL-POLICY-001",
    },
    "DEP-CLASS-F4": {
        "beadId": "fss-x4a.30.88.20",
        "name": "laboratory-oracle",
        "admission": "non-production-quarantine-only",
        "verifier": "scripts/dep_class_f4_verifier.py",
        "tests": "tests/test_dep_class_f4_laboratory_oracle.py",
        "e2e": "scripts/e2e/dep_class_f4_laboratory_oracle.sh",
        "lane": "QL-POLICY-001",
    },
}

INVARIANT_ARTIFACT_MATRIX: dict[str, dict[str, str]] = {
    "DEP-INV-001": {
        "beadId": "fss-x4a.30.88.6",
        "verifier": "scripts/dep_inv_001_async_semantics_verifier.py",
        "tests": "tests/test_dep_inv_001_async_semantics.py",
        "e2e": "scripts/e2e/dep_inv_001_async_semantics.sh",
    },
    "DEP-INV-002": {
        "beadId": "fss-x4a.30.88.7",
        "verifier": "scripts/dep_inv_002_one_shipping_language_verifier.py",
        "tests": "tests/test_dep_inv_002_one_shipping_language.py",
        "e2e": "scripts/e2e/dep_inv_002_one_shipping_language.sh",
    },
    "DEP-INV-003": {
        "beadId": "fss-x4a.30.88.8",
        "verifier": "scripts/dependency_audit.py",
        "tests": "tests/test_dependency_audit.py",
        "e2e": "scripts/e2e/dep_class_f0_rust_language_stdlib.sh",
    },
    "DEP-INV-004": {
        "beadId": "fss-x4a.30.88.9",
        "verifier": "scripts/dep_inv_004_no_runtime_acquisition_verifier.py",
        "tests": "tests/test_dep_inv_004_no_runtime_acquisition.py",
        "e2e": "scripts/e2e/dep_inv_004_no_runtime_acquisition.sh",
    },
    "DEP-INV-005": {
        "beadId": "fss-x4a.30.88.10",
        "verifier": "scripts/dep_inv_005_no_ambient_authority_verifier.py",
        "tests": "tests/test_dep_inv_005_no_ambient_authority.py",
        "e2e": "scripts/e2e/dep_inv_005_no_ambient_authority.sh",
    },
    "DEP-INV-006": {
        "beadId": "fss-x4a.30.88.11",
        "verifier": "scripts/dep_inv_006_exact_sibling_closure_verifier.py",
        "tests": "tests/test_dep_inv_006_exact_sibling_closure.py",
        "e2e": "scripts/e2e/dep_inv_006_exact_sibling_closure.sh",
    },
    "DEP-INV-007": {
        "beadId": "fss-x4a.30.88.12",
        "verifier": "scripts/dep_inv_007_transitive_graph_verifier.py",
        "tests": "tests/test_dep_inv_007_transitive_graph.py",
        "e2e": "scripts/e2e/dep_inv_007_transitive_graph.sh",
    },
    "DEP-INV-008": {
        "beadId": "fss-x4a.30.88.13",
        "verifier": "scripts/dep_inv_008_lab_oracle_quarantine_verifier.py",
        "tests": "tests/test_dep_inv_008_lab_oracle_quarantine.py",
        "e2e": "scripts/e2e/dep_inv_008_lab_oracle_quarantine.sh",
    },
    "DEP-INV-009": {
        "beadId": "fss-x4a.30.88.14",
        "verifier": "scripts/dep_inv_009_explicit_degradation_verifier.py",
        "tests": "tests/test_dep_inv_009_explicit_degradation.py",
        "e2e": "scripts/e2e/dep_inv_009_explicit_degradation.sh",
    },
    "DEP-INV-010": {
        "beadId": "fss-x4a.30.88.15",
        "verifier": "scripts/dep_inv_010_optimization_authority_verifier.py",
        "tests": "tests/test_dep_inv_010_optimization_authority.py",
        "e2e": "scripts/e2e/dep_inv_010_optimization_authority.sh",
    },
}

ROW_BEAD_MAP: dict[str, str] = {
    "DEP-OWNED-001": "fss-x4a.30.88.1",
    "DEP-FUND-001": "fss-x4a.30.88.2",
    "DEP-LAB-001": "fss-x4a.30.88.3",
    "DEP-ORACLE-001": "fss-x4a.30.88.4",
    "DEP-EXCEPTION-001": "fss-x4a.30.88.5",
    "DEP-CLOSURE-001": "fss-x4a.30.88",
}

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)


def sha256_bytes(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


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
        return {redact_text(str(k)): redact_obj(v) for k, v in obj.items()}
    return obj


def _add_finding(
    findings: list[dict[str, Any]],
    code: str,
    where: str,
    detail: str,
    remediation: str,
    *,
    expected: str | None = None,
    actual: str | None = None,
) -> None:
    entry: dict[str, Any] = {
        "code": code,
        "where": redact_text(where),
        "detail": redact_text(detail),
        "remediation": redact_text(remediation),
    }
    if expected is not None:
        entry["expected"] = redact_text(expected)
    if actual is not None:
        entry["actual"] = redact_text(actual)
    findings.append(entry)


def _check_regular_file(repo_root: Path, rel: str, findings: list[dict[str, Any]], code: str) -> Path | None:
    p = repo_root / rel
    if p.is_symlink():
        _add_finding(
            findings,
            "ERR-REG-DEP-001-SYMLINK-INPUT-001",
            rel,
            f"Input artifact '{rel}' is a symlink; authoritative artifacts must be regular files.",
            f"Replace symlink '{rel}' with a regular versioned file.",
            expected="regular_file",
            actual="symlink",
        )
        return None
    if not p.is_file():
        _add_finding(
            findings,
            code,
            rel,
            f"Required artifact missing: {rel}",
            f"Restore {rel}.",
            expected="present",
            actual="missing",
        )
        return None
    return p


def reconcile_registries(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    check_artifact_files: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    required_files = {
        "dependenciesJson": "architecture/dependencies.json",
        "dependenciesMd": "registries/DEPENDENCIES.md",
        "dependencyConstitutionJson": "architecture/dependency_constitution.json",
        "rootConstitutionMd": "DEPENDENCY_CONSTITUTION.md",
        "docsConstitutionMd": "docs/DEPENDENCY_CONSTITUTION.md",
        "dependencyAllowlistToml": "architecture/dependency_allowlist.toml",
        "adr0015": "docs/adr/ADR-0015-asupersync-closure-and-mechanism-owned-f3-admission.md",
        "frankenImportsJson": "architecture/franken_imports.json",
        "crateTopologyJson": "architecture/crate_topology.json",
    }

    digests: dict[str, Any] = {
        "schema": DIGESTS_SCHEMA,
        "files": {},
        "registryFreezeDigest": None,
        "constitutionFreezeDigest": None,
        "pendingOwnerDecisions": {},
        "resolvedOwnerDecisions": {},
    }
    coverage: dict[str, Any] = {
        "schema": COVERAGE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "embeddedSnapshotRowIds": list(EMBEDDED_SNAPSHOT_ROW_IDS),
        "versionedExpansions": ["DEP-CLOSURE-001"],
        "registryRows": [],
        "constitutionClasses": [],
        "constitutionalInvariants": [],
        "allowlistInvariants": {},
        "negativeControls": {},
    }

    resolved_paths: dict[str, Path] = {}
    for key, rel in required_files.items():
        p = _check_regular_file(repo_root, rel, findings, "ERR-REG-DEP-001-MISSING-AUTHORITY-001")
        if p is None:
            return coverage, digests
        resolved_paths[key] = p
        digests["files"][key] = sha256_file(p)

    # 1. Byte-identical root and docs constitution mirrors
    root_md_bytes = resolved_paths["rootConstitutionMd"].read_bytes()
    docs_md_bytes = resolved_paths["docsConstitutionMd"].read_bytes()
    if root_md_bytes != docs_md_bytes:
        _add_finding(
            findings,
            "ERR-REG-DEP-001-CONSTITUTION-MIRROR-DRIFT-001",
            "DEPENDENCY_CONSTITUTION.md",
            "Root DEPENDENCY_CONSTITUTION.md and docs/DEPENDENCY_CONSTITUTION.md diverge.",
            "Synchronize both Markdown constitution mirrors byte-for-byte.",
            expected="byte_identical",
            actual="diverged",
        )
    const_md_text = root_md_bytes.decode("utf-8", errors="replace")
    deps_md_text = resolved_paths["dependenciesMd"].read_text(encoding="utf-8", errors="replace")

    # 2. Parse authoritative machine JSON/TOML files
    try:
        deps_doc = json.loads(resolved_paths["dependenciesJson"].read_text(encoding="utf-8"))
        const_doc = json.loads(resolved_paths["dependencyConstitutionJson"].read_text(encoding="utf-8"))
        allow_doc = tomllib.loads(resolved_paths["dependencyAllowlistToml"].read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-REG-DEP-001-PARSE-ERROR-001",
            "architecture/",
            f"Failed to parse machine dependency authority files: {exc}",
            "Repair malformed JSON/TOML in architecture/.",
        )
        return coverage, digests

    shape_errors = []
    dependency_authority.validate_shape(
        allow_doc, dependency_authority.ALLOWLIST_SPEC, required_files["dependencyAllowlistToml"], "#", shape_errors
    )
    if shape_errors:
        _add_finding(
            findings, "ERR-REG-DEP-001-PARSE-ERROR-001", required_files["dependencyAllowlistToml"],
            "Invalid dependency allowlist structure.", "Repair the allowlist using dependency_authority.ALLOWLIST_SPEC.",
        )
        return coverage, digests

    digests["registryFreezeDigest"] = deps_doc.get("freezeDigest")
    digests["constitutionFreezeDigest"] = const_doc.get("freezeDigest")

    # Verify DEPENDENCIES.md mirror carries exact same schema, generation, and freezeDigest
    for field in ("schema", "generation", "freezeDigest"):
        val = str(deps_doc.get(field, ""))
        if f"| `{field}` | `{val}` |" not in deps_md_text:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-REGISTRY-MIRROR-HEADER-DRIFT-001",
                f"registries/DEPENDENCIES.md#{field}",
                f"registries/DEPENDENCIES.md does not match architecture/dependencies.json {field}={val!r}.",
                "Re-sync registries/DEPENDENCIES.md metadata table with architecture/dependencies.json.",
                expected=val,
                actual="missing_or_diverged",
            )

    # 3. Validate DEP-CLASS-F0..F4 rows (no duplicates, exact wording, exact MD binding, artifacts on disk)
    raw_classes = const_doc.get("classes", [])
    seen_class_ids: list[str] = []
    class_map: dict[str, dict[str, Any]] = {}
    for c in raw_classes:
        if not isinstance(c, dict) or not c.get("id"):
            _add_finding(
                findings,
                "ERR-REG-DEP-001-MALFORMED-CLASS-ROW-001",
                "architecture/dependency_constitution.json#classes",
                f"Malformed class row: {c!r}",
                "Fix architecture/dependency_constitution.json#classes.",
            )
            continue
        cid = str(c["id"])
        if cid in class_map:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-DUPLICATE-CLASS-ID-001",
                f"architecture/dependency_constitution.json#{cid}",
                f"Duplicate dependency class ID '{cid}'.",
                "Ensure every DEP-CLASS-F* ID appears exactly once.",
                expected="unique",
                actual=cid,
            )
        seen_class_ids.append(cid)
        class_map[cid] = c

    if set(class_map.keys()) != set(EXPECTED_CLASS_IDS):
        _add_finding(
            findings,
            "ERR-REG-DEP-001-CLASS-SET-MISMATCH-001",
            "architecture/dependency_constitution.json#classes",
            f"Expected exact class IDs {list(EXPECTED_CLASS_IDS)}, found {sorted(class_map.keys())}.",
            "Restore exact DEP-CLASS-F0..F4 without silent deletion or renumbering.",
            expected=str(list(EXPECTED_CLASS_IDS)),
            actual=str(sorted(class_map.keys())),
        )

    for cid in EXPECTED_CLASS_IDS:
        meta = CLASS_ARTIFACT_MATRIX[cid]
        row = class_map.get(cid)
        if row is not None:
            if row.get("name") != meta["name"] or row.get("admission") != meta["admission"]:
                _add_finding(
                    findings,
                    "ERR-REG-DEP-001-CLASS-SEMANTICS-DRIFT-001",
                    f"architecture/dependency_constitution.json#{cid}",
                    f"Class {cid} semantics drifted: {row!r}",
                    f"Restore name={meta['name']!r}, admission={meta['admission']!r}.",
                    expected=f"{meta['name']}/{meta['admission']}",
                    actual=f"{row.get('name')}/{row.get('admission')}",
                )
        expected_binding = f"Machine row: `{cid}` · name `{meta['name']}` · admission `{meta['admission']}`"
        if expected_binding not in const_md_text:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-CLASS-MD-BINDING-MISSING-001",
                f"DEPENDENCY_CONSTITUTION.md#{cid}",
                f"Missing exact machine row binding for {cid} in DEPENDENCY_CONSTITUTION.md.",
                f"Restore `{expected_binding}`.",
                expected=expected_binding,
                actual="missing",
            )
        if check_artifact_files:
            for field_name in ("verifier", "tests", "e2e"):
                _check_regular_file(repo_root, meta[field_name], findings, "ERR-REG-DEP-001-CLASS-ARTIFACT-MISSING-001")
        coverage["constitutionClasses"].append({
            "id": cid,
            "name": meta["name"],
            "admission": meta["admission"],
            "beadId": meta["beadId"],
            "verifier": meta["verifier"],
            "tests": meta["tests"],
            "e2e": meta["e2e"],
            "qualificationLane": meta["lane"],
        })

    # 4. Validate all registry rows in architecture/dependencies.json (no duplicates, all 5 embedded + v2 closure)
    raw_rows = deps_doc.get("dependencies", [])
    row_map: dict[str, dict[str, Any]] = {}
    for r in raw_rows:
        if not isinstance(r, dict) or not r.get("id"):
            _add_finding(
                findings,
                "ERR-REG-DEP-001-MALFORMED-REGISTRY-ROW-001",
                "architecture/dependencies.json#dependencies",
                f"Malformed dependency registry row: {r!r}",
                "Fix architecture/dependencies.json#dependencies.",
            )
            continue
        rid = str(r["id"])
        if rid in row_map:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-DUPLICATE-ROW-ID-001",
                f"architecture/dependencies.json#{rid}",
                f"Duplicate dependency registry row ID '{rid}'.",
                "Ensure every DEP-* row ID appears exactly once.",
                expected="unique",
                actual=rid,
            )
        row_map[rid] = r

    missing_embedded = [rid for rid in EMBEDDED_SNAPSHOT_ROW_IDS if rid not in row_map]
    if missing_embedded:
        _add_finding(
            findings,
            "ERR-REG-DEP-001-MISSING-EMBEDDED-ROW-001",
            "architecture/dependencies.json",
            f"Embedded 2026-08-31 snapshot row(s) missing: {missing_embedded}.",
            "Restore deleted rows or record explicit tombstones without silent deletion.",
            expected=str(list(EMBEDDED_SNAPSHOT_ROW_IDS)),
            actual=str(sorted(row_map.keys())),
        )

    unknown_rows = sorted(set(row_map.keys()) - set(EXPECTED_ACTIVE_V2_ROW_IDS))
    if unknown_rows:
        _add_finding(
            findings,
            "ERR-REG-DEP-001-UNACCOUNTED-ROW-ID-001",
            "architecture/dependencies.json",
            f"Unaccounted dependency registry row(s): {unknown_rows}.",
            "Account for every new row explicitly in the coverage manifest and migration ADR.",
            expected=str(list(EXPECTED_ACTIVE_V2_ROW_IDS)),
            actual=str(unknown_rows),
        )

    for rid, r in sorted(row_map.items()):
        c_primary = str(r.get("constitutionClass", ""))
        c_list = [str(x) for x in r.get("constitutionClasses", [])]
        if c_primary not in class_map:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-DANGLING-CLASS-REF-001",
                f"architecture/dependencies.json#{rid}.constitutionClass",
                f"Row '{rid}' references unknown constitutionClass '{c_primary}'.",
                "Bind constitutionClass to a registered DEP-CLASS-F0..F4 ID.",
                expected=str(list(EXPECTED_CLASS_IDS)),
                actual=c_primary,
            )
        for cid in c_list:
            if cid not in class_map:
                _add_finding(
                    findings,
                    "ERR-REG-DEP-001-DANGLING-CLASS-REF-001",
                    f"architecture/dependencies.json#{rid}.constitutionClasses",
                    f"Row '{rid}' references unknown class '{cid}'.",
                    "Bind every constitutionClasses entry to a registered DEP-CLASS-F0..F4 ID.",
                    expected=str(list(EXPECTED_CLASS_IDS)),
                    actual=cid,
                )
        if c_primary and c_primary not in c_list:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-CLASS-REF-INCONSISTENT-001",
                f"architecture/dependencies.json#{rid}",
                f"Row '{rid}' primary constitutionClass '{c_primary}' absent from constitutionClasses {c_list}.",
                "Include constitutionClass inside constitutionClasses.",
            )
        owner = str(r.get("owner", ""))
        if check_artifact_files and owner:
            _check_regular_file(repo_root, owner, findings, "ERR-REG-DEP-001-OWNER-UNRESOLVED-001")
        if f"| `{rid}` |" not in deps_md_text:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-ROW-MISSING-FROM-MD-001",
                f"registries/DEPENDENCIES.md#{rid}",
                f"Row '{rid}' missing from registries/DEPENDENCIES.md mirror table.",
                "Synchronize registries/DEPENDENCIES.md with architecture/dependencies.json.",
                expected=f"| `{rid}` |",
                actual="missing",
            )
        coverage["registryRows"].append({
            "id": rid,
            "beadId": ROW_BEAD_MAP.get(rid, "fss-x4a.30.88"),
            "inEmbeddedSnapshot": rid in EMBEDDED_SNAPSHOT_ROW_IDS,
            "constitutionClass": c_primary,
            "constitutionClasses": c_list,
            "scope": r.get("scope"),
            "status": r.get("status"),
            "owner": owner,
            "qualificationLane": "QL-POLICY-001",
            "gate": "GATE-000",
        })

    # 5. Validate all 10 DEP-INV-001..010 invariants in constitution MD + artifacts on disk
    for inv_id in EXPECTED_INVARIANT_IDS:
        if f"### `{inv_id}`" not in const_md_text:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-INVARIANT-HEADING-MISSING-001",
                f"DEPENDENCY_CONSTITUTION.md#{inv_id}",
                f"Missing constitutional invariant heading '### `{inv_id}`'.",
                f"Restore section {inv_id} in DEPENDENCY_CONSTITUTION.md.",
                expected=f"### `{inv_id}`",
                actual="missing",
            )
        imeta = INVARIANT_ARTIFACT_MATRIX[inv_id]
        if check_artifact_files:
            for field_name in ("verifier", "tests", "e2e"):
                _check_regular_file(repo_root, imeta[field_name], findings, "ERR-REG-DEP-001-INVARIANT-ARTIFACT-MISSING-001")
        coverage["constitutionalInvariants"].append({
            "id": inv_id,
            "beadId": imeta["beadId"],
            "verifier": imeta["verifier"],
            "tests": imeta["tests"],
            "e2e": imeta["e2e"],
        })

    # 6. Check both pending decisions and the accepted resolution.
    in_house = allow_doc.get("in_house", {})
    allowed_fams = set(in_house.get("allowed_families", []))
    proj_union: set[str] = set()
    for vals in in_house.get("projects", {}).values():
        proj_union.update(vals)
    if allowed_fams != proj_union:
        _add_finding(
            findings,
            "ERR-REG-DEP-001-ALLOWLIST-FAMILY-DRIFT-001",
            "architecture/dependency_allowlist.toml#in_house",
            "in_house.allowed_families does not equal the exact union of in_house.projects.",
            "Keep in_house.allowed_families and in_house.projects in exact bijection.",
        )

    lab = allow_doc.get("laboratory_oracles", {})
    lab_excl = set(lab.get("excluded_from_production_release_closure", []))
    lab_rows = lab.get("rows", {})
    lab_seen: list[str] = []
    for r_items in lab_rows.values():
        lab_seen.extend(r_items)
    if len(lab_seen) != len(set(lab_seen)) or set(lab_seen) != lab_excl:
        _add_finding(
            findings,
            "ERR-REG-DEP-001-LAB-ORACLE-PARTITION-DRIFT-001",
            "architecture/dependency_allowlist.toml#laboratory_oracles",
            "laboratory_oracles.rows is not an exact disjoint partition of excluded_from_production_release_closure.",
            "Ensure every excluded oracle appears in exactly one DEP-CLASS-F4 registry row list.",
        )

    pending = allow_doc["pending_owner_decisions"]
    for dec_id, dec_val in sorted(pending.items()):
        digests["pendingOwnerDecisions"][dec_id] = {
            "registryRow": dec_val["registry_row"],
            "crates": dec_val["crates"],
            "status": "pending_owner_decision",
        }
    record_digest = sha256_bytes(allow_doc["resolved_drifts"].get("fss-ndxis", "").encode("utf-8"))
    if ("fss-ndxis" in pending or record_digest != NDXIS_RESOLUTION_SHA256
            or digests["files"]["adr0015"] != ADR_0015_SHA256):
        _add_finding(
            findings,
            "ERR-REG-DEP-001-PENDING-DECISION-DROPPED-001",
            "architecture/dependency_allowlist.toml#resolved_drifts.fss-ndxis",
            "Missing, changed or conflicting ADR-0015 resolution of fss-ndxis.",
            "Check the accepted ADR and its transitive-only scope. Preserve DEP-AUD-023.",
            expected=NDXIS_RESOLUTION_SHA256,
            actual=record_digest,
        )
    else:
        digests["resolvedOwnerDecisions"]["fss-ndxis"] = {
            "decision": "ADR-0015",
            "recordDigest": record_digest,
        }

    coverage["allowlistInvariants"] = {
        "inHouseFamilyCount": len(allowed_fams),
        "labOracleExcludedCount": len(lab_excl),
        "asupersyncClosureCount": len(allow_doc.get("asupersync_closure", {}).get("crates", [])),
        "forbiddenCrateCount": len(allow_doc.get("forbidden", {}).get("crates", [])),
        "pendingOwnerDecisionIds": sorted(pending.keys()),
        "resolvedOwnerDecisionIds": sorted(digests["resolvedOwnerDecisions"]),
    }

    # 7. Built-in negative self-controls (verify predicate sensitivity)
    controls = [
        ("embedded_count_is_5", len(EMBEDDED_SNAPSHOT_ROW_IDS) == 5),
        ("class_count_is_5", len(EXPECTED_CLASS_IDS) == 5),
        ("invariant_count_is_10", len(EXPECTED_INVARIANT_IDS) == 10),
        ("secret_redaction_active", "[REDACTED_GH_TOKEN]" in redact_text("ghp_" "1234567890abcdef1234567890")),
        ("bearer_redaction_active", "[REDACTED]" in redact_text("Authorization: Bearer supersecrettoken12345")),
    ]
    fired = sum(1 for _, ok in controls if ok)
    coverage["negativeControls"] = {"fired": fired, "total": len(controls)}
    if fired != len(controls):
        _add_finding(
            findings,
            "ERR-REG-DEP-001-SELF-CONTROL-001",
            "<self-controls>",
            "Internal reconciliation self-control failed.",
            "Repair REG-DEPENDENCIES-001 reconciliation checks.",
        )

    return coverage, digests


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    coverage: dict[str, Any],
    digests: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    redacted_report = redact_obj(report)
    redacted_coverage = redact_obj(coverage)
    redacted_digests = redact_obj(digests)
    redacted_events = [redact_obj(e) for e in events]

    summary_lines = [
        "# REG-DEPENDENCIES-001 (`fss-x4a.30.88`) Reconciliation Summary",
        "",
        f"- **Verdict:** `{redacted_report['verdict']}` (`{redacted_report['terminalState']}`)",
        f"- **Registry Rows Reconciled:** `{len(redacted_coverage.get('registryRows', []))}` (5 embedded snapshot rows + 1 versioned v2 expansion `DEP-CLOSURE-001`)",
        f"- **Constitution Classes Reconciled:** `{len(redacted_coverage.get('constitutionClasses', []))}` (`DEP-CLASS-F0..F4`)",
        f"- **Constitutional Invariants Reconciled:** `{len(redacted_coverage.get('constitutionalInvariants', []))}` (`DEP-INV-001..010`)",
        f"- **Registry Freeze Digest:** `{redacted_digests.get('registryFreezeDigest')}`",
        f"- **Constitution Freeze Digest:** `{redacted_digests.get('constitutionFreezeDigest')}`",
        f"- **Pending Owner Decisions Preserved:** `{sorted(redacted_digests.get('pendingOwnerDecisions', {}).keys())}`",
        f"- **Verified Owner Decisions:** `{sorted(redacted_digests.get('resolvedOwnerDecisions', {}).keys())}`",
        f"- **Findings:** `{len(redacted_report['findings'])}`",
        f"- **No-Claim Boundary:** {redacted_report['noClaimBoundary']}",
        "",
    ]

    artifacts: dict[str, bytes] = {
        "report.json": canonical_json_bytes(redacted_report),
        "coverage_manifest.json": canonical_json_bytes(redacted_coverage),
        "cross_registry_digests.json": canonical_json_bytes(redacted_digests),
        "events.jsonl": "".join(
            json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
            for ev in redacted_events
        ).encode("utf-8"),
        "summary.md": ("\n".join(summary_lines)).encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in sorted(artifacts.keys()):
        data = artifacts[name]
        qualification_receipt.atomic_write_bytes(bundle_dir / name, data)
        entries.append({"path": name, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": redacted_report["verdict"],
        "terminalState": redacted_report["terminalState"],
        "leasedGeneration": redacted_report["leasedGeneration"],
        "artifacts": entries,
    }
    manifest_digest = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest = dict(manifest_body, manifestDigest=manifest_digest)
    qualification_receipt.atomic_write_bytes(bundle_dir / "manifest.json", canonical_json_bytes(manifest))
    return manifest


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    manifest_path = bundle_dir / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return False, {"verified": False, "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest, issues = dependency_authority.parse_json_text(manifest_path.read_text(encoding="utf-8"), "manifest.json")
        if issues or not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), list):
            raise ValueError
    except (OSError, ValueError, RecursionError):
        return False, {"verified": False, "verdict": "fail", "errors": ["manifest.json unreadable or malformed"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append("unexpected manifest schema")
    if manifest.get("contractBasis") != CONTRACT_BASIS:
        errors.append("unexpected contract basis")
    generation = manifest.get("verifierGeneration")
    if generation not in ("fss-reg-dependencies-001-verifier:v1", VERIFIER_GENERATION):
        errors.append("unknown verifier generation")
        generation = None
    verdict = manifest.get("verdict")
    if verdict not in ("pass", "fail") or type(manifest.get("leasedGeneration")) is not int:
        errors.append("invalid verdict or generation")
        verdict = "fail"

    claimed_digest = manifest.get("manifestDigest")
    body = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    try:
        expected_digest = sha256_bytes(canonical_json_bytes(body))
    except (ValueError, RecursionError):
        return False, {"verified": False, "verdict": "fail", "errors": ["invalid manifest encoding"]}
    if claimed_digest != expected_digest:
        errors.append("manifestDigest mismatch")
        claimed_digest = None

    required = {"report.json", "coverage_manifest.json", "cross_registry_digests.json", "events.jsonl", "summary.md"}
    seen_names: set[str] = set()
    for item in manifest["artifacts"]:
        rel = item.get("path") if isinstance(item, dict) else None
        if not isinstance(rel, str) or rel not in required or rel in seen_names:
            errors.append("unknown or duplicate artifact")
            continue
        seen_names.add(rel)
        try:
            target = qualification_receipt.safe_bundle_path(bundle_dir, rel)
        except Exception as exc:
            errors.append(f"unsafe bundle artifact path {rel!r}: {exc}")
            continue
        if not target.is_file():
            errors.append(f"missing artifact {rel}")
            continue
        try:
            raw = target.read_bytes()
        except OSError:
            errors.append(f"unreadable artifact {rel}")
            continue
        if type(item.get("bytes")) is not int or len(raw) != item["bytes"]:
            errors.append(f"byte length mismatch for {rel}")
        if sha256_bytes(raw) != item.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}")
        if rel == "report.json":
            fields = ("contractBasis", "verifierGeneration", "verdict", "terminalState", "leasedGeneration")
            try:
                report, issues = dependency_authority.parse_json_text(raw.decode("utf-8"), rel)
                if issues or not isinstance(report, dict) or report.get("schema") != SCHEMA:
                    raise ValueError
                if any(k not in report or k not in manifest or type(report[k]) is not type(manifest[k])
                       or report[k] != manifest[k] for k in fields):
                    errors.append("manifest disagrees with report")
                if report.get("verdict") == "pass" and (
                    report.get("findings") != [] or report.get("terminalState") != "completed"
                ):
                    errors.append("passing report contains findings or is incomplete")
            except (ValueError, RecursionError):
                errors.append("unreadable or malformed report")

    missing_req = sorted(required - seen_names)
    if missing_req:
        errors.append(f"missing required artifacts: {missing_req}")

    verified = len(errors) == 0
    return verified, {
        "schema": BUNDLE_SCHEMA,
        "verified": verified,
        "verifierGeneration": generation,
        "bundleVerdict": verdict,
        "verdict": verdict if verified else "fail",
        "manifestDigest": claimed_digest,
        "errors": errors,
    }


def run_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    findings: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    def emit(phase: int, step: str, status: str, detail: str) -> None:
        events.append({
            "schema": EVENT_SCHEMA,
            "phase": phase,
            "step": step,
            "status": status,
            "detail": redact_text(detail),
            "generation": args.generation,
        })

    authority = (args.authority or "").strip()
    if not authority:
        emit(0, "authority_check", "refused", "empty authority")
        _add_finding(
            findings,
            "ERR-REG-DEP-001-UNAUTHORIZED-001",
            "authority",
            "Reconciliation refused: explicit non-empty authority is required.",
            "Pass --authority <actor-or-lane-id>.",
            expected="non_empty_authority",
            actual="empty",
        )
        terminal_state = "unauthorized"
        verdict = "fail"
        coverage: dict[str, Any] = {"schema": COVERAGE_SCHEMA}
        digests: dict[str, Any] = {"schema": DIGESTS_SCHEMA}
    elif args.expected_generation is not None and args.generation != args.expected_generation:
        emit(0, "generation_check", "refused", f"stale generation {args.generation} != {args.expected_generation}")
        _add_finding(
            findings,
            "ERR-REG-DEP-001-STALE-GENERATION-001",
            "generation",
            f"Leased generation {args.generation} != expected {args.expected_generation}.",
            "Refresh generation before running reconciliation.",
            expected=str(args.expected_generation),
            actual=str(args.generation),
        )
        terminal_state = "stale_generation"
        verdict = "fail"
        coverage = {"schema": COVERAGE_SCHEMA}
        digests = {"schema": DIGESTS_SCHEMA}
    else:
        cancelled = False
        coverage, digests = reconcile_registries(
            repo_root, findings, check_artifact_files=not args.skip_artifact_file_checks
        )
        emit(
            1,
            "reconcile_registries",
            "fail" if findings else "ok",
            f"rows={len(coverage.get('registryRows', []))} classes={len(coverage.get('constitutionClasses', []))} invariants={len(coverage.get('constitutionalInvariants', []))}",
        )
        if args.cancel_after_phase == 1:
            cancelled = True

        if not cancelled and not args.skip_registry_checker:
            checker = _check_regular_file(
                repo_root, "scripts/dependency_registry_checker.py", findings,
                "ERR-REG-DEP-001-REGISTRY-CHECKER-FAILED-001",
            )
            if checker is None:
                emit(2, "dependency_registry_checker", "fail", "missing or unsafe checker")
            else:
                try:
                    proc = subprocess.run(
                        [sys.executable, "-B", str(checker), "--repo-root", str(repo_root)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=120,
                    )
                    passed, detail = proc.returncode == 0, f"rc={proc.returncode}"
                except (OSError, subprocess.TimeoutExpired) as exc:
                    passed, detail = False, type(exc).__name__
                if not passed:
                    _add_finding(
                        findings,
                        "ERR-REG-DEP-001-REGISTRY-CHECKER-FAILED-001",
                        "scripts/dependency_registry_checker.py",
                        f"dependency_registry_checker.py failed ({detail}).",
                        "Repair registry/mirror/freeze-digest drift reported by dependency_registry_checker.py.",
                    )
                emit(2, "dependency_registry_checker", "ok" if passed else "fail", detail)

        if cancelled:
            _add_finding(
                findings,
                "ERR-REG-DEP-001-CANCELLED-001",
                "cancellation",
                f"Cancelled cleanly after phase {args.cancel_after_phase}.",
                "Re-run without cancellation injection.",
            )
            terminal_state = "cancelled"
            verdict = "fail"
        elif findings:
            terminal_state = "policy_violation"
            verdict = "fail"
        else:
            terminal_state = "completed"
            verdict = "pass"

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "leasedGeneration": args.generation,
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": findings[0]["code"] if findings else None,
        "recoveryGuidance": findings[0]["remediation"] if findings else "none",
        "coverageSummary": {
            "registryRowCount": len(coverage.get("registryRows", [])),
            "constitutionClassCount": len(coverage.get("constitutionClasses", [])),
            "constitutionalInvariantCount": len(coverage.get("constitutionalInvariants", [])),
            "pendingOwnerDecisionIds": sorted(digests.get("pendingOwnerDecisions", {}).keys()),
            "resolvedOwnerDecisionIds": sorted(digests.get("resolvedOwnerDecisions", {}).keys()),
        },
        "digests": digests,
        "findings": findings,
        "noClaimBoundary": (
            "Reconciles REG-DEPENDENCIES-001 (all 5 embedded 2026-08-31 rows + versioned v2 DEP-CLOSURE-001, "
            "all 5 DEP-CLASS-F0..F4 classes, and all 10 DEP-INV-001..010 invariants) against machine registries, "
            "human Markdown mirrors, allowlist cross-invariants, and on-disk verifier/test/E2E artifacts while "
            "checking the ADR-0015 resolution of fss-ndxis. Does not claim full cross-registry graph closure "
            "(owned by fss-x4a.30.105) or release-host DSR receipts beyond this repository snapshot."
        ),
    }

    if args.bundle_dir:
        publish_bundle(Path(args.bundle_dir), report, coverage, digests, events)

    redacted = redact_obj(report)
    if args.surface == "cli":
        compact = {
            "schema": SCHEMA,
            "stableId": "REG-DEPENDENCIES-001",
            "verdict": redacted["verdict"],
            "terminalState": redacted["terminalState"],
            "errorCode": redacted["errorCode"],
            "findingCount": len(redacted["findings"]),
            "registryRowCount": redacted["coverageSummary"]["registryRowCount"],
            "constitutionClassCount": redacted["coverageSummary"]["constitutionClassCount"],
            "constitutionalInvariantCount": redacted["coverageSummary"]["constitutionalInvariantCount"],
            "pendingOwnerDecisionIds": redacted["coverageSummary"]["pendingOwnerDecisionIds"],
            "resolvedOwnerDecisionIds": redacted["coverageSummary"]["resolvedOwnerDecisionIds"],
        }
        print(json.dumps(compact, sort_keys=True))
    else:
        print(json.dumps(redacted, indent=2, sort_keys=True))

    return 0 if verdict == "pass" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REG-DEPENDENCIES-001 aggregate reconciliation verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify REG-DEPENDENCIES-001 reconciliation and publish bundle")
    p_ver.add_argument("--authority", default="", help="Explicit authority token/actor")
    p_ver.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root path")
    p_ver.add_argument("--generation", type=int, default=1, help="Leased generation")
    p_ver.add_argument("--expected-generation", type=int, default=None, help="Expected generation")
    p_ver.add_argument("--cancel-after-phase", type=int, default=None, help="Cancellation phase injection")
    p_ver.add_argument("--bundle-dir", default=None, help="Directory to publish root-last proof bundle")
    p_ver.add_argument("--skip-artifact-file-checks", action="store_true", help="Skip on-disk verifier/test checks in minimal fixtures")
    p_ver.add_argument("--skip-registry-checker", action="store_true", help="Skip dependency_registry_checker subprocess in synthetic fixtures")
    p_ver.add_argument("--surface", choices=("json", "cli"), default="json")

    p_vb = sub.add_parser("verify-bundle", help="Verify a published REG-DEPENDENCIES-001 bundle offline")
    p_vb.add_argument("bundle_dir", help="Bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "verify":
        return run_verify(args)
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
