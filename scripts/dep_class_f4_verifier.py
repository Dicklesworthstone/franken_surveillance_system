#!/usr/bin/env python3
"""DEP-CLASS-F4 (fss-x4a.30.88.20): Realize dependency class DEP-CLASS-F4 (laboratory-oracle).

Authoritative machine contract:
  - Stable ID: `DEP-CLASS-F4`
  - Name: `laboratory-oracle`
  - Admission rule: `non-production-quarantine-only`
  - Sources:
      * `architecture/dependency_constitution.json`
      * `docs/DEPENDENCY_CONSTITUTION.md` & root `DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependencies.json` & `registries/DEPENDENCIES.md`
      * `architecture/dependency_allowlist.toml`
      * `docs/source_census_registry.json`
      * `Cargo.toml`, `Cargo.lock`, `cargo metadata --locked --offline --all-features`
      * `crates/*/Cargo.toml`, `crates/*/src/**/*.rs`, `crates/*/build.rs`
      * Shipped lab runners (`scripts/lab_media_differential_runner.py`, `scripts/model_differential_oracle.py`)

Fails closed on any unknown, multiply-classified, misclassified, stale, drifting, or leaked
Class F4 package/feature/source/build-script/fallback path. Publishes 6 secret-redacted bundle
files root-last via `qualification_receipt.atomic_write_bytes` and verifies offline via
`verify-bundle` using `qualification_receipt.safe_bundle_path`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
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

import foreign_model_runtime_absence  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_class_f4_report.v1"
BUNDLE_SCHEMA = "fss.dep_class_f4_bundle.v1"
EVENT_SCHEMA = "fss.dep_class_f4_event.v1"
CATALOG_SCHEMA = "fss.dep_class_f4_oracle_catalog.v1"
VERIFIER_GENERATION = "fss-dep-class-f4-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-CLASS-F4",
    "className": "laboratory-oracle",
    "admissionRule": "non-production-quarantine-only",
    "beadId": "fss-x4a.30.88.20",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
    "relatedInvariant": "DEP-INV-008",
}

EXPECTED_CLASS_ID = "DEP-CLASS-F4"
EXPECTED_CLASS_NAME = "laboratory-oracle"
EXPECTED_ADMISSION = "non-production-quarantine-only"
EXPECTED_MD_ROW = "Machine row: `DEP-CLASS-F4` · name `laboratory-oracle` · admission `non-production-quarantine-only`"
EXPECTED_F4_REQUIREMENTS = frozenset({
    "exact_identity_and_license",
    "fixture_only_inputs",
    "no_production_credentials",
    "no_effect_authority",
    "no_runtime_invocation_path_from_production",
    "bounded_output_schema",
    "tainted_provenance",
    "release_absence_proof",
})

FORBIDDEN_F4_CRATES = frozenset({
    "onnxruntime",
    "ort",
    "tract-onnx",
    "tract-tensorflow",
    "tch",
    "torch-sys",
    "candle-onnx",
    "tensorflow",
    "tensorflow-sys",
    "tensorflow-lite",
    "tflite",
    "pyo3",
    "opencv",
    "ffmpeg-next",
    "ffmpeg-sys",
    "ffmpeg-sys-next",
    "gstreamer",
    "gstreamer-sys",
    "ncnn",
})

FORBIDDEN_F4_IDENTS: frozenset[str] = frozenset(c.replace("-", "_") for c in FORBIDDEN_F4_CRATES)
FOREIGN_BINDING_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?("
    + "|".join(re.escape(c) for c in sorted(FORBIDDEN_F4_IDENTS))
    + r")\b"
)
FOREIGN_PROCESS_RE = re.compile(
    r'Command\s*::\s*new\s*\(\s*(?:&\s*)?(?:r#*)?"(?:ffmpeg|ffprobe|python|python3|node|onnxruntime|java)"'
)
DYNAMIC_LOAD_RE = re.compile(r"\b(?:libloading|dlopen|LoadLibrary)\b")
LAB_SYMBOLS_RE = re.compile(
    r"fss_runtime::lab\b|runtime::lab\b|\blab::|\bmod lab\b|"
    r"\bLabSession\b|\bLabOracleExecutor\b|\bLabTaint\b|\bLabOutput\b"
)
LAB_GATE_LINE_RE = re.compile(r'#\[cfg\(any\(feature = "lab-oracle", test\)\)\]')
BUILD_FOREIGN_RE = re.compile(
    r'(?:println!\s*\(\s*(?:r#*)?"cargo::?(?:rustc-link-lib|rustc-link-search)|bindgen|pkg_config|cmake|autotools|download|reqwest|ureq|curl)'
)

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
    return hashlib.sha256(data).hexdigest()


def canonical_digest(hex_digest: str) -> str:
    return f"sha256:{hex_digest}"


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


def _mask_string_literals(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=True)


def _strip_rust_comments(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=False)


def _add_finding(
    findings: list[dict[str, Any]],
    code: str,
    location: str,
    detail: str,
    remediation: str,
) -> None:
    findings.append({
        "code": code,
        "location": location,
        "detail": detail,
        "remediation": remediation,
    })


def verify_constitution_and_mirrors(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    const_path = repo_root / "architecture" / "dependency_constitution.json"
    docs_md = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    root_md = repo_root / "DEPENDENCY_CONSTITUTION.md"
    info: dict[str, Any] = {"ok": False}

    if not const_path.is_file():
        _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                     "dependency_constitution.json missing", "Restore architecture/dependency_constitution.json.")
        return info
    try:
        raw_bytes = const_path.read_bytes()
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, ValueError) as exc:
        _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                     f"malformed JSON: {exc}", "Fix JSON syntax in architecture/dependency_constitution.json.")
        return info

    info["constitutionSha256"] = canonical_digest(sha256_bytes(raw_bytes))
    info["generation"] = doc.get("generation")
    info["freezeDigest"] = doc.get("freezeDigest")

    classes = doc.get("classes")
    f4_rows = [c for c in (classes or []) if isinstance(c, dict) and c.get("id") == EXPECTED_CLASS_ID]
    if len(f4_rows) != 1:
        _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json#classes",
                     f"expected exactly 1 {EXPECTED_CLASS_ID} row, found {len(f4_rows)}",
                     "Restore exact single DEP-CLASS-F4 row without renumbering or duplicating.")
    else:
        row = f4_rows[0]
        if row.get("name") != EXPECTED_CLASS_NAME or row.get("admission") != EXPECTED_ADMISSION:
            _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json#DEP-CLASS-F4",
                         f"row mismatch: name={row.get('name')!r}, admission={row.get('admission')!r}",
                         f"Restore name={EXPECTED_CLASS_NAME!r} and admission={EXPECTED_ADMISSION!r}.")

    prod = doc.get("production") or {}
    for key in ("foreignExecutables", "cCppFfi", "dynamicLoading", "runtimeAcquisition"):
        if prod.get(key) is not False:
            _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", f"architecture/dependency_constitution.json#production.{key}",
                         f"production.{key} must be false, got {prod.get(key)!r}",
                         f"Set production.{key} = false.")

    rel_ev = doc.get("releaseEvidence") or []
    if "absence of laboratory oracle packages and executables" not in rel_ev:
        _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json#releaseEvidence",
                     "missing required releaseEvidence item 'absence of laboratory oracle packages and executables'",
                     "Restore F4 absence requirement in releaseEvidence.")

    # Human mirrors: docs/DEPENDENCY_CONSTITUTION.md and root DEPENDENCY_CONSTITUTION.md.
    if not docs_md.is_file():
        _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                     "human constitution mirror missing", "Restore docs/DEPENDENCY_CONSTITUTION.md.")
    else:
        docs_bytes = docs_md.read_bytes()
        docs_text = docs_bytes.decode("utf-8", errors="replace")
        if EXPECTED_MD_ROW not in docs_text:
            _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                         f"missing exact Class F4 machine-row binding: {EXPECTED_MD_ROW}",
                         "Restore exact DEP-CLASS-F4 machine row in Section 2.5.")
        if root_md.is_file() and root_md.read_bytes() != docs_bytes:
            _add_finding(findings, "ERR-DEP-F4-CONSTITUTION-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                         "root DEPENDENCY_CONSTITUTION.md diverged from docs/DEPENDENCY_CONSTITUTION.md",
                         "Synchronize root and docs DEPENDENCY_CONSTITUTION.md mirrors.")

    info["ok"] = not any(f["code"] == "ERR-DEP-F4-CONSTITUTION-DRIFT-001" for f in findings)
    return info


def verify_registry_allowlist_and_census(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    deps_path = repo_root / "architecture" / "dependencies.json"
    allow_path = repo_root / "architecture" / "dependency_allowlist.toml"
    deps_md = repo_root / "registries" / "DEPENDENCIES.md"
    census_path = repo_root / "docs" / "source_census_registry.json"

    catalog: dict[str, Any] = {
        "schema": CATALOG_SCHEMA,
        "f4RegistryRows": [],
        "excludedOracles": [],
        "rowPartition": {},
        "requirements": [],
    }

    if not deps_path.is_file() or not allow_path.is_file():
        _add_finding(findings, "ERR-DEP-F4-REGISTRY-DRIFT-001", "architecture/",
                     "dependencies.json or dependency_allowlist.toml missing",
                     "Restore both machine dependency authority files.")
        return catalog

    try:
        deps_doc = json.loads(deps_path.read_text(encoding="utf-8"))
        with allow_path.open("rb") as fh:
            allow_doc = tomllib.load(fh)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        _add_finding(findings, "ERR-DEP-F4-REGISTRY-DRIFT-001", "architecture/",
                     f"failed to parse dependencies.json or dependency_allowlist.toml: {exc}",
                     "Fix malformed JSON/TOML in machine dependency authorities.")
        return catalog

    # Check DEP-LAB-001 & DEP-ORACLE-001 rows in dependencies.json.
    dep_rows = deps_doc.get("dependencies") or []
    f4_ids: set[str] = set()
    for row in dep_rows:
        if not isinstance(row, dict):
            continue
        rid = str(row.get("id", ""))
        c_primary = row.get("constitutionClass")
        c_list = row.get("constitutionClasses") or []
        has_f4 = (c_primary == EXPECTED_CLASS_ID) or (EXPECTED_CLASS_ID in c_list)
        if not has_f4:
            continue
        # F4 rows MUST NOT be multiply-classified with any production class (F0/F1/F2/F3)!
        if c_primary != EXPECTED_CLASS_ID or set(c_list) != {EXPECTED_CLASS_ID}:
            _add_finding(
                findings,
                "ERR-DEP-F4-MULTI-CLASSIFIED-001",
                f"architecture/dependencies.json#{rid}",
                f"F4 row {rid} is multiply/mis-classified: primary={c_primary!r}, classes={c_list!r}",
                "Keep DEP-CLASS-F4 strictly disjoint from production classes F0..F3.",
            )
        scope = str(row.get("scope", ""))
        if "production" in scope.lower():
            _add_finding(
                findings,
                "ERR-DEP-F4-MISCLASSIFIED-001",
                f"architecture/dependencies.json#{rid}",
                f"F4 row {rid} declares production scope {scope!r}",
                "Restrict F4 rows strictly to Development/migration laboratory scope.",
            )
        if row.get("status") != "active":
            _add_finding(
                findings,
                "ERR-DEP-F4-REGISTRY-DRIFT-001",
                f"architecture/dependencies.json#{rid}",
                f"F4 row {rid} status is {row.get('status')!r}, expected 'active'",
                "Ensure active F4 registry rows remain intact (never silently dropped).",
            )
        f4_ids.add(rid)
        catalog["f4RegistryRows"].append({
            "id": rid,
            "class": row.get("class"),
            "rule": row.get("rule"),
            "scope": scope,
            "owner": row.get("owner"),
        })

    if f4_ids != {"DEP-LAB-001", "DEP-ORACLE-001"}:
        _add_finding(
            findings,
            "ERR-DEP-F4-REGISTRY-DRIFT-001",
            "architecture/dependencies.json",
            f"expected F4 registry rows {{'DEP-LAB-001', 'DEP-ORACLE-001'}}, found {sorted(f4_ids)}",
            "Maintain exact F4 registry rows DEP-LAB-001 and DEP-ORACLE-001 without renumbering.",
        )

    # Check registries/DEPENDENCIES.md mirrors both rows with DEP-CLASS-F4.
    if deps_md.is_file():
        md_txt = deps_md.read_text(encoding="utf-8", errors="replace")
        for rid in ("DEP-LAB-001", "DEP-ORACLE-001"):
            if f"| `{rid}` | `DEP-CLASS-F4` |" not in md_txt:
                _add_finding(
                    findings,
                    "ERR-DEP-F4-REGISTRY-DRIFT-001",
                    f"registries/DEPENDENCIES.md#{rid}",
                    f"human mirror missing exact DEP-CLASS-F4 table row for {rid}",
                    "Synchronize registries/DEPENDENCIES.md with architecture/dependencies.json.",
                )

    # Check [laboratory_oracles] in dependency_allowlist.toml.
    lab_sec = allow_doc.get("laboratory_oracles") or {}
    excluded = list(lab_sec.get("excluded_from_production_release_closure") or [])
    reqs = list(lab_sec.get("requirements") or [])
    rows_map = lab_sec.get("rows") or {}
    catalog["excludedOracles"] = sorted(excluded)
    catalog["requirements"] = sorted(reqs)
    catalog["rowPartition"] = {k: sorted(v) for k, v in rows_map.items() if isinstance(v, list)}

    if not excluded:
        _add_finding(findings, "ERR-DEP-F4-REGISTRY-DRIFT-001", "architecture/dependency_allowlist.toml#laboratory_oracles",
                     "excluded_from_production_release_closure is empty",
                     "Restore complete Class F4 laboratory oracle exclusion list.")
    if len(excluded) != len(set(excluded)):
        _add_finding(findings, "ERR-DEP-F4-REGISTRY-DRIFT-001", "architecture/dependency_allowlist.toml#laboratory_oracles",
                     "duplicate entry in excluded_from_production_release_closure",
                     "Deduplicate excluded_from_production_release_closure.")

    missing_reqs = sorted(EXPECTED_F4_REQUIREMENTS - set(reqs))
    if missing_reqs:
        _add_finding(findings, "ERR-DEP-F4-REGISTRY-DRIFT-001", "architecture/dependency_allowlist.toml#laboratory_oracles.requirements",
                     f"missing mandatory F4 requirements: {missing_reqs}",
                     "Restore all 8 mandatory DEP-CLASS-F4 quarantine requirements.")

    # Verify exact disjoint partition across DEP-LAB-001 and DEP-ORACLE-001.
    if set(rows_map.keys()) != f4_ids:
        _add_finding(findings, "ERR-DEP-F4-REGISTRY-DRIFT-001", "architecture/dependency_allowlist.toml#laboratory_oracles.rows",
                     f"rows keys {sorted(rows_map.keys())} != F4 registry rows {sorted(f4_ids)}",
                     "Match [laboratory_oracles.rows] keys exactly to active DEP-CLASS-F4 registry rows.")
    seen_in_rows: dict[str, str] = {}
    for row_id, items in rows_map.items():
        if not isinstance(items, list) or not items:
            _add_finding(findings, "ERR-DEP-F4-REGISTRY-DRIFT-001", f"architecture/dependency_allowlist.toml#laboratory_oracles.rows.{row_id}",
                         f"empty or non-list oracle row {row_id}", "List exact oracles owned by each F4 row.")
            continue
        for item in items:
            if item in seen_in_rows:
                _add_finding(findings, "ERR-DEP-F4-MULTI-CLASSIFIED-001", f"architecture/dependency_allowlist.toml#laboratory_oracles.rows",
                             f"oracle {item!r} appears in multiple F4 rows ({seen_in_rows[item]} and {row_id})",
                             "Assign every laboratory oracle to exactly one DEP-CLASS-F4 row.")
            seen_in_rows[item] = row_id

    excl_set = set(excluded)
    row_union = set(seen_in_rows.keys())
    if excl_set != row_union:
        _add_finding(
            findings,
            "ERR-DEP-F4-REGISTRY-DRIFT-001",
            "architecture/dependency_allowlist.toml#laboratory_oracles.rows",
            f"partition mismatch: missing_from_rows={sorted(excl_set - row_union)}, extra_in_rows={sorted(row_union - excl_set)}",
            "Keep [laboratory_oracles.rows] an exact disjoint partition of excluded_from_production_release_closure.",
        )

    # Disjointness: no F4 oracle or forbidden F4 crate may appear in production allowlist sections!
    in_house_sec = allow_doc.get("in_house") or {}
    in_house_project_entries: set[str] = set()
    for proj_items in (in_house_sec.get("projects") or {}).values():
        if isinstance(proj_items, list):
            in_house_project_entries.update(str(item) for item in proj_items)
    prod_buckets = {
        "in_house.allowed_families": set(in_house_sec.get("allowed_families") or []),
        "in_house.projects": in_house_project_entries,
        "fundamental.allowed_subject_to_audit": set((allow_doc.get("fundamental") or {}).get("allowed_subject_to_audit") or []),
        "asupersync_closure.crates": set((allow_doc.get("asupersync_closure") or {}).get("crates") or []),
    }
    f4_forbidden_union = excl_set | FORBIDDEN_F4_CRATES
    for bucket_name, bucket_set in prod_buckets.items():
        overlap = sorted(bucket_set & f4_forbidden_union)
        if overlap:
            _add_finding(
                findings,
                "ERR-DEP-F4-MULTI-CLASSIFIED-001",
                f"architecture/dependency_allowlist.toml#{bucket_name}",
                f"production allowlist bucket contains F4 laboratory oracle(s): {overlap}",
                "Remove all Class F4 oracles from production allowlist buckets; F4 and production closures must remain disjoint.",
            )

    # Cross-check docs/source_census_registry.json exact identity & license coverage.
    if census_path.is_file():
        try:
            census = json.loads(census_path.read_text(encoding="utf-8"))
            lab_recs = {
                str(r.get("oracle") or ""): r
                for r in (census.get("laboratoryOracles") or [])
                if isinstance(r, dict) and r.get("oracle")
            }
            for oracle_name in sorted(excl_set):
                rec = lab_recs.get(oracle_name)
                if rec is None:
                    _add_finding(
                        findings,
                        "ERR-DEP-F4-CENSUS-GAP-001",
                        "docs/source_census_registry.json",
                        f"F4 oracle {oracle_name!r} missing from source_census_registry.json",
                        "Record exact identity, license, and quarantine rationale in docs/source_census_registry.json.",
                    )
                else:
                    if rec.get("adoptionStatus") != "excluded_lab_oracle_only":
                        _add_finding(
                            findings,
                            "ERR-DEP-F4-MISCLASSIFIED-001",
                            f"docs/source_census_registry.json#{oracle_name}",
                            f"census adoptionStatus={rec.get('adoptionStatus')!r}, expected 'excluded_lab_oracle_only'",
                            "Keep every F4 oracle marked excluded_lab_oracle_only in source census.",
                        )
                    if rec.get("provenanceClass") != "laboratory_oracle":
                        _add_finding(
                            findings,
                            "ERR-DEP-F4-MISCLASSIFIED-001",
                            f"docs/source_census_registry.json#{oracle_name}",
                            f"census provenanceClass={rec.get('provenanceClass')!r}, expected 'laboratory_oracle'",
                            "Keep every F4 oracle marked provenanceClass='laboratory_oracle' in source census.",
                        )
                    expected_row = seen_in_rows.get(oracle_name)
                    if expected_row is not None and rec.get("registryRow") != expected_row:
                        _add_finding(
                            findings,
                            "ERR-DEP-F4-MISCLASSIFIED-001",
                            f"docs/source_census_registry.json#{oracle_name}",
                            f"census registryRow={rec.get('registryRow')!r} != allowlist row {expected_row!r}",
                            "Keep source_census_registry.json registryRow aligned with dependency_allowlist.toml.",
                        )
                    lic = str(rec.get("license") or "").strip()
                    if not lic or lic.upper() == "NOASSERTION":
                        _add_finding(
                            findings,
                            "ERR-DEP-F4-CENSUS-GAP-001",
                            f"docs/source_census_registry.json#{oracle_name}",
                            f"missing or unasserted license for F4 oracle {oracle_name!r}",
                            "Record explicit license basis per DEP-CLASS-F4 exact_identity_and_license.",
                        )
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-F4-CENSUS-GAP-001", "docs/source_census_registry.json",
                         f"malformed source_census_registry.json: {exc}",
                         "Repair docs/source_census_registry.json.")
    else:
        _add_finding(findings, "ERR-DEP-F4-CENSUS-GAP-001", "docs/source_census_registry.json",
                     "docs/source_census_registry.json missing",
                     "Restore DOC-040 source census registry.")

    return catalog


def verify_cargo_closure_and_sources(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata_json_path: Path | None = None,
    skip_cargo_metadata: bool = False,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "cargoLockPackages": 0,
        "metadataPackages": 0,
        "workspaceMembersScanned": 0,
        "rustProdFilesScanned": 0,
        "buildScriptsScanned": 0,
        "cargoLockSha256": None,
        "metadataExecuted": False,
    }

    # 1. Root Cargo.toml policy: foreign_runtime_role = "sealed_laboratory_oracle_only".
    root_cargo = repo_root / "Cargo.toml"
    if not root_cargo.is_file():
        _add_finding(findings, "ERR-DEP-F4-LOCK-LEAK-001", "Cargo.toml",
                     "workspace Cargo.toml missing", "Restore root Cargo.toml.")
    else:
        rc_text = root_cargo.read_text(encoding="utf-8", errors="replace")
        if 'foreign_runtime_role = "sealed_laboratory_oracle_only"' not in rc_text:
            _add_finding(findings, "ERR-DEP-F4-POLICY-WEAKENED-001", "Cargo.toml",
                         'workspace metadata missing foreign_runtime_role = "sealed_laboratory_oracle_only"',
                         'Restore foreign_runtime_role = "sealed_laboratory_oracle_only" in Cargo.toml.')

    # 2. Cargo.lock scan.
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _add_finding(findings, "ERR-DEP-F4-LOCK-LEAK-001", "Cargo.lock",
                     "Cargo.lock missing", "Ensure locked Cargo.lock exists for closed-universe F4 verification.")
    else:
        lock_bytes = lock_path.read_bytes()
        summary["cargoLockSha256"] = canonical_digest(sha256_bytes(lock_bytes))
        lock_text = lock_bytes.decode("utf-8", errors="replace")
        lock_names = sorted({m.group(1) for m in re.finditer(r'^\s*name\s*=\s*"([^"]+)"', lock_text, re.M)})
        summary["cargoLockPackages"] = len(lock_names)
        leaked = sorted(set(lock_names) & FORBIDDEN_F4_CRATES)
        for pkg in leaked:
            _add_finding(
                findings,
                "ERR-DEP-F4-LOCK-LEAK-001",
                "Cargo.lock",
                f"forbidden Class F4 laboratory-oracle crate {pkg!r} present in Cargo.lock",
                f"Remove {pkg!r} and its transitive edges from all workspace manifests and regenerate Cargo.lock.",
            )

    # 3. Locked-offline cargo metadata (or injected fixture metadata JSON).
    meta_doc: dict[str, Any] | None = None
    if metadata_json_path is not None:
        try:
            meta_doc = json.loads(metadata_json_path.read_text(encoding="utf-8"))
            summary["metadataExecuted"] = True
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-F4-METADATA-FAILED-001", str(metadata_json_path),
                         f"failed to parse --metadata-json: {exc}", "Provide valid cargo metadata JSON.")
    elif not skip_cargo_metadata:
        env = os.environ.copy()
        env["CARGO_NET_OFFLINE"] = "true"
        env["RUSTUP_AUTO_INSTALL"] = "0"
        try:
            res = subprocess.run(
                ["cargo", "metadata", "--locked", "--offline", "--all-features", "--format-version", "1"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            if res.returncode != 0:
                _add_finding(
                    findings,
                    "ERR-DEP-F4-METADATA-FAILED-001",
                    "cargo metadata",
                    f"cargo metadata --locked --offline failed (exit {res.returncode}): {redact_text(res.stderr[:256])}",
                    "Ensure Cargo.toml and Cargo.lock are synchronized and offline-resolvable.",
                )
            else:
                meta_doc = json.loads(res.stdout)
                summary["metadataExecuted"] = True
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-F4-METADATA-FAILED-001", "cargo metadata",
                         f"cargo metadata execution error: {exc}",
                         "Verify pinned cargo toolchain is available offline.")

    if isinstance(meta_doc, dict):
        pkgs = meta_doc.get("packages") or []
        summary["metadataPackages"] = len(pkgs)
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            pname = str(pkg.get("name", ""))
            if pname in FORBIDDEN_F4_CRATES:
                _add_finding(
                    findings,
                    "ERR-DEP-F4-LOCK-LEAK-001",
                    f"cargo-metadata:{pname}",
                    f"resolved cargo metadata closure contains forbidden F4 crate {pname!r}",
                    f"Remove {pname!r} from workspace dependency graph.",
                )
            links = pkg.get("links")
            if isinstance(links, str) and links in FORBIDDEN_F4_CRATES:
                _add_finding(
                    findings,
                    "ERR-DEP-F4-BUILD-LEAK-001",
                    f"cargo-metadata:{pname}",
                    f"package {pname!r} declares native link to forbidden F4 library {links!r}",
                    "Remove native F4 library linkage from production closure.",
                )

    # 4. Workspace manifests: lab-oracle feature MUST be off by default & never enabled in production deps.
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        rt_manifest = crates_dir / "fss-runtime" / "Cargo.toml"
        if rt_manifest.is_file():
            with rt_manifest.open("rb") as fh:
                rt_doc = tomllib.load(fh)
            feats = rt_doc.get("features") or {}
            if "lab-oracle" not in feats:
                _add_finding(findings, "ERR-DEP-F4-FEATURE-LEAK-001", "crates/fss-runtime/Cargo.toml",
                             "fss-runtime missing quarantined 'lab-oracle' opt-in feature",
                             "Maintain explicit opt-in 'lab-oracle' feature in fss-runtime.")
            if "lab-oracle" in (feats.get("default") or []):
                _add_finding(findings, "ERR-DEP-F4-FEATURE-LEAK-001", "crates/fss-runtime/Cargo.toml",
                             "'lab-oracle' is enabled in fss-runtime default features",
                             "Remove 'lab-oracle' from [features].default immediately.")

        for member in sorted(crates_dir.iterdir()):
            mf = member / "Cargo.toml"
            if not mf.is_file():
                continue
            summary["workspaceMembersScanned"] += 1
            rel_mf = mf.relative_to(repo_root).as_posix()
            with mf.open("rb") as fh:
                mdoc = tomllib.load(fh)
            links = (mdoc.get("package") or {}).get("links")
            if isinstance(links, str) and links in FORBIDDEN_F4_CRATES:
                _add_finding(findings, "ERR-DEP-F4-BUILD-LEAK-001", rel_mf,
                             f"package.links={links!r} binds forbidden F4 native library",
                             "Remove native library link from production crate.")
            def _scan_dep_table(section_label: str, tbl: Any) -> None:
                if not isinstance(tbl, dict):
                    return
                for dep_name, dep_spec in tbl.items():
                    candidate_names = [str(dep_name)]
                    if isinstance(dep_spec, dict):
                        pkg_alias = dep_spec.get("package")
                        if isinstance(pkg_alias, str) and pkg_alias.strip() and pkg_alias != dep_name:
                            candidate_names.append(pkg_alias)
                    for cname in candidate_names:
                        if cname in FORBIDDEN_F4_CRATES:
                            _add_finding(findings, "ERR-DEP-F4-LOCK-LEAK-001", f"{rel_mf}#{section_label}.{dep_name}",
                                         f"manifest declares forbidden F4 crate {cname!r}",
                                         f"Remove {cname!r} from {rel_mf}.")
                    if isinstance(dep_spec, dict) and "lab-oracle" in (dep_spec.get("features") or []):
                        _add_finding(findings, "ERR-DEP-F4-FEATURE-LEAK-001", f"{rel_mf}#{section_label}.{dep_name}",
                                     f"production dependency enables 'lab-oracle' feature on {dep_name!r}",
                                     "Never enable 'lab-oracle' in production dependencies or build-dependencies.")

            for dep_table in ("dependencies", "build-dependencies"):
                _scan_dep_table(dep_table, mdoc.get(dep_table))
            for cfg_expr, cfg_tbl in (mdoc.get("target") or {}).items():
                if isinstance(cfg_tbl, dict):
                    for dep_table in ("dependencies", "build-dependencies"):
                        _scan_dep_table(f"target.{cfg_expr}.{dep_table}", cfg_tbl.get(dep_table))

        root_mf = repo_root / "Cargo.toml"
        if root_mf.is_file():
            with root_mf.open("rb") as fh:
                ws_doc = tomllib.load(fh)
            for dep_name, dep_spec in ((ws_doc.get("workspace") or {}).get("dependencies") or {}).items():
                candidate_names = [str(dep_name)]
                if isinstance(dep_spec, dict):
                    pkg_alias = dep_spec.get("package")
                    if isinstance(pkg_alias, str) and pkg_alias.strip() and pkg_alias != dep_name:
                        candidate_names.append(pkg_alias)
                for cname in candidate_names:
                    if cname in FORBIDDEN_F4_CRATES:
                        _add_finding(findings, "ERR-DEP-F4-LOCK-LEAK-001", f"Cargo.toml#workspace.dependencies.{dep_name}",
                                     f"workspace.dependencies declares forbidden F4 crate {cname!r}",
                                     f"Remove {cname!r} from root Cargo.toml.")
                if isinstance(dep_spec, dict) and "lab-oracle" in (dep_spec.get("features") or []):
                    _add_finding(findings, "ERR-DEP-F4-FEATURE-LEAK-001", f"Cargo.toml#workspace.dependencies.{dep_name}",
                                 f"workspace.dependencies enables 'lab-oracle' feature on {dep_name!r}",
                                 "Never enable 'lab-oracle' in workspace.dependencies.")

        # 5. Production Rust source scan (crates/*/src/**/*.rs).
        rt_src = crates_dir / "fss-runtime" / "src"
        for rs in sorted(crates_dir.glob("*/src/**/*.rs")):
            summary["rustProdFilesScanned"] += 1
            rel = rs.relative_to(repo_root).as_posix()
            raw = rs.read_text(encoding="utf-8", errors="replace")
            masked = _mask_string_literals(_strip_rust_comments(raw))
            for crate_ident in foreign_model_runtime_absence.find_crate_bindings(
                masked, FORBIDDEN_F4_IDENTS, pre_cleaned=True
            ):
                _add_finding(findings, "ERR-DEP-F4-SOURCE-LEAK-001", rel,
                             f"production source binds forbidden F4 crate {crate_ident!r}",
                             "Remove foreign oracle crate binding from production source.")
            if FOREIGN_PROCESS_RE.search(_strip_rust_comments(raw)):
                _add_finding(findings, "ERR-DEP-F4-SOURCE-LEAK-001", rel,
                             "production source invokes forbidden foreign oracle executable via Command::new",
                             "Remove foreign executable invocation from production source; use pure Rust.")
            if DYNAMIC_LOAD_RE.search(masked):
                _add_finding(findings, "ERR-DEP-F4-SOURCE-LEAK-001", rel,
                             "production source uses dynamic library loading (libloading/dlopen/LoadLibrary)",
                             "Remove dynamic loading from production source.")
            if LAB_SYMBOLS_RE.search(raw):
                if rs == rt_src / "lab.rs":
                    continue
                if rs == rt_src / "lib.rs":
                    for ln, raw_line in foreign_model_runtime_absence.find_ungated_lab_lines(
                        raw, LAB_SYMBOLS_RE, LAB_GATE_LINE_RE
                    ):
                        _add_finding(findings, "ERR-DEP-F4-SOURCE-LEAK-001", f"{rel}:{ln}",
                                     f"ungated lab oracle reference in fss-runtime/src/lib.rs: {raw_line.strip()}",
                                     'Gate behind #[cfg(any(feature = "lab-oracle", test))].')
                else:
                    _add_finding(findings, "ERR-DEP-F4-SOURCE-LEAK-001", rel,
                                 "production source references quarantined fss-runtime lab-oracle symbols",
                                 "Keep all lab-oracle references strictly inside cfg-gated test/lab harnesses.")

        # 6. Build scripts scan (crates/*/build.rs and custom package.build).
        build_scripts, build_errors = foreign_model_runtime_absence.iter_workspace_build_scripts(repo_root)
        for loc, detail in build_errors:
            _add_finding(findings, "ERR-DEP-F4-BUILD-LEAK-001", loc, detail,
                         "Fix or remove malformed/escaping custom package.build script.")
        for bs in build_scripts:
            summary["buildScriptsScanned"] += 1
            rel = bs.relative_to(repo_root.resolve()).as_posix()
            stripped = _strip_rust_comments(bs.read_text(encoding="utf-8", errors="replace"))
            if BUILD_FOREIGN_RE.search(stripped):
                _add_finding(findings, "ERR-DEP-F4-BUILD-LEAK-001", rel,
                             "build script links, generates, or downloads foreign native/network artifact",
                             "Remove native linking or network acquisition from build.rs.")

    return summary


def verify_sealed_lab_runners(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    checked: list[dict[str, Any]] = []
    specs = (
        (
            "scripts/lab_media_differential_runner.py",
            ("laboratory_oracle", "lab:tainted:untrusted_comparator", "oracle_unavailable", "file,pipe"),
        ),
        (
            "scripts/model_differential_oracle.py",
            ("oracle_unavailable", "unexercised"),
        ),
    )
    for rel, required_tokens in specs:
        p = repo_root / rel
        if not p.is_file():
            _add_finding(findings, "ERR-DEP-F4-RUNNER-CONTRACT-001", rel,
                         f"expected sealed lab differential runner missing: {rel}",
                         f"Restore quarantined laboratory runner {rel}.")
            checked.append({"runner": rel, "present": False, "ok": False})
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        missing = [tok for tok in required_tokens if tok not in text]
        if missing:
            _add_finding(findings, "ERR-DEP-F4-RUNNER-CONTRACT-001", rel,
                         f"sealed lab runner missing required quarantine/taint markers: {missing}",
                         "Preserve taint markers, protocol whitelist, and honest oracle_unavailable degradation.")
        checked.append({
            "runner": rel,
            "present": True,
            "sha256": canonical_digest(sha256_bytes(p.read_bytes())),
            "ok": not missing,
        })
    return {"runners": checked}


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    catalog: dict[str, Any],
    closure_summary: dict[str, Any],
) -> dict[str, Any]:
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_catalog = redact_obj(catalog)
    clean_closure = redact_obj(closure_summary)

    summary_lines = [
        "# DEP-CLASS-F4 (laboratory-oracle) Realization & Quarantine Proof Report",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Stable ID:** `{EXPECTED_CLASS_ID}` (`{EXPECTED_CLASS_NAME}` / `{EXPECTED_ADMISSION}`)",
        f"- **Verdict:** `{clean_report['verdict']}`",
        f"- **Terminal State:** `{clean_report['terminalState']}`",
        f"- **Generation Lease:** `{clean_report['leasedGeneration']}`",
        f"- **Excluded F4 Oracles Partitioned:** `{len(clean_catalog.get('excludedOracles', []))}`",
        f"- **Workspace Members Scanned:** `{clean_closure.get('workspaceMembersScanned', 0)}`",
        f"- **Production Rust Files Scanned:** `{clean_closure.get('rustProdFilesScanned', 0)}`",
        f"- **Findings:** `{len(clean_report.get('findings', []))}`",
    ]
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events).encode("utf-8"),
        "oracle_catalog.json": (json.dumps(clean_catalog, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "closure_scan.json": (json.dumps(clean_closure, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in ("report.json", "summary.md", "events.jsonl", "oracle_catalog.json", "closure_scan.json"):
        data = payloads[name]
        qualification_receipt.atomic_write_bytes(bundle_dir / name, data)
        entries.append({
            "path": name,
            "bytes": len(data),
            "sha256": canonical_digest(sha256_bytes(data)),
        })

    manifest = redact_obj({
        "schema": BUNDLE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": clean_report["verdict"],
        "terminalState": clean_report["terminalState"],
        "reportDigest": canonical_digest(sha256_bytes(payloads["report.json"])),
        "files": entries,
    })
    qualification_receipt.atomic_write_bytes(
        bundle_dir / "manifest.json",
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return manifest


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    bdir = bundle_dir.resolve()
    mpath = bdir / "manifest.json"
    if not mpath.is_file():
        return False, {"schema": "fss.dep_class_f4_bundle_verification.v1", "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {"schema": "fss.dep_class_f4_bundle_verification.v1", "verdict": "fail", "errors": [f"malformed manifest JSON: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected bundle schema: {manifest.get('schema')!r}")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        errors.append("manifest.files missing or empty")
        files = []

    seen: set[str] = set()
    digests: dict[str, str] = {}
    for entry in files:
        if not isinstance(entry, dict):
            errors.append("non-object file entry")
            continue
        rel = entry.get("path")
        safe = qualification_receipt.safe_bundle_path(bdir, rel)
        if safe is None:
            errors.append(f"unsafe or escaping bundle path refused: {rel!r}")
            continue
        if (bdir / str(rel)).is_symlink():
            errors.append(f"symlink refused inside proof bundle: {rel!r}")
            continue
        if not safe.is_file():
            errors.append(f"missing bundle member: {rel!r}")
            continue
        raw = safe.read_bytes()
        sha = canonical_digest(sha256_bytes(raw))
        if sha != entry.get("sha256"):
            errors.append(f"digest mismatch for {rel}")
        if len(raw) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}")
        seen.add(str(rel))
        digests[str(rel)] = sha

    required = {"report.json", "summary.md", "events.jsonl", "oracle_catalog.json", "closure_scan.json"}
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required members: {missing}")
    if "report.json" in digests and digests["report.json"] != manifest.get("reportDigest"):
        errors.append("manifest.reportDigest mismatch")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.dep_class_f4_bundle_verification.v1",
        "bundleDir": str(bdir),
        "verdict": "pass" if ok else "fail",
        "bundleVerdict": manifest.get("verdict"),
        "verifiedFiles": len(digests),
        "errors": errors,
    }


def format_surface(report: dict[str, Any], surface: str) -> str:
    clean = redact_obj(report)
    if surface == "json":
        return json.dumps(clean, indent=2, sort_keys=True)
    if surface == "mcp":
        return json.dumps({
            "schema": "fss.mcp.agent_response_envelope.v1",
            "tool": "dep_class_f4_verifier",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }, indent=2, sort_keys=True)
    if surface == "cli":
        return (
            f"DEP-CLASS-F4 laboratory-oracle verdict={clean['verdict']} "
            f"state={clean['terminalState']} oracles={len(clean.get('catalog', {}).get('excludedOracles', []))} "
            f"prod_rs={clean.get('closureScan', {}).get('rustProdFilesScanned', 0)} "
            f"findings={len(clean.get('findings', []))} code={clean.get('errorCode') or 'none'}"
        )
    return (
        f"DEP-CLASS-F4 (laboratory-oracle) Verifier [{clean['verdict'].upper()}]\n"
        f"  Admission rule : {EXPECTED_ADMISSION}\n"
        f"  Terminal state : {clean['terminalState']}\n"
        f"  Generation     : {clean['leasedGeneration']}\n"
        f"  F4 oracles     : {len(clean.get('catalog', {}).get('excludedOracles', []))}\n"
        f"  Findings       : {len(clean.get('findings', []))}"
    )


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    events: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    def emit(phase: str, status: str, detail: dict[str, Any]) -> None:
        events.append({"schema": EVENT_SCHEMA, "seq": len(events), "phase": phase, "status": status, "detail": detail})

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "leasedGeneration": args.generation,
        "verdict": "pass",
        "terminalState": "completed",
        "errorCode": None,
        "recoveryGuidance": "none",
        "constitution": {},
        "catalog": {},
        "closureScan": {},
        "sealedRunners": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-F4-UNAUTHORIZED-001"})
        _add_finding(findings, "ERR-DEP-F4-UNAUTHORIZED-001", "cli", "missing non-empty --authority",
                     "Supply explicit --authority scope token.")
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-F4-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, catalog={}, closure_summary={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(findings, "ERR-DEP-F4-STALE-GENERATION-001", "generation", "stale generation lease",
                     "Re-acquire current generation lease.")
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-F4-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, catalog={}, closure_summary={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        ("constitution_and_mirrors", lambda: report.__setitem__("constitution", verify_constitution_and_mirrors(repo_root, findings))),
        ("registry_allowlist_and_census", lambda: report.__setitem__("catalog", verify_registry_allowlist_and_census(repo_root, findings))),
        (
            "cargo_closure_and_sources",
            lambda: report.__setitem__(
                "closureScan",
                verify_cargo_closure_and_sources(
                    repo_root,
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
        ("sealed_lab_runners", lambda: report.__setitem__("sealedRunners", verify_sealed_lab_runners(repo_root, findings))),
    ]

    cancelled = False
    for idx, (pname, fn) in enumerate(phases):
        if args.cancel_after_phase is not None and idx >= args.cancel_after_phase:
            cancelled = True
            emit("cancellation", "cancelled", {"completedPhases": idx, "remainingPhases": len(phases) - idx})
            break
        before = len(findings)
        fn()
        added = len(findings) - before
        emit(pname, "ok" if added == 0 else "fail", {"newFindings": added})

    if cancelled:
        report.update({
            "verdict": "cancelled",
            "terminalState": "cancelled",
            "errorCode": "ERR-DEP-F4-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run full DEP-CLASS-F4 verification.",
        })
        rc = 1
    elif findings:
        report.update({
            "verdict": "fail",
            "terminalState": "policy_violation",
            "errorCode": findings[0]["code"],
            "recoveryGuidance": findings[0]["remediation"],
        })
        rc = 1
    else:
        rc = 0

    if args.bundle_dir:
        publish_bundle(
            Path(args.bundle_dir),
            report=report,
            events=events,
            catalog=report["catalog"],
            closure_summary=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-CLASS-F4 (laboratory-oracle) realization & quarantine verifier")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify DEP-CLASS-F4 realization, disjunction, and production absence")
    v.add_argument("--authority", default="")
    v.add_argument("--repo-root", default=str(REPO_ROOT))
    v.add_argument("--generation", type=int, default=1)
    v.add_argument("--expected-generation", type=int, default=None)
    v.add_argument("--metadata-json", default=None, help="Inject pre-captured or adversarial cargo metadata JSON")
    v.add_argument("--skip-cargo-metadata", action="store_true", help="Skip spawning cargo metadata (fixture unit tests only)")
    v.add_argument("--cancel-after-phase", type=int, default=None)
    v.add_argument("--bundle-dir", default=None)
    v.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")
    v.set_defaults(func=cmd_verify)

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-CLASS-F4 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
