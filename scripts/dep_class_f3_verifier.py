#!/usr/bin/env python3
"""DEP-CLASS-F3 (fss-x4a.30.88.19): Realize dependency class DEP-CLASS-F3
(fundamental-rust-data-shape / DEP-record-and-transitive-audit).

Authoritative machine contract:
  - Stable ID: `DEP-CLASS-F3`
  - Name: `fundamental-rust-data-shape`
  - Admission rule: `DEP-record-and-transitive-audit`
  - Sources:
      * `architecture/dependency_constitution.json`
      * `docs/DEPENDENCY_CONSTITUTION.md` & root `DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependencies.json` & `registries/DEPENDENCIES.md`
      * `architecture/dependency_allowlist.toml`
      * `Cargo.toml`, `Cargo.lock`, `cargo metadata --locked --offline --all-features`
      * `crates/*/Cargo.toml`, `crates/*/src/**/*.rs`

Fails closed on any unclassified external crate in Cargo.lock or resolved cargo metadata,
multiply-classified or misclassified DEP-CLASS-F3 registry rows, overlap between Class F3
and forbidden/laboratory-oracle/in-house classes, silent admission of exception candidates
or resolved drift (`DRIFT-008` `thiserror`), `serde` durable-format authority in production
Rust crates, missing pending owner decision (`fss-ndxis`) preservation, or constitution/
mirror/policy drift.
Publishes 6 secret-redacted bundle files root-last via `qualification_receipt.atomic_write_bytes`
and verifies offline via `verify-bundle` using `qualification_receipt.safe_bundle_path`.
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

import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_class_f3_report.v1"
BUNDLE_SCHEMA = "fss.dep_class_f3_bundle.v1"
EVENT_SCHEMA = "fss.dep_class_f3_event.v1"
CATALOG_SCHEMA = "fss.dep_class_f3_catalog.v1"
VERIFIER_GENERATION = "fss-dep-class-f3-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-CLASS-F3",
    "className": "fundamental-rust-data-shape",
    "admissionRule": "DEP-record-and-transitive-audit",
    "beadId": "fss-x4a.30.88.19",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
}

EXPECTED_CLASS_ID = "DEP-CLASS-F3"
EXPECTED_CLASS_NAME = "fundamental-rust-data-shape"
EXPECTED_ADMISSION = "DEP-record-and-transitive-audit"
EXPECTED_MD_ROW = "Machine row: `DEP-CLASS-F3` · name `fundamental-rust-data-shape` · admission `DEP-record-and-transitive-audit`"
EXPECTED_F3_REGISTRY_ROWS = frozenset({"DEP-FUND-001", "DEP-EXCEPTION-001", "DEP-CLOSURE-001"})

# Durable-ledger / canonical-storage crates where serde durable-byte authority is strictly forbidden.
DURABLE_AUTHORITY_CRATES = frozenset({
    "fss-core",
    "fss-ledger",
    "fss-object",
    "fss-publication",
    "fss-packet",
    "fss-container",
})

SERDE_DERIVE_RE = re.compile(
    r"#\s*\[\s*derive\s*\([^)]*\b(?:Serialize|Deserialize)\b"
)
SERDE_USE_RE = re.compile(r"\b(?:use|extern\s+crate)\s+(?:::)?(?:serde|serde_json)\b")

_RUST_LEX_RE = re.compile(r'"(?:[^"\\]|\\.)*"|/\*[\s\S]*?\*/|//[^\n]*')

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


def _strip_rust_comments(text: str) -> str:
    return _RUST_LEX_RE.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", text)


def _mask_string_literals(text: str) -> str:
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)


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


def verify_constitution_and_mirrors(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    const_path = repo_root / "architecture" / "dependency_constitution.json"
    docs_md = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    root_md = repo_root / "DEPENDENCY_CONSTITUTION.md"
    info: dict[str, Any] = {"ok": False}

    if not const_path.is_file():
        _add_finding(findings, "ERR-DEP-F3-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                     "dependency_constitution.json missing", "Restore architecture/dependency_constitution.json.")
    else:
        try:
            raw = const_path.read_bytes()
            doc = json.loads(raw.decode("utf-8"))
            info["constitutionSha256"] = canonical_digest(sha256_bytes(raw))
            info["generation"] = doc.get("generation")
            info["freezeDigest"] = doc.get("freezeDigest")
            f3_rows = [c for c in (doc.get("classes") or []) if isinstance(c, dict) and c.get("id") == EXPECTED_CLASS_ID]
            if len(f3_rows) != 1:
                _add_finding(findings, "ERR-DEP-F3-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json#classes",
                             f"expected exactly 1 {EXPECTED_CLASS_ID} row, found {len(f3_rows)}",
                             "Maintain exact single DEP-CLASS-F3 row without renumbering.")
            else:
                row = f3_rows[0]
                if row.get("name") != EXPECTED_CLASS_NAME or row.get("admission") != EXPECTED_ADMISSION:
                    _add_finding(findings, "ERR-DEP-F3-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json#DEP-CLASS-F3",
                                 f"row mismatch: name={row.get('name')!r}, admission={row.get('admission')!r}",
                                 f"Restore name={EXPECTED_CLASS_NAME!r}, admission={EXPECTED_ADMISSION!r}.")
            prod = doc.get("production") or {}
            if prod.get("serdeDurableFormatAuthority") is not False:
                _add_finding(findings, "ERR-DEP-F3-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json#production.serdeDurableFormatAuthority",
                             f"serdeDurableFormatAuthority must be false, got {prod.get('serdeDurableFormatAuthority')!r}",
                             "Set production.serdeDurableFormatAuthority = false.")
            if prod.get("closedUniverse") is not True:
                _add_finding(findings, "ERR-DEP-F3-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json#production.closedUniverse",
                             f"closedUniverse must be true, got {prod.get('closedUniverse')!r}",
                             "Set production.closedUniverse = true.")
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-F3-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                         f"malformed JSON: {exc}", "Fix architecture/dependency_constitution.json.")

    if not docs_md.is_file() or not root_md.is_file():
        _add_finding(findings, "ERR-DEP-F3-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                     "root or docs DEPENDENCY_CONSTITUTION.md missing",
                     "Maintain byte-identical root and docs DEPENDENCY_CONSTITUTION.md mirrors.")
    else:
        db = docs_md.read_bytes()
        rb = root_md.read_bytes()
        info["constitutionMdSha256"] = canonical_digest(sha256_bytes(db))
        if db != rb:
            _add_finding(findings, "ERR-DEP-F3-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                         "root DEPENDENCY_CONSTITUTION.md diverged from docs/DEPENDENCY_CONSTITUTION.md",
                         "Synchronize root and docs DEPENDENCY_CONSTITUTION.md byte-for-byte.")
        if EXPECTED_MD_ROW not in db.decode("utf-8", errors="replace"):
            _add_finding(findings, "ERR-DEP-F3-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                         f"missing exact Class F3 machine-row binding: {EXPECTED_MD_ROW}",
                         "Restore exact DEP-CLASS-F3 machine row in Section 2.4.")

    info["ok"] = len(findings) == 0
    return info


def verify_registry_allowlist_and_pending_decisions(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> tuple[dict[str, Any], set[str], set[str], set[str]]:
    deps_path = repo_root / "architecture" / "dependencies.json"
    allow_path = repo_root / "architecture" / "dependency_allowlist.toml"
    deps_md = repo_root / "registries" / "DEPENDENCIES.md"

    catalog: dict[str, Any] = {
        "schema": CATALOG_SCHEMA,
        "f3RegistryRows": [],
        "fundamentalCrates": [],
        "asupersyncClosureCount": 0,
        "exceptionCandidates": [],
        "resolvedDrifts": {},
        "pendingOwnerDecisions": {},
    }
    allowed_f3_union: set[str] = set()
    forbidden_crates: set[str] = set()
    exception_candidates: set[str] = set()

    if not deps_path.is_file() or not allow_path.is_file():
        _add_finding(findings, "ERR-DEP-F3-REGISTRY-DRIFT-001", "architecture/",
                     "dependencies.json or dependency_allowlist.toml missing",
                     "Restore both machine dependency authority files.")
        return catalog, allowed_f3_union, forbidden_crates, exception_candidates

    try:
        deps_doc = json.loads(deps_path.read_text(encoding="utf-8"))
        allow_doc = tomllib.loads(allow_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        _add_finding(findings, "ERR-DEP-F3-REGISTRY-DRIFT-001", "architecture/",
                     f"failed to parse dependencies.json or dependency_allowlist.toml: {exc}",
                     "Fix malformed JSON/TOML in machine dependency authorities.")
        return catalog, allowed_f3_union, forbidden_crates, exception_candidates

    # 1. Verify exact DEP-CLASS-F3 rows in architecture/dependencies.json (strictly disjoint from F0/F1/F2/F4).
    f3_ids: set[str] = set()
    for row in (deps_doc.get("dependencies") or []):
        if not isinstance(row, dict):
            continue
        rid = str(row.get("id", ""))
        c_primary = row.get("constitutionClass")
        c_list = row.get("constitutionClasses") or []
        has_f3 = (c_primary == EXPECTED_CLASS_ID) or (EXPECTED_CLASS_ID in c_list)
        if not has_f3:
            continue
        if c_primary != EXPECTED_CLASS_ID or set(c_list) != {EXPECTED_CLASS_ID}:
            _add_finding(
                findings,
                "ERR-DEP-F3-MULTI-CLASSIFIED-001",
                f"architecture/dependencies.json#{rid}",
                f"F3 row {rid} is multiply/mis-classified: primary={c_primary!r}, classes={c_list!r}",
                "Keep DEP-CLASS-F3 strictly disjoint from F0/F1/F2/F4.",
            )
        if row.get("status") != "active":
            _add_finding(
                findings,
                "ERR-DEP-F3-REGISTRY-DRIFT-001",
                f"architecture/dependencies.json#{rid}",
                f"F3 row {rid} status={row.get('status')!r}, expected 'active'",
                "Maintain active F3 rows without silently dropping or renumbering.",
            )
        f3_ids.add(rid)
        catalog["f3RegistryRows"].append({
            "id": rid,
            "class": row.get("class"),
            "scope": row.get("scope"),
            "rule": row.get("rule"),
        })

    if f3_ids != EXPECTED_F3_REGISTRY_ROWS:
        _add_finding(
            findings,
            "ERR-DEP-F3-REGISTRY-DRIFT-001",
            "architecture/dependencies.json",
            f"expected F3 rows {sorted(EXPECTED_F3_REGISTRY_ROWS)}, found {sorted(f3_ids)}",
            "Keep exact DEP-FUND-001, DEP-EXCEPTION-001, and DEP-CLOSURE-001 rows.",
        )

    # 2. Verify registries/DEPENDENCIES.md mirrors all 3 F3 rows.
    if deps_md.is_file():
        md_txt = deps_md.read_text(encoding="utf-8", errors="replace")
        for rid in sorted(EXPECTED_F3_REGISTRY_ROWS):
            if f"| `{rid}` | `DEP-CLASS-F3` |" not in md_txt:
                _add_finding(
                    findings,
                    "ERR-DEP-F3-REGISTRY-DRIFT-001",
                    f"registries/DEPENDENCIES.md#{rid}",
                    f"human mirror missing exact DEP-CLASS-F3 row for {rid}",
                    "Synchronize registries/DEPENDENCIES.md with architecture/dependencies.json.",
                )

    # 3. Verify dependency_allowlist.toml policies, fundamental bucket, closure bucket, exceptions, drifts, pending decisions.
    pol = allow_doc.get("policy") or {}
    for pk, expected in (
        ("closed_universe", True),
        ("direct_crates_must_be_allowlisted", True),
        ("transitive_closure_must_be_censused", True),
        ("new_external_dependency_requires_dep_record_and_adr", True),
        ("serde_may_not_define_durable_bytes", True),
    ):
        if pol.get(pk) is not expected:
            _add_finding(
                findings,
                "ERR-DEP-F3-POLICY-DRIFT-001",
                f"architecture/dependency_allowlist.toml#policy.{pk}",
                f"[policy].{pk} expected {expected!r}, got {pol.get(pk)!r}",
                f"Set [policy].{pk} = {str(expected).lower()}.",
            )

    fund_list = list((allow_doc.get("fundamental") or {}).get("allowed_subject_to_audit") or [])
    closure_list = list((allow_doc.get("asupersync_closure") or {}).get("crates") or [])
    exc_list = list((allow_doc.get("exception_candidates") or {}).get("not_admitted_without_dep_record_adr_and_release_evidence") or [])
    forb_list = list((allow_doc.get("forbidden") or {}).get("crates") or [])
    lab_list = list((allow_doc.get("laboratory_oracles") or {}).get("excluded_from_production_release_closure") or [])
    resolved_drifts = dict(allow_doc.get("resolved_drifts") or {})
    pending_decisions = dict(allow_doc.get("pending_owner_decisions") or {})

    catalog["fundamentalCrates"] = sorted(fund_list)
    catalog["asupersyncClosureCount"] = len(closure_list)
    catalog["exceptionCandidates"] = sorted(exc_list)
    catalog["resolvedDrifts"] = resolved_drifts
    catalog["pendingOwnerDecisions"] = pending_decisions

    fund_set = set(fund_list)
    closure_set = set(closure_list)
    exception_candidates = set(exc_list)
    forbidden_crates = set(forb_list)
    lab_set = set(lab_list)
    allowed_f3_union = fund_set | closure_set

    if not fund_set:
        _add_finding(findings, "ERR-DEP-F3-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml#fundamental",
                     "fundamental.allowed_subject_to_audit is empty", "Preserve fundamental audit list.")

    # Disjointness checks: F3 fundamental/closure MUST NOT overlap forbidden crates or F4 lab oracles.
    for bucket_label, bset in (("fundamental", fund_set), ("asupersync_closure", closure_set)):
        overlap_forb = sorted(bset & forbidden_crates)
        if overlap_forb:
            _add_finding(
                findings,
                "ERR-DEP-F3-MULTI-CLASSIFIED-001",
                f"architecture/dependency_allowlist.toml#{bucket_label}",
                f"F3 bucket {bucket_label!r} overlaps [forbidden].crates: {overlap_forb}",
                "Remove forbidden crates from F3 allowlist buckets.",
            )
        overlap_lab = sorted(bset & lab_set)
        if overlap_lab:
            _add_finding(
                findings,
                "ERR-DEP-F3-MULTI-CLASSIFIED-001",
                f"architecture/dependency_allowlist.toml#{bucket_label}",
                f"F3 bucket {bucket_label!r} overlaps [laboratory_oracles]: {overlap_lab}",
                "Keep DEP-CLASS-F3 and DEP-CLASS-F4 strictly disjoint.",
            )

    # Fundamental bucket MUST NOT silently absorb unadmitted exception candidates (e.g., thiserror, blake3, rustls).
    overlap_exc = sorted(fund_set & exception_candidates)
    if overlap_exc:
        _add_finding(
            findings,
            "ERR-DEP-F3-UNADMITTED-EXCEPTION-001",
            "architecture/dependency_allowlist.toml#fundamental",
            f"unadmitted exception candidate(s) silently promoted into [fundamental]: {overlap_exc}",
            "Exception candidates require an individual DEP record, ADR, transitive audit, and release evidence.",
        )

    # Preserve DRIFT-008 (`thiserror` resolved drift record) & pending owner decision `fss-ndxis` honestly!
    if "thiserror" not in resolved_drifts:
        _add_finding(
            findings,
            "ERR-DEP-F3-DRIFT-ERASED-001",
            "architecture/dependency_allowlist.toml#resolved_drifts",
            "DRIFT-008 resolved drift record for 'thiserror' missing",
            "Preserve [resolved_drifts].thiserror per ADR-0012; never silently erase resolved drifts.",
        )
    ndxis = pending_decisions.get("fss-ndxis")
    if not isinstance(ndxis, dict) or ndxis.get("registry_row") != "DEP-FUND-001":
        _add_finding(
            findings,
            "ERR-DEP-F3-PENDING-DECISION-ERASED-001",
            "architecture/dependency_allowlist.toml#pending_owner_decisions.fss-ndxis",
            "open owner decision fss-ndxis on DEP-FUND-001 (serde/serde_json) missing or altered",
            "Preserve pending owner decisions explicitly until the owner resolves them.",
        )

    return catalog, allowed_f3_union, forbidden_crates, exception_candidates


def verify_closed_universe_and_serde_boundary(
    repo_root: Path,
    allowed_f3_union: set[str],
    forbidden_crates: set[str],
    findings: list[dict[str, Any]],
    *,
    metadata_json_path: Path | None = None,
    skip_cargo_metadata: bool = False,
) -> dict[str, Any]:
    scan: dict[str, Any] = {
        "cargoLockPackageCount": 0,
        "cargoLockSha256": None,
        "metadataExecuted": False,
        "metadataPackageCount": 0,
        "workspaceMembersScanned": 0,
        "rustProdFilesScanned": 0,
        "unclassifiedPackages": [],
    }

    root_cargo = repo_root / "Cargo.toml"
    ws_names: set[str] = set()
    if root_cargo.is_file():
        rc_doc = tomllib.loads(root_cargo.read_text(encoding="utf-8"))
        for mem in ((rc_doc.get("workspace") or {}).get("members") or []):
            ws_names.add(Path(str(mem)).name)

    admitted_universe = allowed_f3_union | ws_names | {"asupersync"}

    # 1. Cargo.lock closed-universe classification proof.
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _add_finding(findings, "ERR-DEP-F3-UNCLASSIFIED-CRATE-001", "Cargo.lock",
                     "Cargo.lock missing", "Ensure locked Cargo.lock exists.")
    else:
        lb = lock_path.read_bytes()
        scan["cargoLockSha256"] = canonical_digest(sha256_bytes(lb))
        ldoc = tomllib.loads(lb.decode("utf-8"))
        pkgs = ldoc.get("package") or []
        scan["cargoLockPackageCount"] = len(pkgs)
        unclassified: list[str] = []
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            pname = str(pkg.get("name", ""))
            if pname in forbidden_crates:
                _add_finding(findings, "ERR-DEP-F3-FORBIDDEN-CRATE-001", f"Cargo.lock:{pname}",
                             f"forbidden crate {pname!r} resolved in Cargo.lock",
                             f"Remove {pname!r} from workspace dependency graph.")
            elif pname not in admitted_universe:
                unclassified.append(pname)
                _add_finding(
                    findings,
                    "ERR-DEP-F3-UNCLASSIFIED-CRATE-001",
                    f"Cargo.lock:{pname}",
                    f"unclassified external crate {pname!r} present in Cargo.lock without F1/F2/F3 admission",
                    f"Remove {pname!r} or complete DEP record + ADR + transitive closure audit before admission.",
                )
        scan["unclassifiedPackages"] = sorted(set(unclassified))

    # 2. Locked-offline cargo metadata --all-features (or injected fixture JSON).
    meta_doc: dict[str, Any] | None = None
    if metadata_json_path is not None:
        try:
            meta_doc = json.loads(metadata_json_path.read_text(encoding="utf-8"))
            scan["metadataExecuted"] = True
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-F3-METADATA-FAILED-001", str(metadata_json_path),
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
                    "ERR-DEP-F3-METADATA-FAILED-001",
                    "cargo metadata",
                    f"cargo metadata --locked --offline --all-features failed (exit {res.returncode}): {redact_text(res.stderr[:256])}",
                    "Keep workspace manifests and Cargo.lock locked and offline-resolvable.",
                )
            else:
                meta_doc = json.loads(res.stdout)
                scan["metadataExecuted"] = True
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-F3-METADATA-FAILED-001", "cargo metadata",
                         f"cargo metadata execution error: {exc}",
                         "Verify pinned cargo toolchain is available offline.")

    if isinstance(meta_doc, dict):
        pkgs = meta_doc.get("packages") or []
        scan["metadataPackageCount"] = len(pkgs)
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            pname = str(pkg.get("name", ""))
            if pname in forbidden_crates:
                _add_finding(findings, "ERR-DEP-F3-FORBIDDEN-CRATE-001", f"cargo-metadata:{pname}",
                             f"resolved cargo metadata contains forbidden crate {pname!r}",
                             f"Remove {pname!r} from workspace graph.")
            elif pname not in admitted_universe:
                _add_finding(
                    findings,
                    "ERR-DEP-F3-UNCLASSIFIED-CRATE-001",
                    f"cargo-metadata:{pname}",
                    f"resolved cargo metadata contains unclassified crate {pname!r}",
                    f"Classify and audit {pname!r} via DEP record + ADR or remove it.",
                )

    # 3. Workspace manifests (DRIFT-008: no direct thiserror; no default-features on fundamental deps) &
    #    durable-format crates (serde cannot define durable bytes!).
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for member in sorted(crates_dir.iterdir()):
            mf = member / "Cargo.toml"
            if not mf.is_file():
                continue
            scan["workspaceMembersScanned"] += 1
            rel_mf = mf.relative_to(repo_root).as_posix()
            mdoc = tomllib.loads(mf.read_text(encoding="utf-8"))
            for sec in ("dependencies", "build-dependencies"):
                for dep_k, dep_s in (mdoc.get(sec) or {}).items():
                    pkg_n = dep_s.get("package", dep_k) if isinstance(dep_s, dict) else dep_k
                    if pkg_n == "thiserror":
                        _add_finding(
                            findings,
                            "ERR-DEP-F3-UNADMITTED-EXCEPTION-001",
                            f"{rel_mf}#{sec}.{dep_k}",
                            "direct dependency on 'thiserror' violates ADR-0012 / DRIFT-008 (not directly admitted)",
                            "Remove direct 'thiserror' dependency from workspace crate manifest.",
                        )
                    if pkg_n in {"serde", "serde_json"} and (
                        not isinstance(dep_s, dict) or dep_s.get("default-features") is not False
                    ):
                        _add_finding(
                            findings,
                            "ERR-DEP-F3-DEFAULT-FEATURES-001",
                            f"{rel_mf}#{sec}.{dep_k}",
                            f"fundamental crate {pkg_n!r} must explicitly disable default-features = false",
                            f"Set default-features = false and name every enabled feature on {pkg_n!r}.",
                        )

        for rs in sorted(crates_dir.glob("*/src/**/*.rs")):
            scan["rustProdFilesScanned"] += 1
            crate_name = rs.relative_to(crates_dir).parts[0]
            if crate_name not in DURABLE_AUTHORITY_CRATES:
                continue
            rel = rs.relative_to(repo_root).as_posix()
            stripped = _strip_rust_comments(rs.read_text(encoding="utf-8", errors="replace"))
            masked = _mask_string_literals(stripped)
            if SERDE_DERIVE_RE.search(masked) or SERDE_USE_RE.search(masked):
                _add_finding(
                    findings,
                    "ERR-DEP-F3-SERDE-DURABLE-001",
                    rel,
                    f"durable-format crate {crate_name!r} uses serde/serde_json (serde may not define durable bytes)",
                    "Use first-party canonical binary encoding (CanonicalEncode/CanonicalDecode), never serde, for durable bytes.",
                )

    return scan


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    catalog: dict[str, Any],
    closure_scan: dict[str, Any],
) -> dict[str, Any]:
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_catalog = redact_obj(catalog)
    clean_closure = redact_obj(closure_scan)

    summary_lines = [
        "# DEP-CLASS-F3 (fundamental-rust-data-shape) Realization Report",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Stable ID:** `{EXPECTED_CLASS_ID}` (`{EXPECTED_CLASS_NAME}` / `{EXPECTED_ADMISSION}`)",
        f"- **Verdict:** `{clean_report['verdict']}`",
        f"- **Terminal State:** `{clean_report['terminalState']}`",
        f"- **Generation Lease:** `{clean_report['leasedGeneration']}`",
        f"- **F3 Registry Rows:** `{len(clean_catalog.get('f3RegistryRows', []))}`",
        f"- **Fundamental Crates:** `{clean_catalog.get('fundamentalCrates', [])}`",
        f"- **Pending Owner Decisions Preserved:** `{sorted((clean_catalog.get('pendingOwnerDecisions') or {}).keys())}`",
        f"- **Cargo.lock Packages Classified:** `{clean_closure.get('cargoLockPackageCount', 0)}`",
        f"- **Findings:** `{len(clean_report.get('findings', []))}`",
    ]
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events).encode("utf-8"),
        "f3_catalog.json": (json.dumps(clean_catalog, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "closure_scan.json": (json.dumps(clean_closure, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in ("report.json", "summary.md", "events.jsonl", "f3_catalog.json", "closure_scan.json"):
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
        return False, {"schema": "fss.dep_class_f3_bundle_verification.v1", "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {"schema": "fss.dep_class_f3_bundle_verification.v1", "verdict": "fail", "errors": [f"malformed manifest JSON: {exc}"]}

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

    required = {"report.json", "summary.md", "events.jsonl", "f3_catalog.json", "closure_scan.json"}
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required members: {missing}")
    if "report.json" in digests and digests["report.json"] != manifest.get("reportDigest"):
        errors.append("manifest.reportDigest mismatch")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.dep_class_f3_bundle_verification.v1",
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
            "tool": "dep_class_f3_verifier",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }, indent=2, sort_keys=True)
    if surface == "cli":
        pending = ",".join(sorted((clean.get("catalog", {}).get("pendingOwnerDecisions") or {}).keys())) or "none"
        return (
            f"DEP-CLASS-F3 fundamental_rust verdict={clean['verdict']} "
            f"state={clean['terminalState']} "
            f"lock_pkgs={clean.get('closureScan', {}).get('cargoLockPackageCount', 0)} "
            f"pending={pending} "
            f"findings={len(clean.get('findings', []))} code={clean.get('errorCode') or 'none'}"
        )
    return (
        f"DEP-CLASS-F3 (fundamental-rust-data-shape) Verifier [{clean['verdict'].upper()}]\n"
        f"  Admission rule : {EXPECTED_ADMISSION}\n"
        f"  Terminal state : {clean['terminalState']}\n"
        f"  Generation     : {clean['leasedGeneration']}\n"
        f"  Pending owner  : {sorted((clean.get('catalog', {}).get('pendingOwnerDecisions') or {}).keys())}\n"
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
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-F3-UNAUTHORIZED-001"})
        _add_finding(findings, "ERR-DEP-F3-UNAUTHORIZED-001", "cli", "missing non-empty --authority",
                     "Supply explicit --authority scope token.")
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-F3-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, catalog={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(findings, "ERR-DEP-F3-STALE-GENERATION-001", "generation", "stale generation lease",
                     "Re-acquire current generation lease.")
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-F3-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, catalog={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    state: dict[str, Any] = {"allowed_f3": set(), "forbidden": set()}

    def run_phase2() -> None:
        cat, allowed_f3, forb, _exc = verify_registry_allowlist_and_pending_decisions(repo_root, findings)
        report["catalog"] = cat
        state["allowed_f3"] = allowed_f3
        state["forbidden"] = forb

    phases = [
        ("constitution_and_mirrors", lambda: report.__setitem__("constitution", verify_constitution_and_mirrors(repo_root, findings))),
        ("registry_allowlist_and_pending_decisions", run_phase2),
        (
            "closed_universe_and_serde_boundary",
            lambda: report.__setitem__(
                "closureScan",
                verify_closed_universe_and_serde_boundary(
                    repo_root,
                    state["allowed_f3"],
                    state["forbidden"],
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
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
            "errorCode": "ERR-DEP-F3-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run full DEP-CLASS-F3 verification.",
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
            closure_scan=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-CLASS-F3 (fundamental-rust-data-shape) realization verifier")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify DEP-CLASS-F3 realization, closed-universe classification, and serde boundary")
    v.add_argument("--authority", default="")
    v.add_argument("--repo-root", default=str(REPO_ROOT))
    v.add_argument("--generation", type=int, default=1)
    v.add_argument("--expected-generation", type=int, default=None)
    v.add_argument("--metadata-json", default=None)
    v.add_argument("--skip-cargo-metadata", action="store_true")
    v.add_argument("--cancel-after-phase", type=int, default=None)
    v.add_argument("--bundle-dir", default=None)
    v.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")
    v.set_defaults(func=cmd_verify)

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-CLASS-F3 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
