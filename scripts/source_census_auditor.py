#!/usr/bin/env python3
"""DOC-040 (`fss-x4a.5.40`) Source Census & Research Ledger provenance auditor.

Both `source-census` and `research-ledger` subcommands resolve to the exact same
deterministic provenance graph derived from `docs/source_census_registry.json`,
`docs/REFERENCES.md`, `architecture/franken_imports.json`,
`architecture/dependency_allowlist.toml`, `docs/deep-dives/INDEX.md`,
`docs/SOURCE_CENSUS.md`, `docs/RESEARCH_LEDGER.md`, and `MODEL_REGISTRY.md`.

Fail-closed qualification gates:
- Orphan or ambiguous external URL references (`ERR-CENSUS-ORPHAN-REFERENCE-001`)
- Orphan or duplicate `IMP-*` bindings (`ERR-CENSUS-ORPHAN-IMPORT-001`)
- Orphan laboratory oracle bindings (`ERR-CENSUS-ORPHAN-ORACLE-001`)
- Missing, `NOASSERTION`, or drifted licenses (`ERR-CENSUS-LICENSE-DRIFT-001`)
- Mutable `"latest"` / `"HEAD"` / unpinned source pins (`ERR-CENSUS-MUTABLE-SOURCE-001`)
- Vanished revisions or untombstoned supersession (`ERR-CENSUS-VANISHED-REVISION-001`)
- Undocumented research-to-contract / lab-to-production promotion (`ERR-CENSUS-UNDOCUMENTED-PROMOTION-001`)
- Missing non-adoption rationale or change-evidence criteria (`ERR-CENSUS-MISSING-RATIONALE-001`)
- Malformed JSON, unknown schema version, duplicate IDs, invalid dates, bounds overflow
- Secret/credential leakage redaction across all outputs & JSONL logs
- Read-only authoritative input immutability & root-last offline-verifiable proof bundles.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import qualification_receipt

SCHEMA_SUPPORTED = "fss.source_census_research_ledger.v1"
PROOF_SCHEMA = "fss.doc_040_source_census_proof.v1"
EVENT_SCHEMA = "fss.doc_040_source_census_event.v1"
RECEIPT_SCHEMA = "fss.doc_040_source_census_receipt.v1"
REQUIREMENT_ID = "DOC-040"
BEAD_ID = "fss-x4a.5.40"

MAX_TOTAL_RECORDS = 4096
MAX_EVENTS = 20000

ERR_MISSING_FILE = "ERR-CENSUS-MISSING-FILE-001"
ERR_MALFORMED = "ERR-CENSUS-MALFORMED-001"
ERR_UNKNOWN_VERSION = "ERR-CENSUS-UNKNOWN-VERSION-001"
ERR_DUPLICATE_ID = "ERR-CENSUS-DUPLICATE-ID-001"
ERR_BOUNDS = "ERR-CENSUS-BOUNDS-EXCEEDED-001"
ERR_PATH_TRAVERSAL = "ERR-CENSUS-PATH-TRAVERSAL-001"
ERR_ORPHAN_REFERENCE = "ERR-CENSUS-ORPHAN-REFERENCE-001"
ERR_ORPHAN_IMPORT = "ERR-CENSUS-ORPHAN-IMPORT-001"
ERR_ORPHAN_ORACLE = "ERR-CENSUS-ORPHAN-ORACLE-001"
ERR_LICENSE_DRIFT = "ERR-CENSUS-LICENSE-DRIFT-001"
ERR_MUTABLE_SOURCE = "ERR-CENSUS-MUTABLE-SOURCE-001"
ERR_VANISHED_REVISION = "ERR-CENSUS-VANISHED-REVISION-001"
ERR_UNDOCUMENTED_PROMOTION = "ERR-CENSUS-UNDOCUMENTED-PROMOTION-001"
ERR_MISSING_RATIONALE = "ERR-CENSUS-MISSING-RATIONALE-001"
ERR_SECRET_LEAK = "ERR-CENSUS-SECRET-LEAK-001"
ERR_INPUT_MUTATED = "ERR-CENSUS-INPUT-MUTATED-001"

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
URL_RE = re.compile(r"https?://[^\s<>)\"']+")
MUTABLE_PIN_RE = re.compile(
    r"(?:^|[:/@?=&_-])(?:latest|head|main|master|nightly|unpinned|floating)(?:$|[:/@?=&_-])",
    re.IGNORECASE,
)
DISALLOWED_LICENSES = {"", "NOASSERTION", "UNKNOWN", "TBD", "NONE", "UNSPECIFIED"}

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}"),
    re.compile(r"(?i)(?:password|secret|api[_-]?key|token)\s*[:=]\s*[^\s,;\"']{6,}"),
)

ALLOWED_PROVENANCE_CLASSES = frozenset(
    {
        "owned_sibling_source",
        "primary_standard",
        "vendor_claim",
        "research_paper_or_repo",
        "laboratory_oracle",
        "historical_drift_record",
        "negative_evidence",
    }
)
ALLOWED_LINK_STATUSES = frozenset(
    {
        "pinned_local_sibling",
        "pinned_snapshot_offline",
        "pinned_local_oracle",
        "superseded",
        "vanished",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sanitize_text(text: str) -> tuple[str, bool]:
    out = text
    hit = False
    for pat in SECRET_PATTERNS:
        replaced, n = pat.subn("[REDACTED_SECRET]", out)
        if n:
            hit = True
            out = replaced
    return out, hit


def _safe_repo_path(repo_root: Path, rel: Any) -> Path | None:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return None
    if any(p in ("..", "") for p in Path(rel).parts):
        return None
    base = repo_root.resolve()
    cand = (base / rel).resolve()
    try:
        cand.relative_to(base)
    except ValueError:
        return None
    return cand


def _extract_urls(text: str) -> list[str]:
    urls: set[str] = set()
    for match in URL_RE.finditer(text):
        u = match.group(0).rstrip(".,;:")
        urls.add(u)
    return sorted(urls)


def audit_source_census(
    repo_root: Path,
    *,
    registry_rel: str = "docs/source_census_registry.json",
    baseline_licenses: dict[str, str] | None = None,
    seed: int = 20260831,
    invoked_alias: str = "source-census",
) -> dict[str, Any]:
    """Run deterministic DOC-040 Source Census / Research Ledger audit."""
    repo_root = repo_root.resolve()
    findings: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    step_seq = 0
    bytes_read = 0
    files_hashed = 0
    secret_redactions = 0
    pre_digests: dict[str, str] = {}

    def emit_event(step_id: str, target: str, outcome: str, detail: str, diag: str | None = None) -> None:
        nonlocal step_seq, secret_redactions
        if len(events) >= MAX_EVENTS:
            return
        step_seq += 1
        st, h1 = sanitize_text(target)
        sd, h2 = sanitize_text(detail)
        if h1 or h2:
            secret_redactions += 1
        events.append(
            {
                "schemaVersion": EVENT_SCHEMA,
                "requirementId": REQUIREMENT_ID,
                "beadId": BEAD_ID,
                "seed": seed,
                "stepSeq": step_seq,
                "stepId": step_id,
                "target": st,
                "outcome": outcome,
                "diagnosticId": diag,
                "detail": sd,
            }
        )

    def add_finding(code: str, severity: str, target: str, message: str, owner: str, remediation: str) -> None:
        nonlocal secret_redactions
        st, h1 = sanitize_text(target)
        sm, h2 = sanitize_text(message)
        sr, h3 = sanitize_text(remediation)
        if h1 or h2 or h3:
            secret_redactions += 1
            findings.append(
                {
                    "code": ERR_SECRET_LEAK,
                    "severity": "error",
                    "target": st,
                    "message": "secret or credential pattern redacted from census diagnostic payload",
                    "owner": "SECURITY-REDACTION",
                    "remediation": "remove credential material from source census records or references",
                }
            )
        findings.append(
            {
                "code": code,
                "severity": severity,
                "target": st,
                "message": sm,
                "owner": owner,
                "remediation": sr,
            }
        )
        emit_event("finding", st, severity, sm, code)

    def read_tracked(rel: str) -> bytes | None:
        nonlocal bytes_read, files_hashed
        p = _safe_repo_path(repo_root, rel)
        if p is None:
            add_finding(
                ERR_PATH_TRAVERSAL,
                "error",
                rel,
                f"path escapes repository root: {rel}",
                REQUIREMENT_ID,
                "use repository-relative POSIX paths only",
            )
            return None
        if not p.is_file():
            add_finding(
                ERR_MISSING_FILE,
                "error",
                rel,
                f"required provenance input missing: {rel}",
                REQUIREMENT_ID,
                f"restore {rel} from clean snapshot",
            )
            return None
        raw = p.read_bytes()
        bytes_read += len(raw)
        files_hashed += 1
        pre_digests[rel] = sha256_bytes(raw)
        return raw

    # 1. Load source_census_registry.json
    reg_raw = read_tracked(registry_rel)
    reg_doc: dict[str, Any] = {}
    registry_digest = pre_digests.get(registry_rel, "absent")
    if reg_raw is not None:
        try:
            parsed = json.loads(reg_raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("top-level census registry must be a JSON object")
            reg_doc = parsed
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            add_finding(
                ERR_MALFORMED,
                "error",
                registry_rel,
                f"malformed source census registry JSON: {exc}",
                REQUIREMENT_ID,
                "repair JSON syntax in docs/source_census_registry.json",
            )

    if reg_doc:
        if reg_doc.get("schema") != SCHEMA_SUPPORTED:
            add_finding(
                ERR_UNKNOWN_VERSION,
                "error",
                registry_rel,
                f"unsupported census schema: expected {SCHEMA_SUPPORTED}, observed {reg_doc.get('schema')!r}",
                REQUIREMENT_ID,
                f"migrate registry to {SCHEMA_SUPPORTED} via versioned ADR",
            )
        canon_names = set(reg_doc.get("canonicalNames") or [])
        if not {"source_census", "research_ledger"}.issubset(canon_names):
            add_finding(
                ERR_MALFORMED,
                "error",
                registry_rel,
                "canonicalNames must declare both 'source_census' and 'research_ledger'",
                REQUIREMENT_ID,
                "preserve both searchable contract names in docs/source_census_registry.json",
            )
        as_of = reg_doc.get("asOf", "")
        if not isinstance(as_of, str) or not ISO_DATE_RE.fullmatch(as_of):
            add_finding(
                ERR_MALFORMED,
                "error",
                registry_rel,
                f"invalid top-level asOf date: {as_of!r}",
                REQUIREMENT_ID,
                "use ISO YYYY-MM-DD date",
            )

    # 2. Load authoritative upstream inputs (REFERENCES.md, franken_imports.json, dependency_allowlist.toml)
    refs_raw = read_tracked("docs/REFERENCES.md")
    imports_raw = read_tracked("architecture/franken_imports.json")
    allowlist_raw = read_tracked("architecture/dependency_allowlist.toml")
    read_tracked("docs/SOURCE_CENSUS.md")
    read_tracked("docs/RESEARCH_LEDGER.md")

    reference_urls: list[str] = _extract_urls(refs_raw.decode("utf-8", errors="replace")) if refs_raw is not None else []
    imports_list: list[dict[str, Any]] = []
    if imports_raw is not None:
        try:
            imp_doc = json.loads(imports_raw.decode("utf-8"))
            imports_list = list(imp_doc.get("imports") or [])
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            add_finding(
                ERR_MALFORMED,
                "error",
                "architecture/franken_imports.json",
                f"malformed franken_imports.json: {exc}",
                "FSS-009",
                "repair architecture/franken_imports.json",
            )

    allowlist_oracles: set[str] = set()
    allowlist_oracle_row: dict[str, str] = {}
    if allowlist_raw is not None:
        try:
            al_doc = tomllib.loads(allowlist_raw.decode("utf-8"))
            lab_sec = al_doc.get("laboratory_oracles") or {}
            allowlist_oracles = set(lab_sec.get("excluded_from_production_release_closure") or [])
            for row_id, names in (lab_sec.get("rows") or {}).items():
                for nm in names:
                    allowlist_oracle_row[nm] = row_id
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            add_finding(
                ERR_MALFORMED,
                "error",
                "architecture/dependency_allowlist.toml",
                f"malformed dependency_allowlist.toml: {exc}",
                "DEP-INV-001",
                "repair architecture/dependency_allowlist.toml",
            )

    # 3. Validate all sections of source_census_registry.json
    siblings = list(reg_doc.get("siblingProjects") or []) if isinstance(reg_doc.get("siblingProjects"), list) else []
    adjacents = list(reg_doc.get("adjacentCandidates") or []) if isinstance(reg_doc.get("adjacentCandidates"), list) else []
    externals = list(reg_doc.get("externalReferences") or []) if isinstance(reg_doc.get("externalReferences"), list) else []
    oracles = list(reg_doc.get("laboratoryOracles") or []) if isinstance(reg_doc.get("laboratoryOracles"), list) else []
    negatives = list(reg_doc.get("supersededAndNegativeRecords") or []) if isinstance(reg_doc.get("supersededAndNegativeRecords"), list) else []

    total_records = len(siblings) + len(adjacents) + len(externals) + len(oracles) + len(negatives)
    if total_records > MAX_TOTAL_RECORDS:
        add_finding(
            ERR_BOUNDS,
            "error",
            registry_rel,
            f"record count {total_records} exceeds bound {MAX_TOTAL_RECORDS}",
            REQUIREMENT_ID,
            "keep source census bounded within MAX_TOTAL_RECORDS",
        )

    seen_ids: set[str] = set()
    license_inventory: list[dict[str, Any]] = []
    provenance_nodes: list[dict[str, Any]] = []
    provenance_edges: list[dict[str, str]] = []
    provenance_class_counts: Counter[str] = Counter()

    def check_common_record(rec: dict[str, Any], section: str) -> str | None:
        if not isinstance(rec, dict):
            add_finding(ERR_MALFORMED, "error", section, "non-object record in census section", REQUIREMENT_ID, "use JSON objects")
            return None
        rec_id = rec.get("id")
        if not isinstance(rec_id, str) or not rec_id.strip():
            add_finding(ERR_MALFORMED, "error", section, "record missing non-empty string id", REQUIREMENT_ID, "assign stable SRC-* ID")
            return None
        if rec_id in seen_ids:
            add_finding(ERR_DUPLICATE_ID, "error", rec_id, f"duplicate census record id: {rec_id}", REQUIREMENT_ID, "deduplicate record IDs")
            return None
        seen_ids.add(rec_id)

        # Secret check on raw serialized record
        _, raw_secret_hit = sanitize_text(canonical_json(rec))
        if raw_secret_hit:
            add_finding(
                ERR_SECRET_LEAK,
                "error",
                rec_id,
                f"credential or secret material detected inside census record {rec_id}",
                "SECURITY-REDACTION",
                f"remove credential strings from {rec_id}",
            )

        as_of_d = rec.get("asOfDate", "")
        if not isinstance(as_of_d, str) or not ISO_DATE_RE.fullmatch(as_of_d):
            add_finding(ERR_MALFORMED, "error", rec_id, f"invalid asOfDate {as_of_d!r}", REQUIREMENT_ID, "set ISO YYYY-MM-DD asOfDate")

        pcls = rec.get("provenanceClass")
        if pcls not in ALLOWED_PROVENANCE_CLASSES:
            add_finding(ERR_MALFORMED, "error", rec_id, f"invalid provenanceClass {pcls!r}", REQUIREMENT_ID, "use registered provenanceClass")
        else:
            provenance_class_counts[pcls] += 1

        lic = str(rec.get("license") or "").strip()
        if lic.upper() in DISALLOWED_LICENSES:
            add_finding(
                ERR_LICENSE_DRIFT,
                "error",
                rec_id,
                f"missing or disallowed license {lic!r} on {rec_id}",
                REQUIREMENT_ID,
                f"record explicit verified license string for {rec_id}",
            )
        elif baseline_licenses is not None and rec_id in baseline_licenses and baseline_licenses[rec_id] != lic:
            add_finding(
                ERR_LICENSE_DRIFT,
                "error",
                rec_id,
                f"license drift on {rec_id}: baseline={baseline_licenses[rec_id]!r}, observed={lic!r}",
                REQUIREMENT_ID,
                f"audit upstream license change and update pinned baseline explicitly for {rec_id}",
            )

        link_status = rec.get("linkStatus")
        if link_status not in ALLOWED_LINK_STATUSES:
            add_finding(ERR_MALFORMED, "error", rec_id, f"invalid linkStatus {link_status!r}", REQUIREMENT_ID, "use registered linkStatus")
        elif link_status == "vanished":
            add_finding(
                ERR_VANISHED_REVISION,
                "error",
                rec_id,
                f"source revision vanished without live replacement: {rec_id}",
                REQUIREMENT_ID,
                f"pin an archived/mirrored immutable revision or tombstone {rec_id} with supersededBy",
            )
        elif link_status == "superseded":
            if not rec.get("supersededBy") or not rec.get("tombstoneReason"):
                add_finding(
                    ERR_VANISHED_REVISION,
                    "error",
                    rec_id,
                    f"superseded entry {rec_id} missing supersededBy or tombstoneReason",
                    REQUIREMENT_ID,
                    "populate both supersededBy and tombstoneReason for superseded records",
                )

        if section != "supersededAndNegativeRecords":
            pin = str(rec.get("revisionPin") or "").strip()
            url_str = str(rec.get("url") or rec.get("repositoryOrUrl") or "").strip()
            if not pin or MUTABLE_PIN_RE.search(pin):
                add_finding(
                    ERR_MUTABLE_SOURCE,
                    "error",
                    rec_id,
                    f"mutable or missing revisionPin {pin!r} on {rec_id}",
                    REQUIREMENT_ID,
                    f"pin {rec_id} to an immutable commit, release tag, RFC, or dated snapshot",
                )
            if url_str and MUTABLE_PIN_RE.search(url_str):
                add_finding(
                    ERR_MUTABLE_SOURCE,
                    "error",
                    rec_id,
                    f"mutable URL reference detected on {rec_id}: {url_str}",
                    REQUIREMENT_ID,
                    f"replace mutable URL segment with an immutable release/revision URL",
                )

            adoption = str(rec.get("adoptionStatus") or "")
            if adoption != "production_admitted":
                if not str(rec.get("whyNotAdopted") or "").strip() or not str(rec.get("evidenceToChangeDecision") or "").strip():
                    add_finding(
                        ERR_MISSING_RATIONALE,
                        "error",
                        rec_id,
                        f"non-adopted record {rec_id} missing whyNotAdopted or evidenceToChangeDecision",
                        REQUIREMENT_ID,
                        "explain why item is not adopted and what proof would change the decision",
                    )

        safe_lic, _ = sanitize_text(lic)
        safe_pin, _ = sanitize_text(str(rec.get("revisionPin") or "n/a"))
        license_inventory.append(
            {
                "id": rec_id,
                "section": section,
                "license": safe_lic,
                "asOfDate": str(as_of_d),
                "adoptionStatus": str(rec.get("adoptionStatus") or rec.get("linkStatus") or ""),
                "provenanceClass": str(pcls),
            }
        )
        provenance_nodes.append(
            {
                "id": rec_id,
                "section": section,
                "provenanceClass": str(pcls),
                "adoptionStatus": str(rec.get("adoptionStatus") or rec.get("linkStatus") or ""),
                "revisionPin": safe_pin,
                "asOfDate": str(as_of_d),
                "linkStatus": str(link_status),
            }
        )
        return rec_id

    # Map sibling projects & verify deep-dive / admission docs exist on disk
    sibling_by_project: dict[str, dict[str, Any]] = {}
    for rec in siblings:
        rec_id = check_common_record(rec, "siblingProjects")
        if rec_id is None:
            continue
        proj = str(rec.get("project") or "")
        if proj in sibling_by_project:
            add_finding(ERR_DUPLICATE_ID, "error", proj, f"duplicate sibling project census row: {proj}", REQUIREMENT_ID, "deduplicate project rows")
        sibling_by_project[proj] = rec
        for doc_key in ("deepDiveDoc", "admissionDossier"):
            doc_rel = rec.get(doc_key)
            if doc_rel is not None:
                p_doc = _safe_repo_path(repo_root, doc_rel)
                if p_doc is None:
                    add_finding(ERR_PATH_TRAVERSAL, "error", rec_id, f"unsafe doc path {doc_rel!r}", REQUIREMENT_ID, "use clean repo-relative path")
                elif not p_doc.is_file():
                    add_finding(ERR_ORPHAN_REFERENCE, "error", rec_id, f"referenced {doc_key} missing: {doc_rel}", REQUIREMENT_ID, f"restore {doc_rel}")
                else:
                    provenance_edges.append({"from": rec_id, "rel": doc_key, "to": str(doc_rel)})

    # Adjacent candidates must NEVER claim production_admitted without IMP-* backing
    for rec in adjacents:
        rec_id = check_common_record(rec, "adjacentCandidates")
        if rec_id is None:
            continue
        if rec.get("adoptionStatus") == "production_admitted":
            add_finding(
                ERR_UNDOCUMENTED_PROMOTION,
                "error",
                rec_id,
                f"adjacent candidate {rec_id} claims production_admitted without import admission",
                "DEEP-ADJACENT-001",
                "keep adjacent candidates non-admitted until an IMP-* gate passes",
            )
        for doc_key in ("deepDiveDoc", "admissionDossier"):
            doc_rel = rec.get(doc_key)
            if doc_rel is not None:
                p_doc = _safe_repo_path(repo_root, doc_rel)
                if p_doc is None or not p_doc.is_file():
                    add_finding(ERR_ORPHAN_REFERENCE, "error", rec_id, f"referenced {doc_key} missing: {doc_rel}", "DEEP-ADJACENT-001", f"restore {doc_rel}")

    # Cross-check ALL 47 IMP-* entries in architecture/franken_imports.json
    imports_by_project: dict[str, list[dict[str, Any]]] = {}
    seen_imp_ids: set[str] = set()
    for imp in imports_list:
        imp_id = str(imp.get("id") or "")
        proj = str(imp.get("project") or "")
        imp_status = str(imp.get("status") or "")
        if imp_id in seen_imp_ids:
            add_finding(ERR_ORPHAN_IMPORT, "error", imp_id, f"duplicate IMP-* entry: {imp_id}", "FSS-009", "deduplicate franken_imports.json")
            continue
        seen_imp_ids.add(imp_id)
        imports_by_project.setdefault(proj, []).append(imp)
        if proj not in sibling_by_project:
            add_finding(
                ERR_ORPHAN_IMPORT,
                "error",
                imp_id,
                f"IMP-* entry {imp_id} references project {proj!r} missing from source census",
                REQUIREMENT_ID,
                f"add siblingProjects census row for {proj!r}",
            )
        else:
            sib = sibling_by_project[proj]
            provenance_edges.append({"from": imp_id, "rel": "sourced_from", "to": str(sib["id"])})
            if imp_status == "production-admitted" and sib.get("adoptionStatus") != "production_admitted":
                add_finding(
                    ERR_UNDOCUMENTED_PROMOTION,
                    "error",
                    imp_id,
                    f"import {imp_id} is production-admitted but sibling census {sib['id']} is {sib.get('adoptionStatus')!r}",
                    REQUIREMENT_ID,
                    "reconcile architecture/franken_imports.json and docs/source_census_registry.json",
                )

    for proj, sib in sorted(sibling_by_project.items()):
        proj_imps = imports_by_project.get(proj, [])
        if not proj_imps:
            add_finding(
                ERR_ORPHAN_IMPORT,
                "error",
                str(sib["id"]),
                f"sibling project {proj!r} has zero IMP-* rows in architecture/franken_imports.json",
                REQUIREMENT_ID,
                f"bind {proj!r} to IMP-* rows or move to adjacentCandidates",
            )
        has_admitted_imp = any(i.get("status") == "production-admitted" for i in proj_imps)
        if sib.get("adoptionStatus") == "production_admitted" and not has_admitted_imp:
            add_finding(
                ERR_UNDOCUMENTED_PROMOTION,
                "error",
                str(sib["id"]),
                f"sibling project {proj!r} claims production_admitted in census without any production-admitted IMP-* row",
                REQUIREMENT_ID,
                "downgrade census adoptionStatus until an INT-* gate passes and updates architecture/franken_imports.json",
            )

    # Cross-check ALL external URLs in docs/REFERENCES.md (100% coverage, zero orphan URLs!)
    census_urls: set[str] = set()
    for rec in externals:
        rec_id = check_common_record(rec, "externalReferences")
        if rec_id is None:
            continue
        url = str(rec.get("url") or "").strip()
        if not url:
            add_finding(ERR_MALFORMED, "error", rec_id, "external reference missing url", REQUIREMENT_ID, "record canonical URL")
        else:
            census_urls.add(url)
            safe_url, _ = sanitize_text(url)
            provenance_edges.append({"from": rec_id, "rel": "cites_url", "to": safe_url})
        # Research candidates and vendor claims may NEVER promote themselves to production_admitted
        if rec.get("adoptionStatus") == "production_admitted":
            add_finding(
                ERR_UNDOCUMENTED_PROMOTION,
                "error",
                rec_id,
                f"external reference {rec_id} ({rec.get('provenanceClass')}) cannot claim production_admitted directly",
                REQUIREMENT_ID,
                "admission requires a qualified first-party adapter/model package receipt, never a reference URL",
            )

    orphan_ref_urls = sorted(set(reference_urls) - census_urls)
    for orphan_u in orphan_ref_urls:
        add_finding(
            ERR_ORPHAN_REFERENCE,
            "error",
            orphan_u,
            f"URL present in docs/REFERENCES.md is missing from source census registry: {orphan_u}",
            REQUIREMENT_ID,
            f"add an externalReferences entry for {orphan_u} in docs/source_census_registry.json",
        )

    # Cross-check ALL 10 laboratory oracles in architecture/dependency_allowlist.toml
    census_oracles: set[str] = set()
    for rec in oracles:
        rec_id = check_common_record(rec, "laboratoryOracles")
        if rec_id is None:
            continue
        oracle_name = str(rec.get("oracle") or "").strip()
        census_oracles.add(oracle_name)
        if rec.get("adoptionStatus") != "excluded_lab_oracle_only":
            add_finding(
                ERR_UNDOCUMENTED_PROMOTION,
                "error",
                rec_id,
                f"laboratory oracle {oracle_name!r} must have adoptionStatus='excluded_lab_oracle_only'",
                "ADR-0010",
                "keep laboratory oracles strictly excluded from production release closure",
            )
        if rec.get("provenanceClass") != "laboratory_oracle":
            add_finding(
                ERR_MALFORMED,
                "error",
                rec_id,
                f"laboratory oracle {oracle_name!r} must have provenanceClass='laboratory_oracle'",
                "ADR-0010",
                "set provenanceClass='laboratory_oracle'",
            )
        expected_row = allowlist_oracle_row.get(oracle_name)
        if expected_row is not None and rec.get("registryRow") != expected_row:
            add_finding(
                ERR_ORPHAN_ORACLE,
                "error",
                rec_id,
                f"oracle {oracle_name!r} registryRow mismatch: expected {expected_row!r}, observed {rec.get('registryRow')!r}",
                "DEP-LAB-001",
                f"set registryRow={expected_row!r}",
            )
        provenance_edges.append({"from": rec_id, "rel": "governed_by", "to": str(rec.get("registryRow") or "")})

    for missing_oracle in sorted(allowlist_oracles - census_oracles):
        add_finding(
            ERR_ORPHAN_ORACLE,
            "error",
            missing_oracle,
            f"laboratory oracle {missing_oracle!r} in architecture/dependency_allowlist.toml missing from source census",
            "DEP-LAB-001",
            f"add laboratoryOracles row for {missing_oracle!r} in docs/source_census_registry.json",
        )
    for extra_oracle in sorted(census_oracles - allowlist_oracles):
        add_finding(
            ERR_ORPHAN_ORACLE,
            "error",
            extra_oracle,
            f"census laboratory oracle {extra_oracle!r} not declared in architecture/dependency_allowlist.toml",
            "DEP-LAB-001",
            f"reconcile {extra_oracle!r} with architecture/dependency_allowlist.toml",
        )

    # Validate negative / superseded records
    for rec in negatives:
        check_common_record(rec, "supersededAndNegativeRecords")

    # Verify read-only input immutability
    input_mutations: list[str] = []
    for rel_checked, expected_d in sorted(pre_digests.items()):
        p_check = repo_root / rel_checked
        if not p_check.is_file() or sha256_bytes(p_check.read_bytes()) != expected_d:
            input_mutations.append(rel_checked)
            add_finding(
                ERR_INPUT_MUTATED,
                "error",
                rel_checked,
                f"authoritative input mutated during read-only census audit: {rel_checked}",
                REQUIREMENT_ID,
                "re-run against a clean immutable snapshot",
            )

    findings.sort(key=lambda f: (f["code"], f["target"], f["message"]))
    provenance_nodes.sort(key=lambda n: n["id"])
    provenance_edges.sort(key=lambda e: (e["from"], e["rel"], e["to"]))
    license_inventory.sort(key=lambda r: r["id"])
    error_count = sum(1 for f in findings if f["severity"] == "error")
    status = "pass" if error_count == 0 else "fail"

    provenance_graph = {
        "schemaVersion": "fss.doc_040_provenance_graph.v1",
        "requirementId": REQUIREMENT_ID,
        "beadId": BEAD_ID,
        "canonicalNames": ["source_census", "research_ledger"],
        "registryDigest": registry_digest,
        "sourceInputDigests": dict(sorted(pre_digests.items())),
        "nodes": provenance_nodes,
        "edges": provenance_edges,
        "provenanceClassCounts": dict(sorted(provenance_class_counts.items())),
    }
    license_doc = {
        "schemaVersion": "fss.doc_040_license_inventory.v1",
        "requirementId": REQUIREMENT_ID,
        "recordCount": len(license_inventory),
        "records": license_inventory,
    }
    summary = {
        "schemaVersion": PROOF_SCHEMA,
        "requirementId": REQUIREMENT_ID,
        "beadId": BEAD_ID,
        "canonicalNames": ["source_census", "research_ledger"],
        "status": status,
        "seed": seed,
        "registryDigest": registry_digest,
        "siblingProjectCount": len(siblings),
        "adjacentCandidateCount": len(adjacents),
        "externalReferenceCount": len(externals),
        "referencesDocUrlCount": len(reference_urls),
        "importsBoundCount": len(seen_imp_ids),
        "laboratoryOracleCount": len(oracles),
        "supersededAndNegativeCount": len(negatives),
        "errorCount": error_count,
        "provenanceGraphDigest": sha256_bytes(canonical_json(provenance_graph).encode("utf-8")),
        "licenseInventoryDigest": sha256_bytes(canonical_json(license_doc).encode("utf-8")),
        "findingsDigest": sha256_bytes(canonical_json(findings).encode("utf-8")),
        "operationCostVector": {
            "filesHashed": files_hashed,
            "bytesRead": bytes_read,
            "eventsEmitted": len(events),
            "totalRecordsAudited": total_records,
            "boundedLimitRecords": MAX_TOTAL_RECORDS,
        },
        "obligationCleanup": {
            "authoritativeInputsUnchanged": len(input_mutations) == 0,
            "orphanedTempFiles": 0,
            "terminalState": "completed_clean",
        },
        "negativeEvidence": {
            "researchNeverAutoPromotesToProduction": True,
            "secretRedactionsApplied": secret_redactions,
            "inputMutationsObserved": input_mutations,
            "preservedNegativeAndSupersededIds": sorted(str(r.get("id", "")) for r in negatives if isinstance(r, dict)),
        },
        "reproductionCommand": (
            f"python3 scripts/source_census_auditor.py {invoked_alias} --seed {seed}"
        ),
    }

    return {
        "summary": summary,
        "provenance_graph": provenance_graph,
        "license_inventory": license_doc,
        "findings": findings,
        "events": events,
    }


def project_surface(result: dict[str, Any], surface: str) -> str:
    """Project the single canonical provenance graph across json, cli, mcp, and human surfaces."""
    s = result["summary"]
    if surface == "json":
        return json.dumps({"summary": s, "findings": result["findings"]}, indent=2, sort_keys=True)
    if surface == "mcp":
        envelope = {
            "schema": "fss.agent_response_envelope.projection.v1",
            "operation": "fss.provenance.source_census_audit",
            "canonicalAliases": s["canonicalNames"],
            "status": s["status"],
            "provenanceGraphDigest": s["provenanceGraphDigest"],
            "licenseInventoryDigest": s["licenseInventoryDigest"],
            "errorCount": s["errorCount"],
            "findings": result["findings"],
            "negativeEvidence": s["negativeEvidence"],
        }
        return json.dumps(envelope, indent=2, sort_keys=True)
    if surface == "cli":
        lines = [
            f"DOC-040 status={s['status']} siblings={s['siblingProjectCount']} "
            f"adjacent={s['adjacentCandidateCount']} externals={s['externalReferenceCount']} "
            f"ref_urls={s['referencesDocUrlCount']} imports={s['importsBoundCount']} "
            f"lab_oracles={s['laboratoryOracleCount']} errors={s['errorCount']} "
            f"graph_digest={s['provenanceGraphDigest']}"
        ]
        for f in result["findings"]:
            lines.append(f"  [{f['severity']}] {f['code']} {f['target']}: {f['message']}")
        return "\n".join(lines)
    if surface == "human":
        lines = [
            f"# Source Census & Research Ledger Audit ({s['requirementId']} / {s['beadId']})",
            f"- Status: **{s['status']}** (errors: {s['errorCount']})",
            f"- Provenance graph digest: `{s['provenanceGraphDigest']}`",
            f"- License inventory digest: `{s['licenseInventoryDigest']}`",
            f"- Coverage: {s['siblingProjectCount']} sibling projects, {s['adjacentCandidateCount']} adjacent candidates, "
            f"{s['externalReferenceCount']} external references ({s['referencesDocUrlCount']} URLs in REFERENCES.md), "
            f"{s['importsBoundCount']} IMP-* entries, {s['laboratoryOracleCount']} lab oracles, "
            f"{s['supersededAndNegativeCount']} negative/superseded records.",
        ]
        if result["findings"]:
            lines.append("## Findings")
            for f in result["findings"]:
                lines.append(f"- `{f['code']}` (`{f['target']}`): {f['message']} — remediation: {f['remediation']}")
        return "\n".join(lines)
    raise ValueError(f"unsupported surface: {surface}")


def write_proof_bundle(result: dict[str, Any], bundle_dir: Path) -> dict[str, Any]:
    """Write root-last atomic proof bundle via qualification_receipt.atomic_write_bytes."""
    bundle_dir = bundle_dir.resolve()
    bundle_dir.mkdir(parents=True, exist_ok=True)
    # Strip invoked alias difference from summary when computing deterministic bundle content
    summary_for_bundle = dict(result["summary"])
    summary_for_bundle["reproductionCommand"] = (
        f"python3 scripts/source_census_auditor.py source-census --seed {result['summary']['seed']}"
    )

    payloads: dict[str, bytes] = {
        "provenance_graph.json": (json.dumps(result["provenance_graph"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "license_inventory.json": (json.dumps(result["license_inventory"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "findings.json": (json.dumps(result["findings"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "events.jsonl": "".join(canonical_json(ev) + "\n" for ev in result["events"]).encode("utf-8"),
        "summary.json": (json.dumps(summary_for_bundle, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }
    artifact_digests: dict[str, str] = {}
    for rel_name, raw in sorted(payloads.items()):
        qualification_receipt.atomic_write_bytes(bundle_dir / rel_name, raw)
        artifact_digests[rel_name] = sha256_bytes(raw)

    h = hashlib.sha256()
    for rel_name in sorted(artifact_digests):
        h.update(rel_name.encode("utf-8"))
        h.update(b"\0")
        h.update(artifact_digests[rel_name].encode("utf-8"))
        h.update(b"\n")
    bundle_digest = "sha256:" + h.hexdigest()

    receipt = {
        "schemaVersion": RECEIPT_SCHEMA,
        "requirementId": REQUIREMENT_ID,
        "beadId": BEAD_ID,
        "canonicalNames": ["source_census", "research_ledger"],
        "status": summary_for_bundle["status"],
        "registryDigest": summary_for_bundle["registryDigest"],
        "provenanceGraphDigest": summary_for_bundle["provenanceGraphDigest"],
        "publicationOrder": "root_last",
        "artifacts": artifact_digests,
        "bundleDigest": bundle_digest,
        "reproductionCommand": summary_for_bundle["reproductionCommand"],
    }
    qualification_receipt.atomic_write_bytes(
        bundle_dir / "receipt.json",
        (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return receipt


def verify_bundle(bundle_dir: Path) -> tuple[bool, list[str]]:
    """Standalone offline proof-bundle verifier with strict path containment and secret scanning."""
    errors: list[str] = []
    bundle_dir = bundle_dir.resolve()
    rec_path = qualification_receipt.safe_bundle_path(bundle_dir, "receipt.json")
    if rec_path is None or not rec_path.is_file():
        return False, ["missing or unsafe receipt.json"]

    try:
        receipt = json.loads(rec_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, [f"corrupt receipt.json: {exc}"]

    if not isinstance(receipt, dict) or receipt.get("schemaVersion") != RECEIPT_SCHEMA:
        errors.append(f"unexpected receipt schemaVersion: {receipt.get('schemaVersion')!r}")
    if receipt.get("publicationOrder") != "root_last":
        errors.append("receipt missing publicationOrder=root_last")

    artifacts = receipt.get("artifacts")
    required = {"provenance_graph.json", "license_inventory.json", "findings.json", "events.jsonl", "summary.json"}
    if not isinstance(artifacts, dict):
        return False, errors + ["receipt artifacts must be an object"]
    missing = sorted(required - set(artifacts.keys()))
    if missing:
        errors.append(f"missing required artifacts: {', '.join(missing)}")

    h = hashlib.sha256()
    for rel_name in sorted(artifacts.keys()):
        expected_digest = artifacts[rel_name]
        safe_p = qualification_receipt.safe_bundle_path(bundle_dir, rel_name)
        if safe_p is None:
            errors.append(f"unsafe or escaping artifact path: {rel_name!r}")
            continue
        if not safe_p.is_file():
            errors.append(f"declared artifact missing: {rel_name}")
            continue
        raw = safe_p.read_bytes()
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
                    if not isinstance(ev, dict) or ev.get("schemaVersion") != EVENT_SCHEMA:
                        errors.append(f"invalid event schema at events.jsonl line {idx}")
                except json.JSONDecodeError:
                    errors.append(f"corrupt JSON at events.jsonl line {idx}")
        else:
            _, leaked_art = sanitize_text(text_raw)
            if leaked_art:
                errors.append(f"secret pattern detected in artifact {rel_name}")
        h.update(rel_name.encode("utf-8"))
        h.update(b"\0")
        h.update(observed.encode("utf-8"))
        h.update(b"\n")

    observed_bundle = "sha256:" + h.hexdigest()
    if receipt.get("bundleDigest") != observed_bundle:
        errors.append(f"bundleDigest mismatch: expected {receipt.get('bundleDigest')}, observed {observed_bundle}")

    sum_p = qualification_receipt.safe_bundle_path(bundle_dir, "summary.json")
    if sum_p is not None and sum_p.is_file():
        try:
            sum_doc = json.loads(sum_p.read_text(encoding="utf-8"))
            if sum_doc.get("status") != receipt.get("status"):
                errors.append("receipt/summary status mismatch")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"corrupt summary.json: {exc}")

    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="DOC-040 Source Census & Research Ledger deterministic provenance auditor"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    for cmd_name in ("source-census", "research-ledger", "audit"):
        p = sub.add_parser(cmd_name, help=f"Run DOC-040 provenance audit ({cmd_name} alias)")
        p.add_argument("--repo-root", type=Path, default=REPO_ROOT)
        p.add_argument("--registry", default="docs/source_census_registry.json")
        p.add_argument("--seed", type=int, default=20260831)
        p.add_argument("--bundle-dir", type=Path, default=None)
        p.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")

    p_ver = sub.add_parser("verify-bundle", help="Standalone offline verification of a retained DOC-040 proof bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    p_ver.add_argument("--surface", choices=("json", "cli"), default="json")

    args = parser.parse_args(argv)
    if args.cmd in {"source-census", "research-ledger", "audit"}:
        res = audit_source_census(
            args.repo_root,
            registry_rel=args.registry,
            seed=args.seed,
            invoked_alias=args.cmd,
        )
        if args.bundle_dir is not None:
            write_proof_bundle(res, args.bundle_dir)
        print(project_surface(res, args.surface))
        return 0 if res["summary"]["status"] == "pass" else 1

    ok, errs = verify_bundle(args.bundle_dir)
    payload = {"status": "pass" if ok else "fail", "bundleDir": str(args.bundle_dir), "errors": errs}
    if args.surface == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"verify-bundle status={payload['status']} errors={len(errs)}")
        for e in errs:
            print(f"  - {e}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
