#!/usr/bin/env python3
"""scripts/gate000_declaration_constitution.py — Complete declaration-only
architecture constitution validator for GATE-000 (`fss-x4a.1.25`,
`REG-CONSTITUTION-DECLARATION-001`) + standalone proof verifier.

Key guarantees:
  1. Versioned exhaustive namespace grammar (`fss.namespace_grammar.v2`)
     covering all registered stable ID families including variable-width
     `NS-*` scenario IDs (`NS-1`..`NS-15`, etc.), recomputing per-family and
     total counts from exact active source bytes with NO hard-coded historical
     total (`1,076`).
  2. Distinguishes `definition`, `reference`, `alias`, `successor`, and
     `tombstone` occurrences — NEVER hides repeated definitions (`GOAL-019/020`,
     `NS-9/10`) through set deduplication.
  3. Reconciles historical collisions against `architecture/stable_id_resolution.json`,
     risk crosswalk against `architecture/risk_crosswalk.json`, canonical
     root/docs mirrors against `architecture/repository_manifest.json`, and
     runs the real declaration-stage checkers (`stable_id_audit.py`,
     `architecture_registry_consistency.py`, `dependency_dag_checker.py`,
     `claim_proof_bundle_checker.py`, `schema_validate.py`, `slo_validate.py`).
  4. Keeps claim maturity strictly orthogonal (`declared`, `implemented`,
     `directly_tested`, `proof_retained`, `narrowly_qualified`, `released`,
     `unsupported`, `drifted`, `conflicted`) and rejects later-stage
     realization leakage (`REG-CROSS-REGISTRY-001`, `DOC-001`, `DOC-002`,
     `WP-190`, `FSS-250`) into the GATE-000 declaration closure.
  5. Collects ALL findings without stopping after the first error, detects
     source mutation during scan, records a complete operation-cost vector
     (CPU, wall, RSS high-water, I/O bytes, storage bytes, network=0, artifact
     size, diagnostic cardinality, operator burden, budget start/used/remaining),
     and emits root-last JSONL + proof bundle verifiable standalone via
     `verify-bundle`.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.gate000_declaration_constitution_proof.v1"
EVENT_SCHEMA = "fss.gate000_declaration_constitution_event.v1"
NAMESPACE_GRAMMAR_VERSION = "fss.namespace_grammar.v2"
BEAD_ID = "fss-x4a.1.25"
REF_ID = "REG-CONSTITUTION-DECLARATION-001"

# Exhaustive, ordered namespace grammar (including variable-width NS-\d+).
NAMESPACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("NS", re.compile(r"\bNS-(?:[1-9][0-9]*)\b")),
    ("GOAL", re.compile(r"\bGOAL-[0-9]{3}\b")),
    ("NONGOAL", re.compile(r"\bNONGOAL-[0-9]{3}\b")),
    ("SEC", re.compile(r"\bSEC-[0-9]{3}\b")),
    ("PRIV", re.compile(r"\bPRIV-[0-9]{3}\b")),
    ("INV", re.compile(r"\bINV-[0-9]{3}\b")),
    ("FSS", re.compile(r"\bFSS-[0-9]{3}\b")),
    ("GATE", re.compile(r"\bGATE-[0-9]{3}\b")),
    ("WP", re.compile(r"\bWP-[0-9]{3}\b")),
    ("QL", re.compile(r"\bQL-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("TEST", re.compile(r"\bTEST-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("RISK", re.compile(r"\bRISK-(?:[A-Z]+-)?[0-9]{3}\b")),
    ("OPEN", re.compile(r"\bOPEN-[0-9]{3}\b")),
    ("DRIFT", re.compile(r"\bDRIFT-[0-9]{3}\b")),
    ("ADR", re.compile(r"\bADR-[0-9]{4}\b")),
    ("CAP", re.compile(r"\bCAP-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("ERR", re.compile(r"\bERR-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("DEP", re.compile(r"\bDEP-[A-Z][A-Z0-9-]*-(?:F[0-9]|[0-9]{3})\b")),
    ("IMP", re.compile(r"\bIMP-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("INT", re.compile(r"\bINT-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("MODEL", re.compile(r"\bMODEL-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("REL-INV", re.compile(r"\bREL-INV-[0-9]{3}\b")),
    ("SLO", re.compile(r"\bSLO-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("DOC", re.compile(r"\bDOC-[0-9]{3}\b")),
    ("ALG", re.compile(r"\bALG-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("PUB", re.compile(r"\bPUB-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("CLAIM", re.compile(r"\bCLAIM-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
    ("FORMAL", re.compile(r"\bFORMAL-[0-9]{3}\b")),
    ("REG", re.compile(r"\bREG-[A-Z][A-Z0-9-]*-[0-9]{3}\b")),
)

# Later-stage realization/release deliverables that MUST NOT become GATE-000 declaration prerequisites.
FORBIDDEN_LATER_STAGE_GATE000_PREREQS = frozenset(
    {
        "REG-CROSS-REGISTRY-001",
        "DOC-001",
        "DOC-002",
        "WP-190",
        "FSS-250",
        "QL-RELEASE-001",
        "GATE-120",
    }
)

# Eight canonical root constitutions required to be byte-identical to their docs/ mirrors.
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

HEADING_DEF_RE = re.compile(r"^\s*#{1,6}\s+.*?`?(?P<id>[A-Z][A-Z0-9-]*-[0-9A-Z]+)`?(?:\s*[—–:-]\s*(?P<title>.+))?$")
TABLE_ROW_DEF_RE = re.compile(r"^\s*\|\s*`?(?P<id>[A-Z][A-Z0-9-]*-[0-9A-Z]+)`?\s*\|(?P<rest>.*)$")
BULLET_DEF_RE = re.compile(r"^\s*-\s+\*\*`?(?P<id>[A-Z][A-Z0-9-]*-[0-9A-Z]+)`?(?:\s*[—–:-]\s*(?P<title>[^*]+))?\*\*")


@lru_cache(maxsize=16)
def _git_rev_parse(repo_root_str: str, rev: str) -> str:
    p = subprocess.run(["git", "-C", repo_root_str, "rev-parse", rev], capture_output=True, text=True, timeout=60)
    return p.stdout.strip() if p.returncode == 0 else "unavailable"


DECLARATION_EXTERNAL_CHECKERS: tuple[tuple[str, str], ...] = (
    ("stable_id_audit", "scripts/stable_id_audit.py"),
    ("architecture_registry_consistency", "scripts/architecture_registry_consistency.py"),
    ("dependency_dag_checker", "scripts/dependency_dag_checker.py"),
    ("claim_proof_bundle_checker", "scripts/claim_proof_bundle_checker.py"),
    ("schema_validate", "scripts/schema_validate.py"),
    ("slo_validate", "scripts/slo_validate.py"),
)


@lru_cache(maxsize=4)
def _run_declaration_checkers_cached(repo_root_str: str, snapshot_key: str) -> tuple[tuple[str, dict[str, Any]], ...]:
    """Run all 6 declaration-stage checkers in parallel, cached per (repo_root, normative_snapshot_digest)."""
    del snapshot_key

    def _run_one(item: tuple[str, str]) -> tuple[str, dict[str, Any]]:
        name, script = item
        t0 = time.monotonic_ns()
        p = subprocess.run([sys.executable, script], cwd=repo_root_str, capture_output=True, text=True, timeout=240)
        ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
        comb = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        return name, {
            "script": script,
            "returncode": p.returncode,
            "ok": p.returncode == 0,
            "elapsedMs": ms,
            "outputDigest": sha256_bytes(comb.encode("utf-8")),
        }

    with ThreadPoolExecutor(max_workers=len(DECLARATION_EXTERNAL_CHECKERS)) as pool:
        return tuple(pool.map(_run_one, DECLARATION_EXTERNAL_CHECKERS))


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def classify_id_family(identifier: str) -> str | None:
    for family, pat in NAMESPACE_PATTERNS:
        if pat.fullmatch(identifier):
            return family
    return None


def scan_text_occurrences(
    rel_path: str,
    text: str,
    *,
    alias_map: dict[tuple[str, str], str] | None = None,
    tombstoned_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Scans a single text document with the exhaustive namespace grammar and classifies
    every occurrence as `definition`, `reference`, `alias`, `successor`, or `tombstone`
    without deduplicating repeated definitions."""
    alias_map = alias_map or {}
    tombstoned_ids = tombstoned_ids or set()
    occurrences: list[dict[str, Any]] = []

    for lineno, line in enumerate(text.splitlines(), 1):
        line_lower = line.lower()
        def_id: str | None = None
        def_title = ""

        m_head = HEADING_DEF_RE.match(line)
        m_row = TABLE_ROW_DEF_RE.match(line)
        m_bul = BULLET_DEF_RE.match(line)
        if m_head and classify_id_family(m_head.group("id")):
            def_id = m_head.group("id")
            def_title = (m_head.group("title") or "").strip().strip("`*")
        elif m_row and classify_id_family(m_row.group("id")):
            def_id = m_row.group("id")
            def_title = m_row.group("rest").split("|", 1)[0].strip().strip("`*")
        elif m_bul and classify_id_family(m_bul.group("id")):
            def_id = m_bul.group("id")
            def_title = (m_bul.group("title") or "").strip().strip("`*")

        # Scan all matches across all registered namespace families (avoiding shorter suffix overlaps).
        spans: list[tuple[int, int, str, str]] = []
        for family, pat in NAMESPACE_PATTERNS:
            for m in pat.finditer(line):
                spans.append((m.start(), m.end(), family, m.group(0)))
        spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
        filtered: list[tuple[int, int, str, str]] = []
        last_end = -1
        for st, en, fam, tok in spans:
            if st < last_end:
                continue
            filtered.append((st, en, fam, tok))
            last_end = en

        for st, _en, family, tok in filtered:
            kind = "reference"
            canonical = tok
            if tok in tombstoned_ids or ("tombstone" in line_lower and tok == def_id):
                kind = "tombstone"
            elif def_id == tok and st < 32:
                # Check if this (legacyId, title) is a remapped historical collision alias!
                title_key = (tok, def_title.lower())
                if title_key in alias_map:
                    canonical = alias_map[title_key]
                    kind = "alias" if canonical != tok else "definition"
                elif "superseded by" in line_lower or "successor" in line_lower:
                    kind = "successor"
                else:
                    kind = "definition"
            elif "alias" in line_lower and tok in {k[0] for k in alias_map}:
                kind = "alias"
            elif "superseded by" in line_lower:
                kind = "successor"

            fp = sha256_bytes(f"{rel_path}:{lineno}:{family}:{tok}:{kind}:{def_title.lower()}".encode("utf-8"))
            occurrences.append(
                {
                    "path": rel_path,
                    "line": lineno,
                    "family": family,
                    "id": tok,
                    "canonicalId": canonical,
                    "kind": kind,
                    "title": def_title if kind in ("definition", "alias", "tombstone") else "",
                    "fingerprint": fp,
                }
            )
    return occurrences


def validate_declaration_corpus(
    repo_root: Path,
    *,
    declared_gate000_prereqs: list[str] | None = None,
    simulate_source_mutation: bool = False,
    extra_documents: dict[str, str] | None = None,
    run_external_checkers: bool = True,
) -> dict[str, Any]:
    """Read-only deterministic declaration-constitution validator over exact source bytes."""
    t_wall_start = time.monotonic_ns()
    ru_start = resource.getrusage(resource.RUSAGE_SELF)
    io_bytes_read = 0
    findings: list[dict[str, Any]] = []

    def _add_finding(code: str, severity: str, path: str, detail: str, owner: str, repair: str) -> None:
        findings.append(
            {
                "code": code,
                "severity": severity,
                "path": path,
                "detail": detail,
                "owner": owner,
                "repair": repair,
            }
        )

    # 1. Load repository manifest and pin authoritative declaration corpus paths.
    manifest_path = repo_root / "architecture" / "repository_manifest.json"
    if not manifest_path.is_file():
        _add_finding(
            "ERR-GATE000-MANIFEST-MISSING-001",
            "error",
            "architecture/repository_manifest.json",
            "repository_manifest.json is absent",
            "REG-REPOSITORY-MANIFEST-001",
            "restore architecture/repository_manifest.json from clean snapshot",
        )
        manifest_doc: dict[str, Any] = {}
        normative_paths: list[str] = []
    else:
        raw = manifest_path.read_bytes()
        io_bytes_read += len(raw)
        try:
            manifest_doc = json.loads(raw.decode("utf-8"))
            normative_paths = list(manifest_doc.get("normative") or [])
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _add_finding(
                "ERR-GATE000-MANIFEST-CORRUPT-001",
                "error",
                "architecture/repository_manifest.json",
                f"invalid JSON: {exc}",
                "REG-REPOSITORY-MANIFEST-001",
                "repair malformed JSON syntax in repository_manifest.json",
            )
            manifest_doc = {}
            normative_paths = []

    # 2. Load stable_id_resolution.json to classify known historical collisions (GOAL-019/020, NS-9/10).
    alias_map: dict[tuple[str, str], str] = {}
    res_path = repo_root / "architecture" / "stable_id_resolution.json"
    if not res_path.is_file():
        _add_finding(
            "ERR-GATE000-STABLE-ID-RES-MISSING-001",
            "error",
            "architecture/stable_id_resolution.json",
            "stable_id_resolution.json missing",
            "fss-x4a.1.25",
            "restore architecture/stable_id_resolution.json",
        )
    else:
        raw = res_path.read_bytes()
        io_bytes_read += len(raw)
        res_doc = json.loads(raw.decode("utf-8"))
        for row in res_doc.get("resolutions") or []:
            alias_map[(str(row.get("legacyId", "")), str(row.get("title", "")).lower())] = str(row.get("canonicalId", ""))

    # 3. Record pre-scan digests of all normative files to detect source mutation during scan!
    pre_scan_digests: dict[str, str] = {}
    file_texts: dict[str, str] = {}
    for rel in sorted(set(normative_paths)):
        p = repo_root / rel
        if not p.is_file():
            _add_finding(
                "ERR-GATE000-NORMATIVE-FILE-MISSING-001",
                "error",
                rel,
                f"normative file declared in repository_manifest.json is missing: {rel}",
                "REG-REPOSITORY-MANIFEST-001",
                f"restore {rel} or update repository_manifest.json with ADR",
            )
            continue
        raw = p.read_bytes()
        io_bytes_read += len(raw)
        pre_scan_digests[rel] = sha256_bytes(raw)
        file_texts[rel] = raw.decode("utf-8", errors="replace")

    if extra_documents:
        for rel, txt in sorted(extra_documents.items()):
            raw = txt.encode("utf-8")
            io_bytes_read += len(raw)
            pre_scan_digests[rel] = sha256_bytes(raw)
            file_texts[rel] = txt

    # 4. Verify all 8 byte-identical root/docs constitution mirrors.
    mirror_results: list[dict[str, Any]] = []
    for root_rel, doc_rel in CANONICAL_MIRROR_PAIRS:
        d_root = pre_scan_digests.get(root_rel)
        d_doc = pre_scan_digests.get(doc_rel)
        identical = (d_root is not None) and (d_root == d_doc)
        mirror_results.append({"root": root_rel, "mirror": doc_rel, "identical": identical, "sha256": d_root})
        if not identical:
            _add_finding(
                "ERR-GATE000-MIRROR-DRIFT-001",
                "error",
                f"{root_rel} <-> {doc_rel}",
                f"canonical mirror digest mismatch: root={d_root} mirror={d_doc}",
                "DRIFT-MIRROR",
                f"synchronize {root_rel} and {doc_rel} byte-for-byte",
            )

    # 5. Exhaustive namespace census over exact source bytes (NEVER hard-coded 1,076!).
    tombstoned_ids: set[str] = set()
    slos_md = repo_root / "registries" / "SLOS.md"
    if slos_md.is_file():
        for ln in slos_md.read_text(encoding="utf-8", errors="replace").splitlines():
            if "tombstone" in ln.lower():
                for _, pat in NAMESPACE_PATTERNS:
                    for m in pat.finditer(ln):
                        tombstoned_ids.add(m.group(0))

    per_family_unique: dict[str, set[str]] = defaultdict(set)
    per_family_occurrences: Counter[str] = Counter()
    kind_counts: Counter[str] = Counter()
    definitions_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rel, txt in sorted(file_texts.items()):
        # Skip raw mirror duplicates from double-counting definitions, but scan all root + registries + architecture.
        is_mirror_copy = rel in {m[1] for m in CANONICAL_MIRROR_PAIRS}
        occs = scan_text_occurrences(rel, txt, alias_map=alias_map, tombstoned_ids=tombstoned_ids)
        for occ in occs:
            per_family_unique[occ["family"]].add(occ["canonicalId"])
            per_family_occurrences[occ["family"]] += 1
            kind_counts[occ["kind"]] += 1
            if occ["kind"] == "definition" and not is_mirror_copy:
                definitions_by_id[occ["id"]].append(occ)

    # Detect repeated definitions with DIFFERENT semantic titles in the SAME authoritative doc!
    duplicate_definitions: list[dict[str, Any]] = []
    for ident, defs in sorted(definitions_by_id.items()):
        by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for d in defs:
            by_file[d["path"]].append(d)
        for fpath, fdefs in by_file.items():
            distinct_titles = sorted({d["title"].lower() for d in fdefs if d["title"]})
            if len(distinct_titles) > 1:
                dup_row = {"id": ident, "path": fpath, "titles": distinct_titles, "count": len(fdefs)}
                duplicate_definitions.append(dup_row)
                _add_finding(
                    "ERR-GATE000-DUPLICATE-DEFINITION-001",
                    "error",
                    fpath,
                    f"repeated colliding definition for {ident} with distinct titles {distinct_titles}",
                    "fss-x4a.1.25",
                    f"resolve collision for {ident} in architecture/stable_id_resolution.json without renumbering",
                )

    # Ensure variable-width NS-* family is genuinely present in census (anti-omission regression guard).
    if len(per_family_unique["NS"]) < 10:
        _add_finding(
            "ERR-GATE000-NAMESPACE-OMITTED-001",
            "error",
            "COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md",
            f"variable-width NS-* scenario family count too small ({len(per_family_unique['NS'])})",
            "fss-x4a.1.25",
            "ensure namespace grammar covers variable-width NS-1..NS-15 IDs",
        )

    # 6. Verify risk crosswalk honesty (explicitly preserves partial/uncovered drift without hiding).
    risk_summary: dict[str, Any] = {}
    risk_path = repo_root / "architecture" / "risk_crosswalk.json"
    if risk_path.is_file():
        rraw = risk_path.read_bytes()
        io_bytes_read += len(rraw)
        rdoc = json.loads(rraw.decode("utf-8"))
        risk_summary = dict(rdoc.get("coverage_summary") or {})
        if len(rdoc.get("crosswalk") or []) != sum(risk_summary.values()):
            _add_finding(
                "ERR-GATE000-RISK-CROSSWALK-DRIFT-001",
                "error",
                "architecture/risk_crosswalk.json",
                "risk_crosswalk.json coverage_summary totals do not match crosswalk row count",
                "DRIFT-005",
                "reconcile architecture/risk_crosswalk.json coverage_summary",
            )
    else:
        _add_finding(
            "ERR-GATE000-RISK-CROSSWALK-MISSING-001",
            "error",
            "architecture/risk_crosswalk.json",
            "missing architecture/risk_crosswalk.json",
            "DRIFT-005",
            "restore architecture/risk_crosswalk.json",
        )

    # 7. Anti-leakage check: GATE-000 declaration prerequisites must NOT include later realization/release stages.
    prereqs = list(declared_gate000_prereqs or [])
    leaked = sorted(set(prereqs) & FORBIDDEN_LATER_STAGE_GATE000_PREREQS)
    if leaked:
        _add_finding(
            "ERR-GATE000-LATER-STAGE-LEAK-001",
            "error",
            "gate000_prereqs",
            f"later-stage realization/release deliverables leaked into GATE-000 declaration closure: {leaked}",
            "fss-x4a.1.25",
            "move realization/measurement/release prerequisites to consuming implementation/release gates",
        )

    # 8. Execute real declaration-stage repository checkers (parallel + snapshot-keyed).
    checker_results: dict[str, Any] = {}
    if run_external_checkers:
        snap_key = sha256_bytes(canonical_json_bytes(sorted(pre_scan_digests.items())))
        for name, res_row in _run_declaration_checkers_cached(str(repo_root.resolve()), snap_key):
            checker_results[name] = dict(res_row)
            if not res_row["ok"]:
                script = res_row["script"]
                _add_finding(
                    f"ERR-GATE000-CHECKER-FAILED-{name.upper()}",
                    "error",
                    script,
                    f"declaration checker {script} failed with exit code {res_row['returncode']}",
                    "fss-x4a.1.25",
                    f"run python3 {script} directly and repair reported findings",
                )

    # 9. Source-mutation-during-scan detection: re-hash normative inputs after scan.
    mutated_files: list[str] = []
    for rel, pre_dig in pre_scan_digests.items():
        if extra_documents and rel in extra_documents:
            continue
        p = repo_root / rel
        if not p.is_file() or sha256_bytes(p.read_bytes()) != pre_dig:
            mutated_files.append(rel)
    if simulate_source_mutation:
        mutated_files.append("COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md")
    if mutated_files:
        _add_finding(
            "ERR-GATE000-SOURCE-MUTATED-DURING-SCAN-001",
            "error",
            mutated_files[0],
            f"authoritative source files mutated during declaration scan: {sorted(set(mutated_files))}",
            "fss-x4a.1.25",
            "re-run GATE-000 validator against a clean, immutable source snapshot",
        )

    # 10. Separate maturity states explicitly — declaration NEVER implies implementation/qualification/release!
    per_family_counts = {fam: len(ids) for fam, ids in sorted(per_family_unique.items()) if ids}
    total_unique_canonical = sum(per_family_counts.values())
    maturity_states = {
        "declared": total_unique_canonical,
        "implemented": 0,  # declaration validator makes ZERO implementation claims!
        "directly_tested": 0,
        "proof_retained": 0,
        "narrowly_qualified": 0,
        "released": 0,
        "unsupported": len(per_family_unique.get("NONGOAL", set())),
        "drifted": len([f for f in findings if "DRIFT" in f["code"]]),
        "conflicted": len(duplicate_definitions),
    }

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall_start) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))
    rss_kb = int(ru_end.ru_maxrss)

    return {
        "ok": len(findings) == 0,
        "verdict": "passed" if not findings else "failed",
        "namespaceGrammarVersion": NAMESPACE_GRAMMAR_VERSION,
        "normativeFilesScanned": len(file_texts),
        "totalUniqueCanonicalIds": total_unique_canonical,
        "perFamilyUniqueCounts": per_family_counts,
        "occurrenceKindCounts": dict(sorted(kind_counts.items())),
        "duplicateDefinitions": duplicate_definitions,
        "canonicalMirrors": mirror_results,
        "riskCrosswalkSummary": risk_summary,
        "maturityStates": maturity_states,
        "knownTrackedOpenDrifts": [
            "GOAL-019/020 and NS-9/10 historical heading collisions resolved via architecture/stable_id_resolution.json",
            "RISK-001..030 crosswalk preserves 7 partial and 3 uncovered rows explicitly in architecture/risk_crosswalk.json",
            "DEP-FUND-001 (serde) pending owner decision fss-ndxis",
        ],
        "checkerResults": checker_results,
        "findings": findings,
        "operationCost": {
            "cpuTimeMs": cpu_ms,
            "wallDurationMs": wall_ms,
            "memoryHighWaterKb": rss_kb,
            "ioBytesRead": io_bytes_read,
            "storageBytesWritten": 0,
            "networkBytes": 0,
            "diagnosticCardinality": len(findings),
            "operatorBurden": "none" if not findings else "inspect_typed_findings_and_repair",
            "budget": {
                "maxWallMs": 120_000,
                "usedWallMs": wall_ms,
                "remainingWallMs": max(0, 120_000 - wall_ms),
            },
            "measurementMethod": "python_resource_getrusage_and_monotonic_ns_offline",
        },
    }


def run_gate000_declaration_proof(
    repo_root: Path,
    bundle_dir: Path,
    *,
    seed: int = 20260831,
    expiry_hours: int = 168,
    now_utc: dt.datetime | None = None,
    declared_gate000_prereqs: list[str] | None = None,
    simulate_source_mutation: bool = False,
    run_external_checkers: bool = True,
) -> dict[str, Any]:
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "gate000_declaration_events.jsonl"

    val = validate_declaration_corpus(
        repo_root,
        declared_gate000_prereqs=declared_gate000_prereqs,
        simulate_source_mutation=simulate_source_mutation,
        run_external_checkers=run_external_checkers,
    )

    events = [
        {
            "schema": EVENT_SCHEMA,
            "seq": 1,
            "beadId": BEAD_ID,
            "refId": REF_ID,
            "seed": seed,
            "phase": "namespace_census_and_mirror_audit",
            "namespaceGrammarVersion": NAMESPACE_GRAMMAR_VERSION,
            "totalUniqueCanonicalIds": val["totalUniqueCanonicalIds"],
            "occurrenceKindCounts": val["occurrenceKindCounts"],
            "status": "passed" if val["ok"] else "failed",
            "findingCount": len(val["findings"]),
        },
        {
            "schema": EVENT_SCHEMA,
            "seq": 2,
            "beadId": BEAD_ID,
            "refId": REF_ID,
            "seed": seed,
            "phase": "declaration_checkers_and_non_completion_gate",
            "maturityStates": val["maturityStates"],
            "status": "passed" if val["ok"] else "failed",
            "findingCount": len(val["findings"]),
        },
    ]
    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    repo_str = str(repo_root.resolve())
    sib = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    op_cost = dict(val["operationCost"])
    op_cost["storageBytesWritten"] = len(jsonl_bytes)

    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "beadId": BEAD_ID,
        "refId": REF_ID,
        "gate": "GATE-000",
        "ok": val["ok"],
        "verdict": val["verdict"],
        "state": "passed" if val["ok"] else "failed",
        "seed": seed,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": {
            "sourceCommit": _git_rev_parse(repo_str, "HEAD"),
            "sourceTree": _git_rev_parse(repo_str, "HEAD^{tree}"),
            "siblingClosureDigest": sib,
            "hostPlatform": platform.platform(),
        },
        "validation": {k: v for k, v in val.items() if k != "operationCost"},
        "eventsLog": {
            "relativePath": events_path.relative_to(bundle_dir).as_posix(),
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "operationCost": op_cost,
        "excludedDimensions": [
            "later_stage_capability_implementation_and_device_model_qualification",
            "live_working_tree_manifest_audit_with_peer_uncommitted_files",
        ],
        "cleanupState": "clean_read_only_scan_no_authoritative_sources_modified",
        "replayCommand": f"python3 scripts/gate000_declaration_constitution.py run --bundle-dir <DIR> --seed {seed}",
    }
    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "gate000_declaration_receipt.json"
    written = qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["operationCost"]["artifactSizeBytes"] = written.stat().st_size + len(jsonl_bytes)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    receipt_path = bundle_dir / "gate000_declaration_receipt.json"
    if not receipt_path.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing receipt {receipt_path}"]}
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [f"corrupt receipt: {exc}"]}

    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("refId") != REF_ID:
        findings.append("receipt schema or refId mismatch")

    recorded_digest = receipt.get("bundleDigest")
    body = {k: v for k, v in receipt.items() if k != "bundleDigest"}
    if recorded_digest != sha256_bytes(canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        findings.append("secret tokens detected in receipt")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(receipt.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")

    if receipt.get("ok") is not True or receipt.get("state") != "passed":
        findings.append(f"receipt is non-pass (state={receipt.get('state')!r})")

    # Verify declaration proof NEVER claims implementation/qualification/release!
    mstates = (receipt.get("validation") or {}).get("maturityStates") or {}
    for forbidden_nonzero in ("implemented", "directly_tested", "proof_retained", "narrowly_qualified", "released"):
        if mstates.get(forbidden_nonzero, 0) != 0:
            findings.append(f"declaration gate illegally claimed nonzero {forbidden_nonzero}")

    ev_meta = receipt.get("eventsLog") or {}
    ev_path = qualification_receipt.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    else:
        raw_ev = ev_path.read_bytes()
        if sha256_bytes(raw_ev) != ev_meta.get("sha256"):
            findings.append("events log sha256 mismatch")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "bundleDigest": recorded_digest,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GATE-000 declaration-only architecture constitution validator")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--skip-external-checkers", action="store_true")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_gate000_declaration_proof(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours,
                run_external_checkers=not args.skip_external_checkers,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="gate000-decl-") as td:
                res = run_gate000_declaration_proof(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours,
                    run_external_checkers=not args.skip_external_checkers,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
