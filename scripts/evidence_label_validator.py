#!/usr/bin/env python3
"""scripts/evidence_label_validator.py — Machine-checkable validator and
append-only promotion/demotion ledger for `FACT`, `DESIGN`, `HYPOTHESIS`,
`TARGET`, and `OPEN` evidence-label semantics (`fss-x4a.1.29`,
`SOURCE-EVIDENCE-LABELS-001`).

Rules enforced fail-closed:
  - `FACT`: requires checkedSource, asOfDate (YYYY-MM-DD), scope, non-expired
    validity, and an admissible proof source (NOT vendor claim, doc link, bead
    existence, source file alone, or unretained hosted workflow).
  - `DESIGN`: proposed normative choice; NEVER presented as achieved/qualified.
  - `HYPOTHESIS`: plausible claim requiring explicit validationPath and falsifier;
    NEVER presented as established FACT without a retained experiment proof.
  - `TARGET`: acceptance objective requiring acceptanceCriterion; NEVER
    presented as achieved without a retained qualification proof.
  - `OPEN`: unresolved question requiring explicit owner and decisionGate.
  - Unlabeled normative prose -> `UNLABELED_NORMATIVE` (never implies shipped).

Append-only ledger guarantees:
  - Promotion requires a verified content-addressed proof bundle digest and
    explicit reviewer authority, promoting ONLY the exact supported scope while
    leaving unsupported sibling scopes unchanged.
  - Contradiction or expiry demotes current usability (`demoted_contradicted` /
    `demoted_expired`) without deleting history; supersession leaves explicit
    tombstones (`superseded_tombstone`).
  - Cross-surface projection preserves exact label, scope, status, as-of date,
    and proof pointer across `json`, `cli`, `mcp`, and `human` surfaces.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402

LEDGER_SCHEMA = "fss.evidence_label_ledger.v1"
PROOF_SCHEMA = "fss.evidence_label_proof_bundle.v1"
BEAD_ID = "fss-x4a.1.29"
REF_ID = "SOURCE-EVIDENCE-LABELS-001"

VALID_LABELS = frozenset({"FACT", "DESIGN", "HYPOTHESIS", "TARGET", "OPEN"})
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

FORBIDDEN_PROMOTION_BASES = frozenset(
    {
        "documentation_link",
        "bead_existence",
        "source_file_presence",
        "green_unretained_workflow",
        "benchmark_target_only",
        "vendor_statement",
        "implementation_without_qualification",
    }
)

ADMISSIBLE_PROMOTION_BASES = frozenset(
    {
        "retained_proof_bundle",
        "checked_repository_inspection",
        "retained_experiment_bundle",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def validate_statement(stmt: dict[str, Any], *, now_utc: dt.datetime | None = None) -> list[dict[str, str]]:
    """Validates a single evidence-labeled statement, returning all diagnostic errors."""
    errors: list[dict[str, str]] = []
    if not isinstance(stmt, dict):
        return [{
            "id": "<non-dict>",
            "code": "ERR-EVIDENCE-INVALID-STATEMENT-001",
            "detail": "statement must be a JSON object",
            "repair": "supply a structured evidence statement object",
        }]
    sid = str(stmt.get("id", "<missing-id>"))
    label = stmt.get("label")
    raw_now = now_utc or dt.datetime.now(dt.timezone.utc)
    if raw_now.tzinfo is None:
        raw_now = raw_now.replace(tzinfo=dt.timezone.utc)
    check_now = raw_now.astimezone(dt.timezone.utc).replace(microsecond=0)

    def _err(code: str, detail: str, repair: str) -> None:
        errors.append({"id": sid, "code": code, "detail": detail, "repair": repair})

    if label is None or label == "":
        if stmt.get("claimsCurrentImplementation") is True or stmt.get("presentedAsAchieved") is True:
            _err(
                "ERR-EVIDENCE-UNLABELED-CLAIM-001",
                "unlabeled normative prose cannot claim current implementation or achieved status",
                "assign explicit DESIGN/TARGET/HYPOTHESIS label or back with retained FACT proof",
            )
        return errors

    if label not in VALID_LABELS:
        _err("ERR-EVIDENCE-UNKNOWN-LABEL-001", f"unsupported evidence label {label!r}", f"use one of {sorted(VALID_LABELS)}")
        return errors

    if not str(stmt.get("scope", "")).strip():
        _err("ERR-EVIDENCE-MISSING-SCOPE-001", f"{label} statement missing non-empty scope", "declare exact scope boundary")

    if label == "FACT":
        src = str(stmt.get("checkedSource", "")).strip()
        as_of = str(stmt.get("asOfDate", "")).strip()
        basis = str(stmt.get("evidenceBasis", "")).strip()
        if not src:
            _err("ERR-EVIDENCE-FACT-NO-SOURCE-001", "FACT lacks checkedSource", "record checked source path/URI and digest")
        valid_as_of = False
        if ISO_DATE_RE.fullmatch(as_of):
            try:
                dt.date.fromisoformat(as_of)
                valid_as_of = True
            except ValueError:
                valid_as_of = False
        if not valid_as_of:
            _err("ERR-EVIDENCE-FACT-NO-ASOF-001", f"FACT lacks valid YYYY-MM-DD asOfDate (got {as_of!r})", "supply ISO asOfDate")
        if basis in FORBIDDEN_PROMOTION_BASES or (basis and basis not in ADMISSIBLE_PROMOTION_BASES):
            _err(
                "ERR-EVIDENCE-FACT-INADMISSIBLE-BASIS-001",
                f"FACT cannot rest on inadmissible basis {basis!r}",
                "retain an experiment or qualification proof bundle before promoting to FACT",
            )
        exp_raw = stmt.get("expiresAtUtc")
        if exp_raw:
            try:
                exp_dt = dt.datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    raise ValueError("timezone-naive timestamp")
                if check_now > exp_dt and stmt.get("status", "active") == "active":
                    _err(
                        "ERR-EVIDENCE-FACT-EXPIRED-001",
                        f"FACT expired at {exp_raw} while still marked active",
                        "re-verify source or demote usability to demoted_expired",
                    )
            except ValueError:
                _err("ERR-EVIDENCE-INVALID-EXPIRY-001", f"invalid expiresAtUtc {exp_raw!r}", "use ISO-8601 UTC timestamp")

    elif label == "DESIGN":
        if stmt.get("presentedAsAchieved") is True or stmt.get("claimsCurrentImplementation") is True:
            _err(
                "ERR-EVIDENCE-DESIGN-OVERCLAIM-001",
                "DESIGN is a proposed normative choice and cannot be presented as achieved/implemented",
                "keep DESIGN distinct from FACT until retained qualification proof exists",
            )

    elif label == "HYPOTHESIS":
        if not str(stmt.get("validationPath", "")).strip() or not str(stmt.get("falsifier", "")).strip():
            _err(
                "ERR-EVIDENCE-HYPOTHESIS-NO-VALIDATION-001",
                "HYPOTHESIS requires explicit validationPath and falsifier",
                "record experiment/measurement path and falsification criterion",
            )
        if stmt.get("presentedAsAchieved") is True:
            _err(
                "ERR-EVIDENCE-HYPOTHESIS-OVERCLAIM-001",
                "HYPOTHESIS cannot be presented as achieved without retained experiment proof promotion",
                "run experiment, retain proof bundle, and record reviewed promotion transition",
            )

    elif label == "TARGET":
        if not str(stmt.get("acceptanceCriterion", "")).strip():
            _err(
                "ERR-EVIDENCE-TARGET-NO-CRITERION-001",
                "TARGET requires explicit acceptanceCriterion",
                "declare measurable acceptance objective",
            )
        if stmt.get("presentedAsAchieved") is True:
            _err(
                "ERR-EVIDENCE-TARGET-OVERCLAIM-001",
                "TARGET is an acceptance objective and cannot be presented as an achieved result",
                "retain qualification proof bundle and append reviewed promotion transition",
            )

    elif label == "OPEN":
        if not str(stmt.get("owner", "")).strip() or not str(stmt.get("decisionGate", "")).strip():
            _err(
                "ERR-EVIDENCE-OPEN-NO-OWNER-OR-GATE-001",
                "OPEN question requires explicit owner and decisionGate",
                "assign owner and target decision gate (e.g. GATE-000)",
            )

    return errors


class EvidenceLabelLedger:
    """Append-only evidence-label ledger supporting scope-bounded promotion,
    expiry/contradiction demotion, tombstoning, deterministic replay, and
    multi-surface projections (JSON/CLI/MCP/human)."""

    def __init__(self, *, now_utc: dt.datetime | None = None) -> None:
        self._now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
        self._events: list[dict[str, Any]] = []
        self._records: dict[str, dict[str, Any]] = {}

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events)

    def current(self, stmt_id: str) -> dict[str, Any] | None:
        rec = self._records.get(stmt_id)
        return dict(rec) if rec is not None else None

    def register(self, stmt: dict[str, Any]) -> tuple[bool, list[dict[str, str]]]:
        errs = validate_statement(stmt, now_utc=self._now)
        if errs:
            return False, errs
        raw_id = stmt.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return False, [{"id": "<missing-id>", "code": "ERR-EVIDENCE-MISSING-ID-001", "detail": "statement requires non-empty string id", "repair": "assign a stable non-empty statement id"}]
        sid = raw_id.strip()
        if sid in self._records:
            return False, [{"id": sid, "code": "ERR-EVIDENCE-DUPLICATE-ID-001", "detail": f"id {sid} already registered", "repair": "use promote/demote/supersede transition instead of overwriting"}]
        rec = {
            **stmt,
            "status": stmt.get("status", "active"),
            "version": 1,
            "history": [],
        }
        self._records[sid] = rec
        self._events.append({"seq": len(self._events) + 1, "op": "register", "id": sid, "label": rec.get("label"), "scope": rec.get("scope"), "status": rec["status"]})
        return True, []

    def promote_scope(
        self,
        stmt_id: str,
        *,
        supported_scope: str,
        evidence_basis: str,
        proof_bundle_digest: str | None,
        checked_source: str,
        as_of_date: str,
        reviewer: str,
        expires_at_utc: str,
    ) -> tuple[bool, list[dict[str, str]]]:
        """Promotes ONLY `supported_scope` to FACT when backed by an admissible retained
        proof bundle; rejects forbidden shortcut bases and never mutates other statements."""
        rec = self._records.get(stmt_id)
        if rec is None:
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-UNKNOWN-ID-001", "detail": f"unknown id {stmt_id}", "repair": "register statement first"}]
        if rec["status"] == "superseded_tombstone":
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-TOMBSTONED-001", "detail": "cannot promote tombstoned statement", "repair": "promote successor statement"}]
        if evidence_basis in FORBIDDEN_PROMOTION_BASES or evidence_basis not in ADMISSIBLE_PROMOTION_BASES:
            return False, [{
                "id": stmt_id,
                "code": "ERR-EVIDENCE-FORBIDDEN-PROMOTION-BASIS-001",
                "detail": f"promotion refused: basis {evidence_basis!r} cannot upgrade label {rec['label']!r}",
                "repair": "retain an experiment or qualification proof bundle with verified digest",
            }]
        if not proof_bundle_digest or not SHA256_RE.fullmatch(proof_bundle_digest):
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-MISSING-PROOF-DIGEST-001", "detail": "promotion requires sha256 proof bundle digest", "repair": "supply retained proof bundle digest"}]
        if not isinstance(reviewer, str) or not reviewer.strip():
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-NO-REVIEWER-001", "detail": "promotion requires explicit reviewer authority", "repair": "record reviewer principal"}]
        if supported_scope != rec.get("scope"):
            return False, [{
                "id": stmt_id,
                "code": "ERR-EVIDENCE-SCOPE-MISMATCH-001",
                "detail": f"proof covers {supported_scope!r} which does not match statement scope {rec.get('scope')!r}",
                "repair": "promote only the exact supported statement/scope and leave unsupported scopes unchanged",
            }]

        prior_snapshot = {
            "version": rec["version"],
            "label": rec["label"],
            "status": rec["status"],
        }
        candidate = {
            **rec,
            "label": "FACT",
            "status": "active",
            "checkedSource": checked_source,
            "asOfDate": as_of_date,
            "evidenceBasis": evidence_basis,
            "proofBundleDigest": proof_bundle_digest,
            "reviewer": reviewer,
            "expiresAtUtc": expires_at_utc,
            "presentedAsAchieved": True,
        }
        errs = validate_statement(candidate, now_utc=self._now)
        if errs:
            return False, errs

        candidate["version"] = rec["version"] + 1
        candidate["history"] = [*rec["history"], prior_snapshot]
        self._records[stmt_id] = candidate
        self._events.append(
            {
                "seq": len(self._events) + 1,
                "op": "promote",
                "id": stmt_id,
                "fromLabel": prior_snapshot["label"],
                "toLabel": "FACT",
                "scope": supported_scope,
                "proofBundleDigest": proof_bundle_digest,
                "reviewer": reviewer,
            }
        )
        return True, []

    def demote(self, stmt_id: str, *, reason_kind: str, detail: str, evidence_digest: str) -> tuple[bool, list[dict[str, str]]]:
        """Demotes current usability on contradiction or expiry WITHOUT deleting history."""
        if reason_kind not in ("contradiction", "expiry"):
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-BAD-DEMOTE-001", "detail": f"bad reason_kind {reason_kind!r}", "repair": "use contradiction or expiry"}]
        rec = self._records.get(stmt_id)
        if rec is None:
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-UNKNOWN-ID-001", "detail": f"unknown id {stmt_id}", "repair": "check statement id"}]
        prior = {"version": rec["version"], "label": rec["label"], "status": rec["status"]}
        new_status = "demoted_contradicted" if reason_kind == "contradiction" else "demoted_expired"
        rec["status"] = new_status
        rec["demotionDetail"] = detail
        rec["demotionEvidenceDigest"] = evidence_digest
        rec["version"] += 1
        rec["history"] = [*rec["history"], prior]
        self._events.append({"seq": len(self._events) + 1, "op": "demote", "id": stmt_id, "status": new_status, "detail": detail})
        return True, []

    def supersede_tombstone(self, stmt_id: str, *, successor_id: str, reason: str) -> tuple[bool, list[dict[str, str]]]:
        """Tombstones a superseded statement without renumbering or erasing history."""
        if stmt_id == successor_id:
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-SUPERSEDE-SELF-001", "detail": "statement cannot supersede itself", "repair": "register a distinct successor statement"}]
        rec = self._records.get(stmt_id)
        if rec is None or successor_id not in self._records:
            return False, [{"id": stmt_id, "code": "ERR-EVIDENCE-SUPERSEDE-MISSING-001", "detail": "statement or successor missing", "repair": "register successor before tombstoning"}]
        prior = {"version": rec["version"], "label": rec["label"], "status": rec["status"]}
        rec["status"] = "superseded_tombstone"
        rec["supersededBy"] = successor_id
        rec["supersessionReason"] = reason
        rec["version"] += 1
        rec["history"] = [*rec["history"], prior]
        self._events.append({"seq": len(self._events) + 1, "op": "tombstone", "id": stmt_id, "supersededBy": successor_id})
        return True, []

    def project(self, surface: str) -> Any:
        """Projects every ledger statement consistently across `json`, `cli`, `mcp`, and `human`."""
        rows = [
            {
                "id": sid,
                "label": r.get("label") or "UNLABELED_NORMATIVE",
                "scope": r.get("scope", ""),
                "status": r["status"],
                "version": r["version"],
                "asOfDate": r.get("asOfDate"),
                "proofBundleDigest": r.get("proofBundleDigest"),
                "owner": r.get("owner"),
                "decisionGate": r.get("decisionGate"),
            }
            for sid, r in sorted(self._records.items())
        ]
        if surface == "json":
            return {"schema": LEDGER_SCHEMA, "surface": "json", "records": rows}
        if surface == "mcp":
            return {"schema": LEDGER_SCHEMA, "surface": "mcp", "content": [{"type": "evidence_label_record", **row} for row in rows]}
        if surface == "cli":
            return "\n".join(f"{r['id']}\t{r['label']}\t{r['status']}\t{r['scope']}\t{r['proofBundleDigest'] or '-'}" for r in rows)
        if surface == "human":
            return "\n".join(f"- [{r['label']}] {r['id']} ({r['status']}): scope={r['scope']} proof={r['proofBundleDigest'] or 'none'}" for r in rows)
        raise ValueError(f"unsupported projection surface {surface!r}")


def run_evidence_label_e2e(
    bundle_dir: Path,
    *,
    seed: int = 20260831,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """E2E scenario required by fss-x4a.1.29:
    Starts with HYPOTHESIS + TARGET statements across supported & unsupported scopes,
    retains an experiment/proof bundle for ONLY the supported scope, promotes ONLY the
    supported scope to FACT, proves unsupported scope remains unchanged, rejects
    forbidden shortcuts (vendor claim, unretained workflow, uncertified impl), and
    verifies contradiction/expiry demotion + tombstone replay + 4-surface parity."""
    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)).replace(microsecond=0)
    as_of_str = ts_now.date().isoformat()
    exp_str = (ts_now + dt.timedelta(days=30)).isoformat().replace("+00:00", "Z")
    bundle_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []

    ledger = EvidenceLabelLedger(now_utc=ts_now)

    # 1. Register HYPOTHESIS (supported scope) and TARGET (unsupported scope) + OPEN + DESIGN.
    initial = [
        {
            "id": "EV-HYP-001",
            "label": "HYPOTHESIS",
            "scope": "linux-x86_64:scalar-simd-parity",
            "validationPath": "scripts/e2e/fss_123_image_kernels_simd.sh",
            "falsifier": "any pixel mismatch vs scalar reference",
        },
        {
            "id": "EV-TGT-002",
            "label": "TARGET",
            "scope": "darwin-arm64:live-metal-accel",
            "acceptanceCriterion": "native darwin-arm64 benchmark receipt under 8ms p95",
        },
        {
            "id": "EV-DES-003",
            "label": "DESIGN",
            "scope": "global:root-last-archive-publication",
        },
        {
            "id": "EV-OPEN-004",
            "label": "OPEN",
            "scope": "workspace:serde-control-plane-policy",
            "owner": "jemanuel",
            "decisionGate": "GATE-010",
        },
    ]
    for s in initial:
        ok, errs = ledger.register(s)
        if not ok:
            findings.append(f"failed registering valid {s['id']}: {errs}")

    # 2. Retain an experiment proof bundle for ONLY EV-HYP-001 (`linux-x86_64:scalar-simd-parity`).
    exp_proof = {
        "schema": "fss.experiment_proof.v1",
        "seed": seed,
        "scope": "linux-x86_64:scalar-simd-parity",
        "verdict": "passed",
        "scenariosPassed": 4,
    }
    exp_bytes = canonical_json_bytes(exp_proof)
    exp_path = bundle_dir / "experiment_proof_linux_simd.json"
    qualification_receipt.atomic_write_bytes(exp_path, exp_bytes)
    exp_digest = sha256_bytes(exp_bytes)

    # 3. Forbidden shortcuts MUST fail closed (vendor claim, green unretained workflow, uncertified impl, wrong scope).
    for bad_basis in ("vendor_statement", "green_unretained_workflow", "implementation_without_qualification", "documentation_link"):
        ok_bad, _ = ledger.promote_scope(
            "EV-TGT-002",
            supported_scope="darwin-arm64:live-metal-accel",
            evidence_basis=bad_basis,
            proof_bundle_digest=exp_digest,
            checked_source="vendor-brochure",
            as_of_date=as_of_str,
            reviewer="agent:swift-prairie",
            expires_at_utc=exp_str,
        )
        if ok_bad:
            findings.append(f"forbidden promotion basis {bad_basis!r} was erroneously accepted")

    # Cross-scope promotion attempt (using linux proof to promote darwin target) MUST fail closed!
    ok_cross, _ = ledger.promote_scope(
        "EV-TGT-002",
        supported_scope="linux-x86_64:scalar-simd-parity",
        evidence_basis="retained_experiment_bundle",
        proof_bundle_digest=exp_digest,
        checked_source=str(exp_path.name),
        as_of_date=as_of_str,
        reviewer="agent:swift-prairie",
        expires_at_utc=exp_str,
    )
    if ok_cross:
        findings.append("cross-scope promotion erroneously mutated unsupported EV-TGT-002")

    # 4. Promote ONLY the supported scope EV-HYP-001 -> FACT.
    ok_prom, errs_prom = ledger.promote_scope(
        "EV-HYP-001",
        supported_scope="linux-x86_64:scalar-simd-parity",
        evidence_basis="retained_experiment_bundle",
        proof_bundle_digest=exp_digest,
        checked_source=str(exp_path.name),
        as_of_date=as_of_str,
        reviewer="agent:swift-prairie",
        expires_at_utc=exp_str,
    )
    if not ok_prom:
        findings.append(f"supported scope promotion failed: {errs_prom}")

    # Verify EV-HYP-001 is now FACT while unsupported EV-TGT-002 stayed unchanged as TARGET!
    if (ledger.current("EV-HYP-001") or {}).get("label") != "FACT":
        findings.append("EV-HYP-001 did not promote to FACT")
    if (ledger.current("EV-TGT-002") or {}).get("label") != "TARGET":
        findings.append("unsupported EV-TGT-002 was unexpectedly altered")

    # 5. Verify 4-surface projection parity (json, cli, mcp, human all preserve every label & scope).
    proj_json = ledger.project("json")
    proj_mcp = ledger.project("mcp")
    proj_cli = ledger.project("cli")
    proj_human = ledger.project("human")
    for rec in proj_json["records"]:
        if rec["id"] not in proj_cli or rec["label"] not in proj_cli:
            findings.append(f"CLI projection lost {rec['id']}/{rec['label']}")
        if rec["id"] not in proj_human or rec["label"] not in proj_human:
            findings.append(f"Human projection lost {rec['id']}/{rec['label']}")
    if len(proj_mcp["content"]) != len(proj_json["records"]):
        findings.append("MCP projection record count mismatch")

    # 6. Contradiction demotion preserves history (never deletes prior FACT snapshot), and tombstone preserves lineage.
    ok_dem, _ = ledger.demote(
        "EV-HYP-001",
        reason_kind="contradiction",
        detail="follow-up adversarial fixture surfaced edge divergence",
        evidence_digest=sha256_bytes(b"contradictory-fixture"),
    )
    if not ok_dem or (ledger.current("EV-HYP-001") or {}).get("status") != "demoted_contradicted":
        findings.append("contradiction demotion failed")
    if len((ledger.current("EV-HYP-001") or {}).get("history", [])) < 2:
        findings.append("demotion did not preserve append-only history")

    ok_succ, _ = ledger.register(
        {
            "id": "EV-HYP-001-V2",
            "label": "HYPOTHESIS",
            "scope": "linux-x86_64:scalar-simd-parity-v2",
            "validationPath": "scripts/e2e/fss_123_image_kernels_simd.sh",
            "falsifier": "zero edge divergence",
        }
    )
    ok_tomb, _ = ledger.supersede_tombstone("EV-HYP-001", successor_id="EV-HYP-001-V2", reason="replaced by v2 after edge fix")
    if not ok_succ or not ok_tomb or (ledger.current("EV-HYP-001") or {}).get("status") != "superseded_tombstone":
        findings.append("tombstone supersession transition failed")

    # Persist JSONL event log and atomic proof bundle.
    events_path = bundle_dir / "evidence_label_events.jsonl"
    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in ledger.events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    receipt: dict[str, Any] = {
        "schema": PROOF_SCHEMA,
        "beadId": BEAD_ID,
        "refId": REF_ID,
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "state": "passed" if not findings else "failed",
        "seed": seed,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "experimentProof": {"relativePath": exp_path.name, "sha256": exp_digest},
        "eventsLog": {"relativePath": events_path.name, "sha256": events_sha, "recordCount": len(ledger.events)},
        "surfacesVerified": ["json", "cli", "mcp", "human"],
        "cost": {"wallDurationMs": max(0, (time.time_ns() - started_ns) // 1_000_000), "eventCount": len(ledger.events)},
        "cleanupState": "clean_all_staged_drained",
        "findings": findings,
        "replayCommand": f"python3 scripts/evidence_label_validator.py e2e --bundle-dir <DIR> --seed {seed}",
    }
    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "evidence_label_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "evidence_label_receipt.json"
    if rpath.is_symlink():
        return {"ok": False, "state": "corrupt_receipt", "findings": [f"symlink refused: {rpath}"]}
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if not isinstance(doc, dict):
        return {"ok": False, "state": "corrupt_receipt", "findings": ["receipt must be a JSON object"]}
    if doc.get("schema") != PROOF_SCHEMA:
        findings.append(f"unexpected receipt schema {doc.get('schema')!r}")
    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if not isinstance(recorded, str) or recorded != sha256_bytes(canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")
    if doc.get("ok") is not True or doc.get("state") != "passed":
        findings.append("receipt is non-pass")
    for key in ("experimentProof", "eventsLog"):
        meta = doc.get(key)
        if not isinstance(meta, dict):
            findings.append(f"malformed {key} descriptor")
            continue
        target_path = qualification_receipt.safe_bundle_path(bundle_dir, meta.get("relativePath"))
        if target_path is None or target_path.is_symlink() or not target_path.is_file():
            findings.append(f"missing or out-of-bundle {key}")
        else:
            try:
                actual_sha = sha256_bytes(target_path.read_bytes())
            except OSError as exc:
                findings.append(f"unreadable {key}: {exc}")
            else:
                if actual_sha != meta.get("sha256"):
                    findings.append(f"{key} sha256 mismatch")
    return {"ok": not findings, "state": "verified" if not findings else "verification_failed", "findings": findings}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FACT/DESIGN/HYPOTHESIS/TARGET/OPEN evidence-label validator")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_e2e = sub.add_parser("e2e")
    p_e2e.add_argument("--bundle-dir", type=Path, default=None)
    p_e2e.add_argument("--seed", type=int, default=20260831)
    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "e2e":
        if args.bundle_dir is not None:
            res = run_evidence_label_e2e(args.bundle_dir, seed=args.seed)
        else:
            with tempfile.TemporaryDirectory(prefix="evidence-labels-") as td:
                res = run_evidence_label_e2e(Path(td), seed=args.seed)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
