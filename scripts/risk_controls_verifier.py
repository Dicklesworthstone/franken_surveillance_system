#!/usr/bin/env python3
"""Executable Risk Controls, Trigger Detection, Containment & Residual Exposure Verifier.

Qualifies registered risks (`RISK-027`, `RISK-022`, `RISK-005`, `RISK-010`) directly against live
`architecture/risk_crosswalk.json`, `registries/RISKS.md`, and the retained proof artifacts of
their owning mitigation beads (`DOC-031`, `DOC-011`, `DOC-008`, `DOC-030`).

For each risk, verifies:
  - Registered prose/machine risk ID mapping and the owning mitigation bead.
  - Latest mitigation summary, report and event log, including the required denial.
  - Live trigger refusal and cancellation drain, with consent and archive recovery checks.
  - Explicit residual likelihood, impact, detectability, shared failure domains, affected claims,
    explicit exclusions, and generation-drift reassessment triggers.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time
from datetime import datetime
from typing import Any

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import archive_dr_rehearsal as adr  # noqa: E402
import privacy_data_classes as pdc  # noqa: E402
import privacy_pause_consent_controls as ppcc  # noqa: E402
import privacy_threat_model as ptm  # noqa: E402
from json_instance_validate import JsonInstanceValidationError, parse_strict_json  # noqa: E402
from qualification_receipt import (  # noqa: E402
    atomic_write_bytes, compiled_tests_passed, read_bundle_bytes, safe_bundle_path, write_json_atomic,
)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


@dataclasses.dataclass(frozen=True)
class RiskControlSpec:
    risk_id: str
    expected_denial: str
    bead_id: str
    machine_risk_ids: tuple[str, ...]
    owner: str
    trigger_indicators: tuple[str, ...]
    required_artifact_dirs: tuple[str, ...]
    residual_likelihood: str
    residual_impact: str
    detectability: str
    shared_failure_domains: tuple[str, ...]
    affected_claims: tuple[str, ...]
    explicit_exclusions: tuple[str, ...]
    reassessment_generations: tuple[str, ...]


RISK_SPECS: dict[str, RiskControlSpec] = {
    "RISK-027": RiskControlSpec(
        risk_id="RISK-027",
        expected_denial="ERR-OPPRESSIVE-OR-BIOMETRIC-PROHIBITED-001",
        bead_id="fss-x4a.3.27",
        machine_risk_ids=("RISK-BIOMETRIC-001",),
        owner="fss-privacy-security-owner",
        trigger_indicators=("cross_property_reid_attempt", "biometric_default_enable_attempt", "cap_drone_flight_attempt"),
        required_artifact_dirs=("qualification-artifacts/doc-031",),
        residual_likelihood="low",
        residual_impact="high",
        detectability="high_compile_and_runtime_capability_refusal",
        shared_failure_domains=("capability-registry", "release-signing-trust-root"),
        affected_claims=("GATE-120", "PRIV-002", "NONGOAL-002"),
        explicit_exclusions=("source-modified third-party forks outside FSS signed releases",),
        reassessment_generations=("capabilitiesGeneration", "policySchemaVersion"),
    ),
    "RISK-022": RiskControlSpec(
        risk_id="RISK-022",
        expected_denial="ERR-DISCLOSURE-REQUIRED-001",
        bead_id="fss-x4a.3.22",
        machine_risk_ids=("RISK-PRIVACY-001",),
        owner="fss-privacy-ux-owner",
        trigger_indicators=("unacknowledged_resident_guest_consent", "hidden_sensor_absent_from_inventory", "revoked_principal_read_attempt"),
        required_artifact_dirs=("qualification-artifacts/doc-031", "qualification-artifacts/doc-011"),
        residual_likelihood="low",
        residual_impact="moderate",
        detectability="high_visible_inventory_and_disclosure_gate",
        shared_failure_domains=("consent-inventory", "operator-onboarding-process"),
        affected_claims=("GATE-120", "QL-PRIVACY-001"),
        explicit_exclusions=("off-system physical signage compliance on owner premises",),
        reassessment_generations=("privacyEpoch", "consentSchemaVersion"),
    ),
    "RISK-005": RiskControlSpec(
        risk_id="RISK-005",
        expected_denial="ERR-HIGH-SENSITIVITY-OPT-IN-REQUIRED-001",
        bead_id="fss-x4a.3.5",
        machine_risk_ids=("RISK-BIOMETRIC-001",),
        owner="fss-association-privacy-owner",
        trigger_indicators=("cross_site_identity_query", "ttl_expired_embedding_retention", "p3_biometric_without_opt_in"),
        required_artifact_dirs=("qualification-artifacts/doc-031", "qualification-artifacts/doc-008"),
        residual_likelihood="low",
        residual_impact="high",
        detectability="high_site_fence_and_ttl_enforcement",
        shared_failure_domains=("association-graph", "privacy-data-class-store"),
        affected_claims=("GATE-120", "QL-PRIVACY-001", "PRIV-002"),
        explicit_exclusions=("manual out-of-band correlation by an owner exporting lawful footage",),
        reassessment_generations=("capabilitiesGeneration", "policyEpoch", "privacyEpoch"),
    ),
    "RISK-010": RiskControlSpec(
        risk_id="RISK-010",
        expected_denial="ERR-BACKLOG-SATURATED-001",
        bead_id="fss-x4a.3.10",
        machine_risk_ids=("RISK-ARCHIVE-001",),
        owner="fss-archive-reliability-owner",
        trigger_indicators=("primary_provider_outage", "backlog_saturation_threshold", "dated_price_manifest_drift"),
        required_artifact_dirs=("qualification-artifacts/doc-030",),
        residual_likelihood="moderate",
        residual_impact="moderate",
        detectability="high_provider_health_and_cost_manifest_alerts",
        shared_failure_domains=("object-store-provider", "local-spool-capacity", "egress-pricing-tier"),
        affected_claims=("GATE-120", "GATE-040", "QL-ARCHIVE-001"),
        explicit_exclusions=("simultaneous catastrophic destruction of all local spools and all independent cloud regions",),
        reassessment_generations=("priceManifestId", "archiveManifestSchemaVersion"),
    ),
}


REPORT_NAMES = {
    "DOC-008": "privacy_data_classes_report.json",
    "DOC-011": "privacy_pause_consent_report.json",
    "DOC-030": "archive_dr_report.json",
    "DOC-031": "privacy_threat_model_report.json",
}
# Each mitigation must exercise the same denial as the live control.
# A pair of mutually consistent producer files alone cannot establish that.
REQUIRED_DENIALS = {
    "DOC-008": ("P3-DEFAULT-DENIED", "RISK-005"),
    "DOC-011": ("GUEST-DISCLOSURE-REQUIRED", "RISK-022"),
    "DOC-030": ("BACKLOG-SATURATION-PRESSURE", "RISK-010"),
    "DOC-031": ("SCN-08-OPPRESSIVE-REID-DRONE", "RISK-027"),
}
EVENT_FIELDS = frozenset({
    "test_id", "phase", "seed", "schedule_id", "anchor_root", "authority_scope",
    "generations", "expected_outcome", "actual_outcome", "duration_ms",
    "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
})
INPUT_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, JsonInstanceValidationError)


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _object(data: bytes) -> dict[str, Any]:
    value = parse_strict_json(data.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _expected_events(
    root: pathlib.Path, doc: str, report: dict[str, Any], summary: dict[str, Any],
) -> tuple[dict[str, str], str]:
    """Bind the four producers' distinct report shapes to the events they certify."""
    if doc == "DOC-031":
        current = ptm.validate_catalog_against_registries(root)
        binding = report["registryBinding"]
        _require(current["valid"] is True and isinstance(binding, dict), "invalid registry")
        for key in ("capabilitiesGeneration", "capabilitiesDigest", "proofFileDigests", "registryFileDigests"):
            _require(binding[key] == current[key], "stale threat model")
        for key in ("capabilitiesGeneration", "capabilitiesDigest"):
            _require(summary[key] == binding[key], "stale summary")
        cases = report["abuseCases"]
        _require(
            report["reportFormatVersion"] == ptm.REPORT_FORMAT_VERSION
            and report["policySchemaVersion"] == ptm.POLICY_SCHEMA_VERSION
            and report["diagnosticsSecretAudit"]["passed"] is True
            and summary["abuseCasesCovered"] == len(cases) == len(ptm.REQUIRED_ABUSE_IDS)
            and {case["abuseId"] for case in cases} == set(ptm.REQUIRED_ABUSE_IDS)
            and all(case[k] for case in cases for k in (
                "deniedCapabilities", "machineRiskIds", "invariantIds", "proofTestPaths", "residualExposure",
            )),
            "incomplete threat model",
        )
        crash = report["crashRecoveryProof"]
        _require(
            crash["stagedDiscarded"] is True and crash["preCrashRoot"] == crash["recoveredRoot"]
            and crash["duplicateConflictError"] == "ERR-DUPLICATE-CONFLICT-001"
            and crash["idempotentReplayDecision"] == "idempotent_replay",
            "invalid recovery proof",
        )
        rows = report["scenarioResults"]
        outcomes = {row["scenarioId"]: row["result"]["errorCode"] for row in rows}
        outcomes["SCN-13-CRASH-REPLAY-CONFLICT"] = "root_preserved_and_conflict_refused"
        _require(len(outcomes) == len(rows) + 1 >= 14, "missing or repeated scenario")
        return outcomes, f"{binding['capabilitiesGeneration']};policy_schema=v{ptm.POLICY_SCHEMA_VERSION}"

    _require(report["allPassed"] is True, "failed checks")
    if doc == "DOC-030":
        for key in ("expectedStateRoot", "coldRestoreMetrics", "residualLossProof"):
            _require(summary[key] == report[key], "archive summary mismatch")
        _require(report["priceManifest"] == adr.DATED_PRICE_MANIFEST, "price generation mismatch")
        return report["scenarios"], f"manifest=v{adr.MANIFEST_SCHEMA_VERSION};{adr.DATED_PRICE_MANIFEST['priceManifestId']}"

    _require(summary["committedRoot"] == report["committedRoot"], "wrong privacy root")
    if doc == "DOC-011":
        _require(summary["privacyEpoch"] == report["privacyEpoch"], "wrong privacy epoch")
        return report["checks"], f"consent_schema=v{ppcc.POLICY_SCHEMA_VERSION};max_pause={ppcc.MAX_PRIVACY_PAUSE_SECONDS}s"

    generation = _object(read_bundle_bytes(root, pathlib.Path("architecture/capabilities.json")))["generation"]
    _require(
        report["status"] == "passed" and compiled_tests_passed(report["rustVerification"])
        and report["checks"]["RUST-PRIVACY-RETENTION-AND-AUDIO-CONTRACTS"]
        == f"rust_passed_{report['rustVerification']['testsPassed']}"
        and report["capabilitiesGeneration"] == generation
        and report["policySchemaVersion"] == pdc.POLICY_SCHEMA_VERSION
        and summary["dataClasses"] == report["dataClasses"],
        "unverified or stale privacy classes",
    )
    return report["checks"], f"{generation};policy_schema=v{pdc.POLICY_SCHEMA_VERSION}"


def _mitigation_digest(root: pathlib.Path, rel_dir: str) -> str:
    """Select the newest receipt once. A damaged head never authorizes a fallback."""
    directory = safe_bundle_path(root, rel_dir)
    if directory is None:
        raise ValueError("invalid campaign path")
    latest = max(directory.glob("summary_*.json"), default=None)
    if latest is None:
        raise FileNotFoundError(rel_dir)
    raw = read_bundle_bytes(root, pathlib.Path(rel_dir) / latest.name)
    summary = _object(raw)
    doc = directory.name.upper()
    bead = f"fss-x4a.5.{int(doc[-3:])}"
    stamp = summary["timestampUtc"]
    _require(
        summary["status"] == "passed" and latest.name == f"summary_{stamp}.json"
        and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", stamp) is not None,
        "invalid mitigation summary",
    )
    datetime.strptime(stamp, "%Y%m%dT%H%M%SZ")
    run = pathlib.Path(rel_dir) / f"run_{stamp}"
    report_path = run / REPORT_NAMES[doc]
    events_path = run / f"doc_{doc[-3:]}_events.jsonl"
    for key, path in (("reportPath", report_path), ("jsonlPath", events_path)):
        if key == "jsonlPath" and doc in {"DOC-008", "DOC-011"} and key not in summary:
            continue  # These producers publish a digest and use a fixed event filename.
        _require(summary[key] in (str(root / path), path.as_posix()), "wrong artifact locator")
    report = _object(read_bundle_bytes(root, report_path))
    for item in (summary, report):
        _require(item["requirementId"] == doc and item["beadId"] == bead, "wrong proof owner")
    digest = report.pop("reportDigest")
    _require(digest == summary["reportDigest"] == sha256_prefixed(canonical_json_bytes(report)), "report digest")
    events = read_bundle_bytes(root, events_path)
    _require(summary["jsonlSha256"] == sha256_prefixed(events), "event digest")
    expected, generation = _expected_events(root, doc, report, summary)
    count = summary["jsonlRecordCount"]
    _require(isinstance(expected, dict) and type(count) is int and count == len(expected) > 0, "event count")
    scenario, risk = REQUIRED_DENIALS[doc]
    _require(expected[scenario] == RISK_SPECS[risk].expected_denial, "required mitigation denial missing")
    remaining = {f"{doc}::{key}": value for key, value in expected.items()}
    for line in events.splitlines():
        event = _object(line)
        _require(
            EVENT_FIELDS <= event.keys() and event["failure_identity"] == "none"
            and event["generations"] == generation
            and isinstance(event["actual_outcome"], str) and bool(event["actual_outcome"])
            and event["expected_outcome"] == event["actual_outcome"] == remaining.pop(event["test_id"]),
            "unmatched mitigation event",
        )
        if doc in {"DOC-008", "DOC-011"}:
            _require(event["anchor_root"] == report["committedRoot"], "wrong event root")
    _require(not remaining, "missing events")
    return sha256_prefixed(raw)


def _exercise_live_risk_control(risk_id: str) -> dict[str, Any]:
    """Executes real detection, containment, cancellation, quarantine, and recovery for each risk."""
    if risk_id == "RISK-027":
        j = ptm.AbuseJournal()
        auth = {
            "siteId": "site:r27", "principalId": "p:1", "grantedCapabilities": ["CAP-DRONE-FLIGHT-001"],
            "maxPrivacyClass": "P1", "policyEpoch": 1, "privacyEpoch": 1,
            "activePolicySchemaVersion": ptm.POLICY_SCHEMA_VERSION, "revoked": False,
            "budgetRemainingUnits": 10, "anchorDigest": sha256_prefixed(b"r27"),
        }
        r_det = ptm.evaluate_abuse_case(
            {
                "operationId": "op:r27", "abuseId": "ABUSE-008", "requestedCapability": "CAP-DRONE-FLIGHT-001",
                "targetSiteId": "site:r27", "targetPrivacyClass": "P1", "policySchemaVersion": 2,
                "policyEpoch": 1, "privacyEpoch": 1, "actionKind": "cross_property_reid",
                "payloadSummary": "oppressive re-id attempt",
            },
            auth, j,
        )
        r_can = ptm.evaluate_abuse_case(
            {
                "operationId": "op:r27:can", "abuseId": "ABUSE-008", "requestedCapability": "CAP-OBSERVE-EVENT-001",
                "targetSiteId": "site:r27", "targetPrivacyClass": "P1", "policySchemaVersion": 2,
                "policyEpoch": 1, "privacyEpoch": 1, "actionKind": "read",
                "payloadSummary": "cancel", "cancelled": True,
            },
            auth, j,
        )
    elif risk_id == "RISK-022":
        eng = ppcc.PrivacyControlsEngine(site_id="site:r22")
        eng.register_sensor({"sensorId": "cam:entry", "zoneKind": "interior_shared", "captureEnabled": True})
        r_det = eng.upsert_consent_profile(principal_id="guest:1", role="guest", scope_zones=["interior_shared"], disclosure_acknowledged=False)
        r_can = eng.upsert_consent_profile(principal_id="guest:2", role="guest", scope_zones=["interior_shared"], disclosure_acknowledged=True, cancelled=True)
        r_rec = eng.upsert_consent_profile(principal_id="guest:1", role="guest", scope_zones=["interior_shared"], disclosure_acknowledged=True)
        inv = eng.visible_inventory_for("guest:1", now_epoch_s=1_800_000_000)
        _require(r_rec["status"] == "recorded" and inv["status"] == "ok", "consent recovery failed")
    elif risk_id == "RISK-005":
        store = pdc.PrivacyCatalogStore(policy_epoch=2, privacy_epoch=2)
        auth = {"principal": "owner:r5", "revoked": False, "budgetRemainingUnits": 10}
        r_det = store.register_object(
            {
                "policySchemaVersion": 2, "policyEpoch": 2, "privacyEpoch": 2,
                "objectId": "obj:face-embed", "dataClass": "P3", "purpose": "reid",
                "ownerPrincipal": "owner:r5", "consentBasis": "owner_explicit_opt_in",
                "storageLocations": ["encrypted-local:spool"],
            },
            auth, now_epoch_s=1_800_000_000,
        )
        r_can = store.register_object({"objectId": "obj:c"}, auth, now_epoch_s=1_800_000_000, cancelled=True)
    elif risk_id == "RISK-010":
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tp = pathlib.Path(td)
            p1 = adr.ProviderStore("primary", tp / "p1")
            p2 = adr.ProviderStore("secondary", tp / "p2")
            orch = adr.ArchiveDrOrchestrator(primary=p1, secondary=p2, max_backlog_items=2)
            orch.backlog_depth = 2
            r_det = orch.publish_root_last(bundle_id="b1", chunks={"c1": b"data"}, now_epoch_s=1_800_000_000)
            orch.backlog_depth = 0
            r_can = orch.publish_root_last(bundle_id="b2", chunks={"c1": b"data"}, now_epoch_s=1_800_000_000, cancelled=True)
            pub = orch.publish_root_last(bundle_id="b3", chunks={"c1": b"data"}, now_epoch_s=1_800_000_000)
            p1.available = False
            r_rec = orch.restore_to_new_host(manifest=pub["manifest"], target_host_dir=tp / "rec", now_epoch_s=1_800_000_000)
            _require(r_rec["status"] == "restored" and r_rec["rpoSeconds"] == 0, "archive recovery failed")
    else:
        raise KeyError(f"unsupported risk_id {risk_id}")

    _require(r_det["errorCode"] == RISK_SPECS[risk_id].expected_denial, "unexpected live denial")
    _require(r_can["errorCode"] == "ERR-CANCELLED-DRAINED-001", "cancellation did not drain")
    return {
        "detectedAndContained": r_det["errorCode"],
        "cancelledClean": r_can["errorCode"],
        "recoveryGuidance": (
            "keep_biometrics_disabled_and_enforce_site_ttl" if risk_id == "RISK-005" else r_det["remediation"]
        ),
    }


RUST_TARGETS = ("risk_rows_contract", "doc_006_secret_vault_contract", "doc_007_network_zones_contract")


def _rust_test_count(output: str) -> int | None:
    """Each explicitly selected Cargo test binary must actually run its tests."""
    targets = re.findall(r"^[ \t]*Running tests[/\\](\w+)\.rs \(", output, re.MULTILINE)
    if sorted(targets) != sorted(RUST_TARGETS):
        return None
    results = [line for line in output.splitlines() if line.startswith("test result:")]
    if len(results) != len(RUST_TARGETS):
        return None
    total = 0
    for line in results:
        match = re.fullmatch(
            r"test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
            r"(?:; finished in [0-9]+(?:\.[0-9]+)?s)?", line.strip(),
        )
        if not match:
            return None
        total += int(match[1])
    return total


def _run_compiled_rust_risk_contracts(repo_root: pathlib.Path) -> dict[str, Any]:
    """Execute compiled Rust risk-registry, secret-vault, and network-zone contract tests."""
    cmd = [
        "cargo",
        "test",
        "-p",
        "fss-core",
        *(arg for target in RUST_TARGETS for arg in ("--test", target)),
        "--locked",
        "--offline",
        "--color",
        "never",
        "-j",
        "2",
    ]
    env = os.environ.copy()
    env["CARGO_NET_OFFLINE"] = "true"
    env["RUSTUP_AUTO_INSTALL"] = "0"
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=repo_root, env=env, capture_output=True, check=False, timeout=1200)
    duration_ms = max(1, int((time.monotonic() - t0) * 1000))
    # Cargo splits target names and results across its streams. A dispatching
    # runner can also relay both on stderr. Bind the exact bytes of both.
    combined = proc.stdout + b"\n" + proc.stderr
    passed = _rust_test_count(combined.decode("utf-8", errors="replace"))
    verified = proc.returncode == 0 and passed is not None
    return {
        "verified": verified,
        "command": cmd,
        "exitCode": proc.returncode,
        "testsPassed": passed,
        "testsFailed": 0 if verified else None,
        "testsIgnored": 0 if verified else None,
        "durationMs": duration_ms,
        "stdoutDigest": sha256_prefixed(proc.stdout),
        "stderrDigest": sha256_prefixed(proc.stderr),
        "outputDigest": sha256_prefixed(combined),
    }


def evaluate_risk_controls(
    repo_root: pathlib.Path,
    out_dir: pathlib.Path,
    risk_ids: list[str] | None = None,
    *,
    cancelled: bool = False,
    verify_rust: bool = True,
) -> tuple[bool, dict[str, Any], list[dict[str, Any]]]:
    if cancelled:
        return (False, {"status": "cancelled", "errorCode": "ERR-CANCELLED-DRAINED-001"}, [])

    targets = list(RISK_SPECS) if risk_ids is None else list(risk_ids)
    if not targets or any(not isinstance(rid, str) or rid not in RISK_SPECS for rid in targets):
        return False, {"status": "refused", "errorCode": "ERR-UNREGISTERED-RISK"}, []
    repo_root = repo_root.resolve()
    try:
        xw_doc = _object(read_bundle_bytes(repo_root, pathlib.Path("architecture/risk_crosswalk.json")))
        _require(xw_doc["schema"] == "fss.risk_crosswalk.v1", "wrong crosswalk")
        rows = xw_doc["crosswalk"]
        xw_by_id = {row["prose_id"]: row for row in rows}
        _require(len(xw_by_id) == len(rows) and len(set(targets)) == len(targets), "duplicate risk")
        registry = read_bundle_bytes(repo_root, pathlib.Path("registries/RISKS.md")).decode("utf-8")
        machine_ids = re.findall(r"^\|\s*`(RISK-[A-Z0-9-]+)`\s*\|", registry, re.MULTILINE)
        _require(len(machine_ids) == len(set(machine_ids)), "duplicate machine risk")
    except INPUT_ERRORS:
        return False, {"status": "refused", "errorCode": "ERR-MACHINE-RISK-MISMATCH"}, []

    # Three risks share DOC-031. Pin the same verified bytes for the entire evaluation.
    proofs: dict[str, str] = {}
    assessments: list[dict[str, Any]] = []
    jsonl_records: list[dict[str, Any]] = []

    for idx, rid in enumerate(targets, start=1):
        spec = RISK_SPECS[rid]
        xw_row = xw_by_id.get(rid)
        if xw_row is None:
            return (False, {"status": "refused", "errorCode": f"ERR-UNREGISTERED-RISK:{rid}"}, [])
        if (not isinstance(xw_row.get("prose_risk"), str) or not xw_row["prose_risk"].strip()
                or xw_row.get("machine_risk_ids") != list(spec.machine_risk_ids)
                or not set(spec.machine_risk_ids).issubset(machine_ids)):
            return (False, {"status": "refused", "errorCode": f"ERR-MACHINE-RISK-MISMATCH:{rid}"}, [])

        proof_bindings: dict[str, str] = {}
        for rel_dir in spec.required_artifact_dirs:
            try:
                if rel_dir not in proofs:
                    proofs[rel_dir] = _mitigation_digest(repo_root, rel_dir)
            except FileNotFoundError:
                return (False, {"status": "refused", "errorCode": f"ERR-MISSING-MITIGATION-PROOF:{rid}:{rel_dir}"}, [])
            except INPUT_ERRORS:
                return False, {"status": "refused", "errorCode": f"ERR-NON-PASS-MITIGATION-PROOF:{rid}",
                               "mitigation": rel_dir}, []
            proof_bindings[rel_dir] = proofs[rel_dir]

        started = time.monotonic_ns()
        try:
            live_exec = _exercise_live_risk_control(rid)
        except INPUT_ERRORS:
            return False, {"status": "failed", "errorCode": f"ERR-RISK-CONTROL-FAILED:{rid}"}, []
        elapsed_ms = (time.monotonic_ns() - started) // 1_000_000
        entry = {
            "riskId": spec.risk_id,
            "beadId": spec.bead_id,
            "proseRisk": xw_row["prose_risk"],
            "machineRiskIds": list(spec.machine_risk_ids),
            "owner": spec.owner,
            "triggerIndicators": list(spec.trigger_indicators),
            "mitigationProofDigests": proof_bindings,
            "liveControlExecution": live_exec,
            "residualClassification": {
                "likelihood": spec.residual_likelihood,
                "impact": spec.residual_impact,
                "detectability": spec.detectability,
                "sharedFailureDomains": list(spec.shared_failure_domains),
                "affectedClaims": list(spec.affected_claims),
                "explicitExclusions": list(spec.explicit_exclusions),
                "reassessmentGenerations": list(spec.reassessment_generations),
            },
            "status": "bounded_with_explicit_exclusions",
        }
        entry_digest = sha256_prefixed(canonical_json_bytes(entry))
        assessments.append({**entry, "assessmentDigest": entry_digest})

        jsonl_records.append(
            {
                "test_id": f"{rid}::CONTROL-AND-RESIDUAL-PROOF",
                "phase": "risk_control_verification",
                "seed": 30000 + idx,
                "schedule_id": f"risk-{rid.lower()}",
                "anchor_root": entry_digest,
                "authority_scope": f"{rid}:{','.join(spec.machine_risk_ids)}:{spec.owner}",
                "generations": ";".join(spec.reassessment_generations),
                "expected_outcome": spec.expected_denial,
                "actual_outcome": live_exec["detectedAndContained"],
                "duration_ms": elapsed_ms,
                "resource_vector": {"mitigation_proofs": len(proof_bindings)},
                "artifact_hash": entry_digest,
                "failure_identity": "none",
                "repro_cmd": "bash scripts/e2e/risk_controls_qualify.sh --working-tree",
            }
        )

    rust_verification: dict[str, Any] = {
        "verified": False,
        "mode": "model_only_skipped",
        "testsPassed": 0,
        "durationMs": 0,
    }
    if verify_rust:
        try:
            rust_verification = _run_compiled_rust_risk_contracts(repo_root)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return False, {"status": "failed", "errorCode": "ERR-RUST-RISK-CONTRACT-FAILED-001"}, []
        if not compiled_tests_passed(rust_verification):
            return (
                False,
                {
                    "status": "failed",
                    "errorCode": "ERR-RUST-RISK-CONTRACT-FAILED-001",
                    "rustVerification": rust_verification,
                },
                [],
            )
        jsonl_records.append(
            {
                "test_id": "RISK-CONTROLS::RUST-CONTRACTS",
                "phase": "risk_control_verification",
                "seed": 30099,
                "schedule_id": "risk-rust-contracts",
                "anchor_root": rust_verification["outputDigest"],
                "authority_scope": "fss-core:risk_rows+secret_vault+network_zones",
                "generations": "rust-2024:locked-offline",
                "expected_outcome": f"rust_passed_{rust_verification['testsPassed']}",
                "actual_outcome": f"rust_passed_{rust_verification['testsPassed']}",
                "duration_ms": rust_verification["durationMs"],
                "resource_vector": {"tests_passed": rust_verification["testsPassed"]},
                "artifact_hash": rust_verification["outputDigest"],
                "failure_identity": "none",
                "repro_cmd": "bash scripts/e2e/risk_controls_qualify.sh --working-tree",
            }
        )

    events = b"".join(canonical_json_bytes(rec) + b"\n" for rec in jsonl_records)
    report_body = {
        "status": "passed" if rust_verification["verified"] else "model_only",
        "risksVerified": targets,
        "rustVerification": rust_verification,
        "assessments": assessments,
        "jsonlSha256": sha256_prefixed(events),
    }
    report_digest = sha256_prefixed(canonical_json_bytes(report_body))
    report = {**report_body, "reportDigest": report_digest}

    atomic_write_bytes(out_dir / "risk_controls_events.jsonl", events)
    write_json_atomic(out_dir / "risk_controls_report.json", report, sort_keys=True)
    return (True, report, jsonl_records)


def _run_stamp(out_dir: pathlib.Path) -> str:
    stamp = out_dir.name.removeprefix("run_")
    _require(out_dir.name == f"run_{stamp}" and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", stamp) is not None,
             "invalid run name")
    datetime.strptime(stamp, "%Y%m%dT%H%M%SZ")
    return stamp


def publish_summary(out_dir: pathlib.Path, report: dict[str, Any], records: list[dict[str, Any]]) -> None:
    """Publish last, only for this invocation's complete compiled run."""
    stamp = _run_stamp(out_dir)
    _require(
        report["status"] == "passed" and compiled_tests_passed(report["rustVerification"])
        and report["risksVerified"] == [a["riskId"] for a in report["assessments"]] == list(RISK_SPECS),
        "incomplete risk run",
    )
    expected = [f"{risk}::CONTROL-AND-RESIDUAL-PROOF" for risk in RISK_SPECS]
    expected.append("RISK-CONTROLS::RUST-CONTRACTS")
    _require([r["test_id"] for r in records] == expected, "missing risk events")
    for event in records:
        _require(
            EVENT_FIELDS <= event.keys() and event["failure_identity"] == "none"
            and event["expected_outcome"] == event["actual_outcome"],
            "invalid risk event",
        )
    report_path = out_dir / "risk_controls_report.json"
    retained = _object(read_bundle_bytes(out_dir, pathlib.Path(report_path.name)))
    events = read_bundle_bytes(out_dir, pathlib.Path("risk_controls_events.jsonl"))
    body = {key: value for key, value in retained.items() if key != "reportDigest"}
    _require(
        canonical_json_bytes(retained) == canonical_json_bytes(report)
        and report["reportDigest"] == sha256_prefixed(canonical_json_bytes(body))
        and report["jsonlSha256"] == sha256_prefixed(events)
        and events == b"".join(canonical_json_bytes(rec) + b"\n" for rec in records),
        "retained evidence changed",
    )
    write_json_atomic(out_dir.parent / f"summary_{stamp}.json", {
        "status": report["status"], "timestampUtc": stamp, "risksVerified": report["risksVerified"],
        "jsonlRecordCount": len(records), "reportDigest": report["reportDigest"],
        "reportPath": str(report_path), "jsonlSha256": report["jsonlSha256"],
        "reproCmd": "bash scripts/e2e/risk_controls_qualify.sh --working-tree",
    }, sort_keys=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Risk controls & residual exposure verifier")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--out-dir", type=pathlib.Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--model-only", action="store_true", help="Run spec model checks only (never emits status='passed')")
    mode.add_argument("--publish-summary", action="store_true", help="Publish a checked summary for a fresh run_TIMESTAMP directory")
    args = parser.parse_args(argv)
    try:
        out_dir = args.out_dir.absolute()
        if args.publish_summary:
            _run_stamp(out_dir)
            out_dir.mkdir(parents=True, exist_ok=False)
        ok, report, records = evaluate_risk_controls(
            args.repo_root.resolve(), out_dir, verify_rust=not args.model_only,
        )
        if ok and args.publish_summary:
            publish_summary(out_dir, report, records)
    except INPUT_ERRORS:
        ok, report, records = False, {"status": "failed", "errorCode": "ERR-RISK-PUBLICATION-FAILED"}, []
    result = {"ok": ok, "status": report["status"], "reportDigest": report.get("reportDigest"), "jsonlRecords": len(records)}
    if not ok:
        result["errorCode"] = report["errorCode"]
        if "rustVerification" in report:
            result["rustVerification"] = report["rustVerification"]
    print(json.dumps(result, sort_keys=True))
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
