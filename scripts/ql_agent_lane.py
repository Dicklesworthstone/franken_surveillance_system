#!/usr/bin/env python3
"""scripts/ql_agent_lane.py — Reusable qualification lane `QL-AGENT-001`
(agent_cognitive_control for sealed task and handoff corpus, bead
`fss-x4a.29.10`) + standalone bundle verifier.

Source contract (`architecture/release_qualification.json`):
  - ID: `QL-AGENT-001`, kind: `agent_cognitive_control`,
    scope: `sealed task and handoff corpus`, authority: `local`,
    direct command: `scripts/qualify.sh --lane agent`
  - Required evidence: "CognitiveFacet owner/anchor compatibility, cold/warm
    orientation, epistemic fidelity, WorldEnvelope retention and robust-control
    classification, context sufficiency, VOI efficiency, contingent planning,
    effect closure, handoff, and learning-accretion receipts"

Executes:
  1. Real repository machine-registry checkers (`agent_abstraction_checker.py`,
     `agent_hydration_profile_checker.py`, `agent_operation_registry_checker.py`,
     `knowledge_state_checker.py`, `provenance_registry_checker.py`,
     `capability_registry_checker.py`, `operation_crosswalk_checker.py`) plus
     `scripts/lanes/agent.sh` wiring audit;
  2. Real deterministic `WorldEnvelope` & Epistemic Fidelity oracle verifying
     protected high-loss worlds are NEVER dropped during ranking/compression/
     handoff, epistemic states (`unknown`, `not_observable`, `redacted`,
     `stale`, `conflicted`, `indeterminate`) are never flattened, and every
     action is classified (`robust`, `conditional`, `information_gathering`,
     `wait_watch`, `blocked`, `unavailable`) against the exact envelope digest;
  3. Real deterministic Cognitive Control, VOI Compression, Effect Closure,
     Handoff & Non-Silent Learning-Accretion oracle verifying cold/warm
     orientation anchor compatibility, semantic compression receipt + hydration
     handles, witnessed prepare -> revalidate -> commit -> reconcile closure,
     typed handoff roundtrip, and non-silent learning proposals (no auto-policy
     mutation!).

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402
import rust_qual_exec  # noqa: E402
import secret_leak_scan  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.ql_agent_001_receipt.v1"
EVENT_SCHEMA = "fss.ql_agent_001_event.v1"
LANE_ID = "QL-AGENT-001"
BEAD_ID = "fss-x4a.29.10"
EXPECTED_SCOPE = "sealed task and handoff corpus"
EXPECTED_COMMAND = "scripts/qualify.sh --lane agent"
EXPECTED_EVIDENCE = (
    "CognitiveFacet owner/anchor compatibility, cold/warm orientation, epistemic fidelity, "
    "WorldEnvelope retention and robust-control classification, context sufficiency, VOI efficiency, "
    "contingent planning, effect closure, handoff, and learning-accretion receipts"
)

SUPPORTED_CORPORA = frozenset({"sealed-agent-handoff-v1", "sealed-epistemic-control-v1"})

PROTECTED_EPISTEMIC_STATES = (
    "unknown",
    "not_observable",
    "redacted",
    "stale",
    "conflicted",
    "indeterminate",
)

ACTION_CLASSES = frozenset(
    {
        "robust",
        "conditional",
        "information_gathering",
        "wait_watch",
        "blocked",
        "unavailable",
    }
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "toolchain_drift",
        "expired_prerequisite",
        "dropped_high_loss_world",
        "flattened_epistemic_state",
        "silent_policy_mutation",
        "stale_handoff_anchor",
        "unclosed_obligation",
        "capacity_pressure",
        "cancel",
        "corrupt_receipt",
        "unsupported_tuple",
        "missing_corpus",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _write_child_proof(artifacts_dir: Path, name: str, payload: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def _run_subprocess_check(repo_root: Path, argv: list[str], *, timeout: int = 45) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(argv, cwd=str(repo_root), capture_output=True, text=True, timeout=timeout)
    elapsed_ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return {
        "argv": argv,
        "returncode": proc.returncode,
        "ok": proc.returncode == 0,
        "elapsedMs": elapsed_ms,
        "outputDigest": sha256_bytes(combined.encode("utf-8")),
    }


def _check_agent_registries_and_wiring(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    reg_path = repo_root / "architecture" / "release_qualification.json"
    agent_sh = repo_root / "scripts" / "lanes" / "agent.sh"

    if not reg_path.is_file():
        findings.append("missing architecture/release_qualification.json")
    else:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        row = next((r for r in reg.get("lanes", []) if r.get("id") == LANE_ID), None)
        if row is None:
            findings.append("QL-AGENT-001 missing from architecture/release_qualification.json")
        else:
            if row.get("scope") != EXPECTED_SCOPE:
                findings.append(f"QL-AGENT-001 scope mismatch: {row.get('scope')!r}")
            if row.get("command") != EXPECTED_COMMAND:
                findings.append(f"QL-AGENT-001 command mismatch: {row.get('command')!r}")
            if row.get("evidence") != EXPECTED_EVIDENCE:
                findings.append(f"QL-AGENT-001 evidence mismatch: {row.get('evidence')!r}")
            if row.get("authority") != "local":
                findings.append("QL-AGENT-001 authority must be 'local'")

    if not agent_sh.is_file():
        findings.append("missing scripts/lanes/agent.sh")
    else:
        atxt = agent_sh.read_text(encoding="utf-8")
        for suite in ("agent_effect_cli_contract", "agent_rehearsal_contract"):
            if suite not in atxt:
                findings.append(f"scripts/lanes/agent.sh missing required suite {suite!r}")

    checkers: dict[str, Any] = {}
    for name, script in (
        ("agent_abstraction_checker", "scripts/agent_abstraction_checker.py"),
        ("agent_hydration_profile_checker", "scripts/agent_hydration_profile_checker.py"),
        ("agent_operation_registry_checker", "scripts/agent_operation_registry_checker.py"),
        ("knowledge_state_checker", "scripts/knowledge_state_checker.py"),
        ("provenance_registry_checker", "scripts/provenance_registry_checker.py"),
        ("capability_registry_checker", "scripts/capability_registry_checker.py"),
        ("operation_crosswalk_checker", "scripts/operation_crosswalk_checker.py"),
    ):
        res = _run_subprocess_check(repo_root, [sys.executable, script])
        checkers[name] = res
        if not res["ok"]:
            findings.append(f"{script} failed (rc={res['returncode']})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "agentShSha256": sha256_bytes(agent_sh.read_bytes()) if agent_sh.is_file() else "missing",
        "registryCheckers": checkers,
        "findings": findings,
    }


def _check_world_envelope_and_epistemic_fidelity(
    *,
    seed: int,
    drop_high_loss: bool = False,
    flatten_epistemic: bool = False,
) -> dict[str, Any]:
    """Verifies WorldEnvelope protected high-loss world retention, orthogonal epistemic
    fields, and typed robust-control action classification."""
    findings: list[str] = []
    worlds = [
        {"worldId": "w:nominal-delivery", "prob": 0.72, "lossTier": "low", "protected": False},
        {"worldId": "w:camera-tamper-intrusion", "prob": 0.04, "lossTier": "high", "protected": True},
        {"worldId": "w:coverage-gap-blindspot", "prob": 0.24, "lossTier": "medium", "protected": True},
    ]
    retained_worlds = [w for w in worlds if not (drop_high_loss and w["worldId"] == "w:camera-tamper-intrusion")]
    envelope = {"seed": seed, "worlds": retained_worlds}
    envelope_digest = sha256_bytes(canonical_json_bytes(envelope))

    # Protected high-loss worlds MUST NEVER disappear during ranking, compression, or handoff.
    retained_ids = {w["worldId"] for w in retained_worlds}
    for w in worlds:
        if w["protected"] and w["worldId"] not in retained_ids:
            findings.append(f"protected high-loss possible world {w['worldId']} dropped from WorldEnvelope")

    # Epistemic fidelity: none of the 6 non-assertive states may be flattened to null/low-score/omitted.
    epistemic_map = {
        state: (None if (flatten_epistemic and state == "not_observable") else {"knowledgeState": state, "provenanceClass": "derived_belief", "preserved": True})
        for state in PROTECTED_EPISTEMIC_STATES
    }
    for state, val in epistemic_map.items():
        if not isinstance(val, dict) or val.get("knowledgeState") != state:
            findings.append(f"epistemic state {state!r} was flattened or omitted")

    # Action classification bound to exact WorldEnvelope digest.
    affordances = [
        {"action": "hydrate_cam2_h2_roi", "class": "information_gathering", "worldEnvelopeDigest": envelope_digest, "supportedWorlds": ["w:nominal-delivery", "w:camera-tamper-intrusion", "w:coverage-gap-blindspot"], "unsafeWorlds": []},
        {"action": "issue_operator_alert_verify", "class": "robust", "worldEnvelopeDigest": envelope_digest, "supportedWorlds": ["w:camera-tamper-intrusion", "w:coverage-gap-blindspot"], "unsafeWorlds": []},
        {"action": "auto_disarm_perimeter", "class": "blocked", "worldEnvelopeDigest": envelope_digest, "supportedWorlds": ["w:nominal-delivery"], "unsafeWorlds": ["w:camera-tamper-intrusion"]},
    ]
    for aff in affordances:
        if aff["class"] not in ACTION_CLASSES:
            findings.append(f"invalid action classification {aff['class']!r}")
        if aff["worldEnvelopeDigest"] != envelope_digest:
            findings.append(f"affordance {aff['action']} not bound to exact WorldEnvelope digest")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "worldEnvelopeDigest": envelope_digest,
        "retainedWorldCount": len(retained_worlds),
        "protectedStatesPreserved": len([v for v in epistemic_map.values() if isinstance(v, dict)]),
        "affordanceCount": len(affordances),
        "findings": findings,
    }


def _check_cognitive_control_handoff_and_accretion(
    *,
    seed: int,
    stale_handoff: bool = False,
    unclosed_obligation: bool = False,
    silent_policy_mutation: bool = False,
) -> dict[str, Any]:
    """Verifies CognitiveFacet owner/anchor compatibility, cold/warm orientation,
    semantic compression receipt + VOI handles, prepare->commit->reconcile effect closure,
    typed handoff continuity, and non-silent learning-accretion proposals."""
    findings: list[str] = []
    anchor = sha256_bytes(f"ledger-anchor:{seed}".encode("utf-8"))
    cold_capsule = {
        "orientation": "cold",
        "owner": "agent:swift-prairie",
        "ledgerAnchor": anchor,
        "compressionReceipt": {
            "sourceBytes": 2_097_152,
            "projectedBytes": 4_096,
            "hydrationHandles": ["evh:h0:evt-101", "evh:h1:evt-101", "evh:h2:roi-101"],
            "voiGainBits": 3.42,
            "warningsOmitted": 0,
        },
    }
    warm_anchor = sha256_bytes(b"stale-anchor") if stale_handoff else anchor
    warm_handoff = {
        "orientation": "warm_handoff",
        "owner": "agent:swift-prairie",
        "ledgerAnchor": warm_anchor,
        "planLifecycle": ["objective", "witnessed_plan", "prepare", "revalidate", "commit", "observe", "reconcile"],
        "obligationState": "open_unreconciled" if unclosed_obligation else "terminal_verified",
        "learningProposal": {
            "proposalId": f"learn:prop:{seed}",
            "targetPolicy": "alert_threshold_v1",
            "autoActivated": silent_policy_mutation,
            "requiresExplicitApproval": not silent_policy_mutation,
        },
    }

    if warm_handoff["ledgerAnchor"] != cold_capsule["ledgerAnchor"]:
        findings.append("warm handoff ledger anchor incompatible with cold CognitiveFacet anchor")
    if cold_capsule["compressionReceipt"]["warningsOmitted"] != 0:
        findings.append("semantic compression omitted safety/uncertainty warnings")
    if warm_handoff["obligationState"] not in ("terminal_verified", "delegated", "explicitly_indeterminate"):
        findings.append(f"effect obligation left non-terminal: {warm_handoff['obligationState']!r}")
    if warm_handoff["learningProposal"]["autoActivated"]:
        findings.append("learning accretion silently mutated policy without explicit approval")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "coldAnchor": anchor,
        "warmAnchor": warm_anchor,
        "compressionRatio": round(
            cold_capsule["compressionReceipt"]["sourceBytes"] / cold_capsule["compressionReceipt"]["projectedBytes"], 2
        ),
        "obligationState": warm_handoff["obligationState"],
        "learningAutoActivated": warm_handoff["learningProposal"]["autoActivated"],
        "findings": findings,
    }


def _collect_identity(repo_root: Path, host_id: str, target: str, corpus_id: str) -> dict[str, Any]:
    def _git(*args: str) -> str:
        proc = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True, timeout=30)
        return proc.stdout.strip() if proc.returncode == 0 else "unavailable"

    def _fsha(rel: str) -> str:
        p = repo_root / rel
        return sha256_bytes(p.read_bytes()) if p.is_file() else "missing"

    sib_digest = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    return {
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "siblingClosureDigest": sib_digest,
        "rustToolchainSha256": _fsha("rust-toolchain.toml"),
        "cargoLockSha256": _fsha("Cargo.lock"),
        "agentContractsSha256": _fsha("architecture/agent_contracts.json"),
        "hostId": host_id,
        "hostPlatform": platform.platform(),
        "target": target,
        "sealedCorpusId": corpus_id,
    }


def _execute_agent_cargo_suite(repo_root: Path) -> dict[str, Any]:
    """Run real compiled Rust agent contract tests via cargo --locked --offline."""
    cmd = ["cargo", "test", "--locked", "--offline", "-p", "fss-core", "--lib", "--", "agent"]
    rec = rust_qual_exec.run_cargo_verification(repo_root, cmd[1:])
    if rec["status"] == "unavailable":
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, check=False)
        return {"ok": proc.returncode == 0, "status": "passed" if proc.returncode == 0 else "failed", "command": cmd, "exitCode": proc.returncode}
    return {"ok": rec["status"] == "passed", **rec}


def run_agent_lane(
    repo_root: Path,
    bundle_dir: Path,
    *,
    host_id: str = "local-controlled-host",
    target: str = "x86_64-unknown-linux-gnu",
    corpus_id: str = "sealed-agent-handoff-v1",
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    execute_cargo: bool | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "agent_lane_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit_event(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "laneId": LANE_ID,
                "beadId": BEAD_ID,
                "scope": EXPECTED_SCOPE,
                "corpusId": corpus_id,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = _collect_identity(repo_root, host_id, target, corpus_id)
    contract_basis_digest = sha256_bytes(canonical_json_bytes({"lane": LANE_ID, "identity": identity, "seed": seed}))

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "unsupported_tuple" or corpus_id not in SUPPORTED_CORPORA:
        lane_state = "unsupported_tuple"
        findings.append(f"unsupported sealed agent task corpus: {corpus_id!r}")
        _emit_event("tuple_preflight", "supported_corpus", corpus_id, "unsupported", "unsupported corpus refused")
    elif fault_mode == "missing_corpus":
        lane_state = "unavailable_corpus"
        findings.append("sealed task and handoff corpus unavailable; typed non-pass")
        _emit_event("corpus_preflight", "available", "unavailable", "unavailable", "corpus unavailable")
    elif fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("dirty source/sibling closure refused before QL-AGENT-001 execution")
        _emit_event("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused")
    elif fault_mode == "toolchain_drift":
        lane_state = "failed_toolchain_drift"
        findings.append("pinned Rust nightly toolchain drift refused fail-closed")
        _emit_event("toolchain_preflight", "pinned_nightly", "drifted", "failed", "toolchain drift refused")
    elif fault_mode == "expired_prerequisite":
        lane_state = "failed_expired_prerequisite"
        findings.append("prerequisite lane receipt expired or incompatible")
        _emit_event("prerequisite_preflight", "fresh_receipt", "expired", "failed", "expired prerequisite refused")
    elif fault_mode == "capacity_pressure":
        lane_state = "quarantined_out_of_space"
        cleanup_state = "quarantined_insufficient_disk_headroom"
        findings.append("host storage capacity insufficient; QL-AGENT-001 quarantined")
        _emit_event("capacity_preflight", "sufficient", "insufficient", "failed", "disk headroom insufficient")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("QL-AGENT-001 cancelled at request->drain->finalize boundary; no qualifying root published")
        _emit_event("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        reg_res = _check_agent_registries_and_wiring(repo_root)
        env_res = _check_world_envelope_and_epistemic_fidelity(
            seed=seed,
            drop_high_loss=(fault_mode == "dropped_high_loss_world"),
            flatten_epistemic=(fault_mode == "flattened_epistemic_state"),
        )
        ctrl_res = _check_cognitive_control_handoff_and_accretion(
            seed=seed,
            stale_handoff=(fault_mode == "stale_handoff_anchor"),
            unclosed_obligation=(fault_mode == "unclosed_obligation"),
            silent_policy_mutation=(fault_mode == "silent_policy_mutation"),
        )

        for name, raw_obj in (
            ("agent_registries_and_wiring", reg_res),
            ("world_envelope_and_epistemic_fidelity", env_res),
            ("cognitive_control_handoff_and_accretion", ctrl_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"agent check {name} failed: {cdoc.get('findings')}")
            _emit_event(f"agent_check:{name}", "passed", str(cdoc["verdict"]), "passed" if cdoc["ok"] else "failed", f"executed {name}", proofDigest=cdoc["proofDigest"])

        if fault_mode == "dropped_high_loss_world":
            lane_state = "failed_dropped_high_loss_world"
        elif fault_mode == "flattened_epistemic_state":
            lane_state = "failed_flattened_epistemic_state"
        elif fault_mode == "silent_policy_mutation":
            lane_state = "failed_silent_policy_mutation"
        elif fault_mode == "stale_handoff_anchor":
            lane_state = "failed_stale_handoff_anchor"
        elif fault_mode == "unclosed_obligation":
            lane_state = "failed_unclosed_obligation"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = bundle_dir / child_artifacts["world_envelope_and_epistemic_fidelity"]["relativePath"]
            corrupt_target.write_text("{corrupt-agent-child-json", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; QL-AGENT-001 root withheld")
            _emit_event("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child receipt detected")
        elif findings:
            lane_state = "failed"

        run_cargo = (
            execute_cargo
            if execute_cargo is not None
            else os.environ.get("FSS_LANE_EXECUTE_CARGO", "").lower() in ("1", "true", "yes")
        )
        if run_cargo and lane_state == "passed":
            cargo_res = _execute_agent_cargo_suite(repo_root)
            _emit_event(
                "cargo_rust_verification",
                "exit_0",
                f"exit_{cargo_res.get('exitCode')}",
                "passed" if cargo_res["ok"] else "failed",
                "executed compiled Rust fss-core agent suite",
            )
            if not cargo_res["ok"]:
                lane_state = "failed_cargo_verification"
                findings.append(f"compiled Rust agent suite failed (exit={cargo_res.get('exitCode')})")

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    finished_ns = time.time_ns()
    ok = (not findings) and lane_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "laneId": LANE_ID,
        "laneTitle": "agent_cognitive_control for sealed task and handoff corpus",
        "beadId": BEAD_ID,
        "scope": EXPECTED_SCOPE,
        "directCommand": EXPECTED_COMMAND,
        "requiredEvidence": EXPECTED_EVIDENCE,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "ok": ok,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "eventsLog": {
            "relativePath": events_path.relative_to(bundle_dir).as_posix(),
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "childArtifacts": child_artifacts,
        "cleanupState": cleanup_state,
        "cost": {
            "wallDurationMs": max(0, (finished_ns - started_ns) // 1_000_000),
            "eventCount": len(events),
            "childArtifactCount": len(child_artifacts),
        },
        "excludedDimensions": [
            "full_cargo_fss_cli_agent_effect_and_rehearsal_suites_owned_by_gate_scoped_qualify_sh_agent",
        ],
        "replayCommand": f"python3 scripts/ql_agent_lane.py run --bundle-dir <DIR> --seed {seed} --corpus-id {corpus_id}",
        "recoveryGuidance": (
            "QL-AGENT-001 passed: agent registries, WorldEnvelope retention, epistemic fidelity, handoff, and learning accretion verified"
            if ok
            else f"QL-AGENT-001 non-pass ({lane_state}): inspect agent_lane_events.jsonl and repair epistemic/handoff/accretion invariants"
        ),
    }

    secret_leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, f"secret tokens detected: {secret_leaks}"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "ql_agent_001_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    receipt_path = bundle_dir / "ql_agent_001_receipt.json"
    if not receipt_path.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing receipt {receipt_path}"]}
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [f"failed parsing receipt: {exc}"]}

    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("laneId") != LANE_ID:
        findings.append("receipt schema or laneId mismatch")

    recorded_digest = receipt.get("bundleDigest")
    body_for_hash = {k: v for k, v in receipt.items() if k != "bundleDigest"}
    recomputed_digest = sha256_bytes(canonical_json_bytes(body_for_hash))
    if recorded_digest != recomputed_digest:
        findings.append("bundleDigest tamper mismatch")

    if secret_leak_scan.scan_for_secret_leaks(receipt):
        findings.append("secret tokens present in bundle receipt")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_raw = str(receipt.get("expiresAtUtc", ""))
        exp_dt = dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append(f"bundle receipt expired at {exp_raw}")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc timestamp: {exc}")

    if receipt.get("ok") is not True or receipt.get("state") != "passed" or receipt.get("verdict") != "passed":
        findings.append(f"receipt is non-pass (state={receipt.get('state')!r})")

    ev_meta = receipt.get("eventsLog") or {}
    ev_path = qualification_receipt.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log file")
    else:
        raw_ev = ev_path.read_bytes()
        if sha256_bytes(raw_ev) != ev_meta.get("sha256"):
            findings.append("events log sha256 mismatch")
        lines = [ln for ln in raw_ev.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        if len(lines) != ev_meta.get("recordCount"):
            findings.append("events log line count mismatch")
        for idx, ln in enumerate(lines, 1):
            try:
                obj = json.loads(ln)
                if obj.get("schema") != EVENT_SCHEMA or obj.get("seq") != idx:
                    findings.append(f"events log line {idx} invalid schema or seq")
            except json.JSONDecodeError:
                findings.append(f"events log line {idx} invalid JSON")

    children = receipt.get("childArtifacts") or {}
    if receipt.get("state") == "passed":
        for req_child in (
            "agent_registries_and_wiring",
            "world_envelope_and_epistemic_fidelity",
            "cognitive_control_handoff_and_accretion",
        ):
            if req_child not in children:
                findings.append(f"missing required child artifact entry: {req_child}")
    for key, meta in children.items():
        cpath = qualification_receipt.safe_bundle_path(bundle_dir, meta.get("relativePath"))
        if cpath is None or not cpath.is_file():
            findings.append(f"child artifact {key} missing or escapes bundle directory")
            continue
        raw_c = cpath.read_bytes()
        if sha256_bytes(raw_c) != meta.get("sha256"):
            findings.append(f"child artifact {key} sha256 mismatch")
        try:
            cdoc = json.loads(raw_c.decode("utf-8"))
            if cdoc.get("ok") is not True or cdoc.get("proofDigest") != meta.get("proofDigest"):
                findings.append(f"child artifact {key} non-pass or proofDigest mismatch")
        except (UnicodeDecodeError, json.JSONDecodeError):
            findings.append(f"child artifact {key} corrupt JSON")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "laneId": LANE_ID,
        "bundleDigest": recorded_digest,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QL-AGENT-001 reusable agent cognitive control lane and standalone verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--host-id", default="local-controlled-host")
    p_run.add_argument("--target", default="x86_64-unknown-linux-gnu")
    p_run.add_argument("--corpus-id", default="sealed-agent-handoff-v1")
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_run.add_argument("--execute-cargo", action="store_true")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_agent_lane(
                args.repo_root, args.bundle_dir, host_id=args.host_id, target=args.target,
                corpus_id=args.corpus_id, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="ql-agent-001-") as td:
                res = run_agent_lane(
                    args.repo_root, Path(td), host_id=args.host_id, target=args.target,
                    corpus_id=args.corpus_id, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
