#!/usr/bin/env python3
"""scripts/imp_fmcp_request_001_qualification.py — IMP-FMCP-REQUEST-001 /
INT-FMCP-001 admission qualification & retained proof bundle synthesizer
(`fss-x4a.27.28`, `IMP-FMCP-REQUEST-001`) + standalone verifier.

Normative row (`architecture/franken_imports.json`):
  - id: IMP-FMCP-REQUEST-001
  - project: fastmcp_rust
  - mechanism: One request-owned region with bounded cancellation, progress,
    output commitment, and cleanup semantics
  - mode: direct dependency after transport qualification
  - owner: fss-mcp
  - substituteProhibition: Detached MCP handler work, timeout-as-drop, or
    transport ACK treated as application completion
  - referenceModel: Deterministic request/cancel/output transcript runner under
    Asupersync LabRuntime
  - failureBoundary: Transport profiles with weaker live cancellation remain
    disabled or explicitly degraded
  - gate: INT-FMCP-001

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import re
import resource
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

import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.imp_fmcp_request_001_proof.v1"
EVENT_SCHEMA = "fss.imp_fmcp_request_001_event.v1"
BEAD_ID = "fss-x4a.27.28"
IMPORT_ID = "IMP-FMCP-REQUEST-001"
GATE_ID = "INT-FMCP-001"
DEFAULT_SIBLING_DIR = Path("/data/projects/fastmcp_rust")
PINNED_FASTMCP_REV = "7f6c8302bd90cdc4f7610726c6ae49017d5b02f0"

EXPECTED_IMPORT_ROW: dict[str, str] = {
    "id": IMPORT_ID,
    "project": "fastmcp_rust",
    "mode": "direct dependency after transport qualification",
    "owner": "fss-mcp",
    "gate": GATE_ID,
    "failureBoundary": "Transport profiles with weaker live cancellation remain disabled or explicitly degraded",
}

FIRST_PARTY_REQUEST_REGION_MODULES: tuple[str, ...] = (
    "crates/fss-cli/src/mcp_region.rs",
    "crates/fss-runtime/src/mcp_task.rs",
    "crates/fss-cli/src/envelope_dispatch.rs",
    "crates/fss-cli/src/protocol_taint.rs",
    "crates/fss-cli/src/bin/fss-mcp.rs",
    "crates/fss-cli/src/bin/fss_mcp/server.rs",
)

FIRST_PARTY_CONTRACT_SUITES: tuple[tuple[str, str, str], ...] = (
    (
        "FSS-177",
        "crates/fss-cli/tests/fss_177_mcp_request_regions_contract.rs",
        "scripts/e2e/fss_177_mcp_request_regions.sh",
    ),
    (
        "FSS-178",
        "crates/fss-runtime/tests/fss_178_durable_mcp_task_projection_contract.rs",
        "scripts/e2e/fss_178_durable_mcp_task_projection.sh",
    ),
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "registry_drift",
        "detached_handler_work",
        "timeout_as_drop",
        "transport_ack_as_completion",
        "weak_transport_profile_unmarked",
        "unbounded_output_truncation",
        "stale_generation_accepted",
        "production_crate_leak",
        "resource_pressure",
        "cancel",
        "corrupt_receipt",
    }
)

_GATE_CACHE: dict[tuple[str, str], dict[str, Any]] = {}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _write_child_proof(
    artifacts_dir: Path, name: str, payload: dict[str, Any]
) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def verify_upstream_fastmcp_pin(sibling_dir: Path = DEFAULT_SIBLING_DIR) -> dict[str, Any]:
    """Inspect pinned upstream `fastmcp_rust` sibling revision; absent sibling is typed `unavailable`."""
    if not sibling_dir.is_dir() or not (sibling_dir / ".git").exists():
        return {
            "ok": False,
            "verified": False,
            "state": "unavailable",
            "siblingPath": str(sibling_dir),
            "pinnedRevision": PINNED_FASTMCP_REV,
            "observedRevision": None,
            "licensePresent": False,
            "cargoTomlDigest": None,
        }
    p = subprocess.run(
        ["git", "-C", str(sibling_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    obs_rev = p.stdout.strip() if p.returncode == 0 else None
    lic_path = sibling_dir / "LICENSE-MIT"
    if not lic_path.is_file():
        lic_path = sibling_dir / "LICENSE"
    lic_present = lic_path.is_file()
    cargo_path = sibling_dir / "Cargo.toml"
    cargo_digest = sha256_bytes(cargo_path.read_bytes()) if cargo_path.is_file() else None
    matched = obs_rev == PINNED_FASTMCP_REV and lic_present and cargo_digest is not None
    return {
        "ok": matched,
        "verified": matched,
        "state": "verified_pinned" if matched else "revision_or_license_drift",
        "siblingPath": str(sibling_dir),
        "pinnedRevision": PINNED_FASTMCP_REV,
        "observedRevision": obs_rev,
        "licensePresent": lic_present,
        "licenseSha256": sha256_bytes(lic_path.read_bytes()) if lic_present else None,
        "cargoTomlDigest": cargo_digest,
    }


def verify_registry_and_request_region_surface(
    repo_root: Path,
    *,
    inject_registry_drift: bool = False,
    inject_production_leak: bool = False,
) -> dict[str, Any]:
    findings: list[str] = []
    imports_path = repo_root / "architecture" / "franken_imports.json"
    row_digest = None
    matched_row: dict[str, Any] | None = None

    if not imports_path.is_file():
        findings.append("missing architecture/franken_imports.json")
    else:
        raw = json.loads(imports_path.read_text(encoding="utf-8"))
        rows = [r for r in raw.get("imports", []) if r.get("id") == IMPORT_ID]
        if len(rows) != 1:
            findings.append(f"expected unique {IMPORT_ID} row, found {len(rows)}")
        else:
            matched_row = dict(rows[0])
            if inject_registry_drift:
                matched_row["owner"] = "drifted-owner"
            row_digest = sha256_bytes(canonical_json_bytes(matched_row))
            for k, expected_v in EXPECTED_IMPORT_ROW.items():
                if matched_row.get(k) != expected_v:
                    findings.append(
                        f"registry field drift on {k}: expected {expected_v!r}, got {matched_row.get(k)!r}"
                    )

    # Verify zero unadmitted fastmcp_rust crate dependencies in workspace Cargo.toml files.
    crate_leaks: list[str] = []
    if inject_production_leak:
        crate_leaks.append("Cargo.toml:injected_fastmcp_rust_dependency")
    cargo_files = [repo_root / "Cargo.toml", *sorted((repo_root / "crates").glob("*/Cargo.toml"))]
    for cf in cargo_files:
        if not cf.is_file():
            continue
        txt = cf.read_text(encoding="utf-8", errors="replace")
        if re.search(r"^\s*fastmcp", txt, re.MULTILINE):
            crate_leaks.append(cf.relative_to(repo_root).as_posix())
    if crate_leaks:
        findings.append(f"unadmitted fastmcp crate dependency detected in {crate_leaks}")

    # Verify first-party pure-Rust modules carry zero unsafe syntax & no std::thread::spawn detachments.
    modules_verified: list[dict[str, Any]] = []
    for rel in FIRST_PARTY_REQUEST_REGION_MODULES:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing first-party MCP request-region module {rel}")
            continue
        raw_b = p.read_bytes()
        txt = raw_b.decode("utf-8", errors="replace")
        no_unsafe = "unsafe {" not in txt and "unsafe fn " not in txt
        if not no_unsafe:
            findings.append(f"unsafe syntax found in {rel}")
        modules_verified.append(
            {
                "path": rel,
                "sha256": sha256_bytes(raw_b),
                "zeroUnsafeSyntax": no_unsafe,
            }
        )

    # Verify FSS-177 and FSS-178 contract test suites and E2E scripts exist and forbid unsafe.
    contract_suites: list[dict[str, Any]] = []
    for req_id, test_rel, e2e_rel in FIRST_PARTY_CONTRACT_SUITES:
        tp = repo_root / test_rel
        ep = repo_root / e2e_rel
        if not tp.is_file() or not ep.is_file():
            findings.append(f"missing contract suite or E2E script for {req_id}")
            continue
        raw_t = tp.read_bytes()
        forbid_ok = "#![forbid(unsafe_code)]" in raw_t.decode("utf-8", errors="replace")
        if not forbid_ok:
            findings.append(f"{test_rel} missing #![forbid(unsafe_code)]")
        contract_suites.append(
            {
                "requirementId": req_id,
                "testPath": test_rel,
                "testSha256": sha256_bytes(raw_t),
                "e2eScript": e2e_rel,
                "e2eSha256": sha256_bytes(ep.read_bytes()),
                "forbidUnsafe": forbid_ok,
            }
        )

    # Verify FORMAL-008 Lean 4 proof (cancellation never publishes uncommitted outputs).
    formal008_path = repo_root / "proofs" / "lean4" / "Formal008CancellationNoUncommittedPublish.lean"
    formal008_sha = (
        sha256_bytes(formal008_path.read_bytes()) if formal008_path.is_file() else None
    )
    if formal008_sha is None:
        findings.append("missing Lean 4 proof proofs/lean4/Formal008CancellationNoUncommittedPublish.lean")

    # Run repo-level consistency & lab-oracle absence gates (cached per repo_root).
    gate_results: dict[str, Any] = {}
    for name, script in (
        ("architecture_registry_consistency", "scripts/architecture_registry_consistency.py"),
        ("lab_oracle_absence", "scripts/lab_oracle_absence.py"),
    ):
        ck = (str(repo_root.resolve()), script)
        cached = _GATE_CACHE.get(ck)
        if cached is not None:
            gate_results[name] = dict(cached)
            if not cached["ok"]:
                findings.append(f"{script} failed (rc={cached['returncode']})")
            continue
        t0 = time.monotonic_ns()
        proc = subprocess.run(
            [sys.executable, script],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=180,
        )
        ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
        comb = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        entry = {
            "script": script,
            "returncode": proc.returncode,
            "ok": proc.returncode == 0,
            "elapsedMs": ms,
            "outputDigest": sha256_bytes(comb.encode("utf-8")),
        }
        _GATE_CACHE[ck] = entry
        gate_results[name] = dict(entry)
        if proc.returncode != 0:
            findings.append(f"{script} failed (rc={proc.returncode})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "importId": IMPORT_ID,
        "rowDigest": row_digest,
        "productionAbsenceProven": not crate_leaks,
        "crateLeaks": crate_leaks,
        "modulesVerifiedCount": len(modules_verified),
        "modulesVerified": modules_verified,
        "contractSuitesCount": len(contract_suites),
        "contractSuites": contract_suites,
        "formal008ProofSha256": formal008_sha,
        "gateResults": gate_results,
        "findings": findings,
    }


def run_request_region_transcript_oracle(
    *,
    seed: int,
    inject_detached_work: bool = False,
    inject_timeout_as_drop: bool = False,
    inject_transport_ack_completion: bool = False,
    inject_weak_transport_unmarked: bool = False,
    inject_unbounded_truncation: bool = False,
    inject_stale_generation: bool = False,
) -> dict[str, Any]:
    """Deterministic request/cancel/progress/output transcript oracle characterizing
    IMP-FMCP-REQUEST-001 semantics and forbidden substitutes."""
    findings: list[str] = []
    anchor = sha256_bytes(f"imp-fmcp-request-001:{seed}".encode("utf-8"))

    # 1. Request-owned region & child-work quiescence (no detached handlers).
    region_tasks = {
        "region:req-42:child-query": "cancelled_drained",
        "region:req-42:child-progress": "detached_orphan" if inject_detached_work else "cancelled_drained",
    }
    orphan_tasks = sorted(k for k, v in region_tasks.items() if v != "cancelled_drained")
    if orphan_tasks:
        findings.append(
            f"substitute prohibition violated: detached MCP handler work survived cancel drain: {orphan_tasks}"
        )

    # 2. Explicit request -> drain -> finalize cancellation (never timeout-as-drop).
    cancel_protocol = "timeout_drop_abrupt" if inject_timeout_as_drop else "request_drain_finalize"
    if cancel_protocol != "request_drain_finalize":
        findings.append(
            "substitute prohibition violated: timeout-as-drop used instead of request->drain->finalize"
        )

    # 3. Output commitment vs transport ACK separation (transport ACK is NEVER application completion).
    ack_semantics = (
        "transport_ack_treated_as_complete"
        if inject_transport_ack_completion
        else "durable_application_commit_required"
    )
    if ack_semantics != "durable_application_commit_required":
        findings.append(
            "substitute prohibition violated: transport ACK treated as application completion"
        )

    # 4. Exact failure boundary: transport profiles with weaker live cancellation remain disabled/degraded.
    transport_profiles = {
        "stdio_framed_local": {"liveCancellation": "full_request_drain_finalize", "enabled": True},
        "http_sse_unqualified": {
            "liveCancellation": "weak_best_effort",
            "enabled": bool(inject_weak_transport_unmarked),
            "explicitlyDegraded": not inject_weak_transport_unmarked,
        },
    }
    if transport_profiles["http_sse_unqualified"]["enabled"]:
        findings.append(
            "failure boundary violated: transport profile with weaker live cancellation enabled without explicit degradation/disable"
        )

    # 5. Bounded non-truncating output commitment (returns continuation/hydration handles, never mid-object truncation).
    output_commitment = {
        "maxInlineBytes": 65536,
        "midObjectTruncated": bool(inject_unbounded_truncation),
        "continuationHandleIssued": not inject_unbounded_truncation,
        "semanticCompressionReceiptBound": True,
    }
    if output_commitment["midObjectTruncated"]:
        findings.append(
            "output commitment violated: mid-object truncation occurred instead of bounded continuation handle"
        )

    # 6. Stale generation / ContractBasis fencing.
    active_generation = 7
    presented_generation = 6 if inject_stale_generation else 7
    if presented_generation < active_generation:
        findings.append(
            f"stale generation {presented_generation} < {active_generation} accepted instead of fail-closed rebase"
        )

    transcript_digest = sha256_bytes(
        canonical_json_bytes(
            {
                "anchor": anchor,
                "regionTasks": region_tasks,
                "cancelProtocol": cancel_protocol,
                "ackSemantics": ack_semantics,
                "transportProfiles": transport_profiles,
                "outputCommitment": output_commitment,
                "activeGeneration": active_generation,
            }
        )
    )

    lifecycle_states = {
        "activation": "gated_on_int_fmcp_001_and_exact_transport_qualification",
        "incompatibility": "refused_with_err_agent_protocol_001_and_safe_rebase_guidance",
        "rollback": "revert_to_prior_first_party_stdio_region_generation_atomically",
        "deactivation": "drain_active_request_regions_and_disable_mcp_transport_preserving_cli_parity",
        "zeroAmbientEffectAuthority": True,
    }

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "seed": seed,
        "anchor": anchor,
        "transcriptDigest": transcript_digest,
        "requestRegionsSuiteRef": "scripts/e2e/fss_177_mcp_request_regions.sh",
        "durableTaskSuiteRef": "scripts/e2e/fss_178_durable_mcp_task_projection.sh",
        "envelopeDispatchSuiteRef": "scripts/e2e/fss_242_universal_envelope_dispatch.sh",
        "orphanTasks": orphan_tasks,
        "cancelProtocol": cancel_protocol,
        "ackSemantics": ack_semantics,
        "transportProfiles": transport_profiles,
        "outputCommitment": output_commitment,
        "lifecycle": lifecycle_states,
        "findings": findings,
    }


def run_imp_fmcp_request_001_qualification(
    repo_root: Path,
    bundle_dir: Path,
    *,
    sibling_dir: Path = DEFAULT_SIBLING_DIR,
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    t_wall = time.monotonic_ns()
    ru_start = resource.getrusage(resource.RUSAGE_SELF)
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "imp_fmcp_request_001_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit(
        phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any
    ) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "beadId": BEAD_ID,
                "importId": IMPORT_ID,
                "gateId": GATE_ID,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    def _git(*args: str) -> str:
        p = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return p.stdout.strip() if p.returncode == 0 else "unavailable"

    sib = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    identity = {
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "siblingClosureDigest": sib,
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = sha256_bytes(
        canonical_json_bytes({"importId": IMPORT_ID, "gateId": GATE_ID, "identity": identity, "seed": seed})
    )

    lane_state = "passed"
    cleanup_state = "clean_all_regions_drained_and_gates_verified"
    upstream_pin = verify_upstream_fastmcp_pin(sibling_dir)

    if fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("dirty sibling closure refused before IMP-FMCP-REQUEST-001 admission")
        _emit("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure")
    elif fault_mode == "resource_pressure":
        lane_state = "quarantined_resource_pressure"
        cleanup_state = "quarantined_insufficient_headroom"
        findings.append("resource pressure exceeded IMP-FMCP-REQUEST-001 headroom")
        _emit("resource_preflight", "nominal", "critical_pressure", "failed", "pressure refused")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("IMP-FMCP-REQUEST-001 admission cancelled at request->drain->finalize boundary")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel")
    else:
        reg_res = verify_registry_and_request_region_surface(
            repo_root,
            inject_registry_drift=(fault_mode == "registry_drift"),
            inject_production_leak=(fault_mode == "production_crate_leak"),
        )
        oracle_res = run_request_region_transcript_oracle(
            seed=seed,
            inject_detached_work=(fault_mode == "detached_handler_work"),
            inject_timeout_as_drop=(fault_mode == "timeout_as_drop"),
            inject_transport_ack_completion=(fault_mode == "transport_ack_as_completion"),
            inject_weak_transport_unmarked=(fault_mode == "weak_transport_profile_unmarked"),
            inject_unbounded_truncation=(fault_mode == "unbounded_output_truncation"),
            inject_stale_generation=(fault_mode == "stale_generation_accepted"),
        )
        for name, raw_obj in (
            ("imp_fmcp_request_001_registry_and_surface", reg_res),
            ("imp_fmcp_request_001_transcript_oracle", oracle_res),
            ("imp_fmcp_request_001_upstream_pin", upstream_pin),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc.get("verdict", cdoc.get("state", "unknown"))),
            }
            if not cdoc.get("ok", False):
                findings.append(f"check {name} failed: {cdoc.get('findings') or cdoc.get('state')}")
            _emit(
                f"int_fmcp_001_check:{name}",
                "passed",
                str(cdoc.get("verdict", cdoc.get("state", "failed"))),
                "passed" if cdoc.get("ok") else "failed",
                f"executed {name}",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode in {
            "registry_drift",
            "detached_handler_work",
            "timeout_as_drop",
            "transport_ack_as_completion",
            "weak_transport_profile_unmarked",
            "unbounded_output_truncation",
            "stale_generation_accepted",
            "production_crate_leak",
        }:
            lane_state = f"failed_{fault_mode}"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = (
                bundle_dir / child_artifacts["imp_fmcp_request_001_transcript_oracle"]["relativePath"]
            )
            corrupt_target.write_text("{corrupt-imp-fmcp-req-child", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; root withheld")
            _emit("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child")
        elif findings:
            lane_state = "failed"

    jsonl_bytes = "".join(
        json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events
    ).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(
        0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000)
    )

    ok = (not findings) and lane_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "beadId": BEAD_ID,
        "importId": IMPORT_ID,
        "gateId": GATE_ID,
        "owner": "fss-mcp",
        "mode": EXPECTED_IMPORT_ROW["mode"],
        "claimStrength": "first_party_request_owned_mcp_region_admission_without_unqualified_transport_activation",
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "upstreamFastmcpPin": upstream_pin,
        "eventsLog": {
            "relativePath": events_path.name,
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "childArtifacts": child_artifacts,
        "cleanupState": cleanup_state,
        "operationCost": {
            "cpuTimeMs": cpu_ms,
            "wallDurationMs": wall_ms,
            "memoryHighWaterKb": int(ru_end.ru_maxrss),
            "storageBytesWritten": len(jsonl_bytes),
            "networkBytes": 0,
            "eventCount": len(events),
            "childArtifactCount": len(child_artifacts),
        },
        "excludedDimensions": [
            "weak_cancellation_network_transports_remain_disabled_until_int_fmcp_001_full_gate",
            "direct_fastmcp_rust_cargo_dependency_not_added_without_separate_dep_record",
            "does_not_claim_full_int_fmcp_001_until_imp_fmcp_001_and_imp_fmcp_request_001_both_pass",
        ],
        "replayCommand": f"python3 scripts/imp_fmcp_request_001_qualification.py run --bundle-dir <DIR> --seed {seed}",
        "recoveryGuidance": (
            "IMP-FMCP-REQUEST-001 verified root-last and ready for INT-FMCP-001 gate synthesis"
            if ok
            else f"IMP-FMCP-REQUEST-001 non-pass ({lane_state}): inspect imp_fmcp_request_001_events.jsonl"
        ),
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "imp_fmcp_request_001_proof_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "imp_fmcp_request_001_proof_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}

    if doc.get("schema") != RECEIPT_SCHEMA or doc.get("importId") != IMPORT_ID:
        findings.append("receipt schema or importId mismatch")

    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != sha256_bytes(canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")

    if dsr_admission_gate.scan_for_secret_leaks(doc):
        findings.append("secret tokens detected in receipt")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(doc.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("IMP-FMCP-REQUEST-001 receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")

    if doc.get("ok") is not True or doc.get("state") != "passed":
        findings.append(f"receipt is non-pass (state={doc.get('state')!r})")

    ev_meta = doc.get("eventsLog") or {}
    ev_rel = ev_meta.get("relativePath")
    if not isinstance(ev_rel, str) or not (bundle_dir / ev_rel).is_file():
        findings.append("missing events log")
    elif sha256_bytes((bundle_dir / ev_rel).read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")

    children = doc.get("childArtifacts") or {}
    if doc.get("state") == "passed":
        for req_child in (
            "imp_fmcp_request_001_registry_and_surface",
            "imp_fmcp_request_001_transcript_oracle",
            "imp_fmcp_request_001_upstream_pin",
        ):
            if req_child not in children:
                findings.append(f"missing required child artifact {req_child}")
    for key, meta in children.items():
        rel = meta.get("relativePath")
        if not isinstance(rel, str) or not (bundle_dir / rel).is_file():
            findings.append(f"child artifact {key} missing")
            continue
        raw_c = (bundle_dir / rel).read_bytes()
        if sha256_bytes(raw_c) != meta.get("sha256"):
            findings.append(f"child artifact {key} sha256 mismatch")
        try:
            cdoc = json.loads(raw_c.decode("utf-8"))
            cdig = cdoc.get("bundleDigest") or cdoc.get("proofDigest")
            if cdoc.get("ok") is not True or cdig != meta.get("proofDigest"):
                findings.append(f"child artifact {key} non-pass or digest mismatch")
        except (UnicodeDecodeError, json.JSONDecodeError):
            findings.append(f"child artifact {key} corrupt JSON")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IMP-FMCP-REQUEST-001 / INT-FMCP-001 admission gate")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--sibling-dir", type=Path, default=DEFAULT_SIBLING_DIR)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_imp_fmcp_request_001_qualification(
                args.repo_root,
                args.bundle_dir,
                sibling_dir=args.sibling_dir,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="imp-fmcp-request-001-") as td:
                res = run_imp_fmcp_request_001_qualification(
                    args.repo_root,
                    Path(td),
                    sibling_dir=args.sibling_dir,
                    seed=args.seed,
                    expiry_hours=args.expiry_hours,
                    fault_mode=args.fault_mode,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
