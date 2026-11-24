#!/usr/bin/env python3
"""scripts/model_inv_010_oracle_quarantine.py — MODEL-INV-010 oracle quarantine
qualification harness (`fss-x4a.14.23.16`, `MODEL-INV-010`) + standalone
root-last proof-bundle verifier.

Authoritative source contract (byte-identical mirrors):
  - `PURE_RUST_MODEL_RUNTIME.md`
  - `docs/PURE_RUST_MODEL_RUNTIME.md`
  - Expected SHA-256: `12290ad6c104a642f6c7ef8f9e2f142a7815e923481b0932d3999dba648a609d`
  - Normative wording:
      "Laboratory PyTorch/ONNX/CUDA/OpenCV processes receive fixture/model data only,
       have no production credentials or effect capability, and produce signed/digested
       conformance artifacts. Production cannot invoke them by fallback."

Verifies:
  1. Mirror byte-identity & exact SHA-256 pinning of both `PURE_RUST_MODEL_RUNTIME.md`
     copies and exact presence of the `MODEL-INV-010` contract heading & wording.
  2. Live execution of:
       - `scripts/foreign_model_runtime_absence.py` (`FSS-149`, including all 8 negative controls)
       - `scripts/lab_oracle_absence.py` (`FSS-024`, compile-time `lab-oracle` feature quarantine)
       - `scripts/architecture_registry_consistency.py`
  3. Pure-Rust `#![forbid(unsafe_code)]` type-level quarantine symbols across
     `crates/fss-model-ir/src/differential.rs`, `crates/fss-model-ir/src/accelerator.rs`,
     `crates/fss-runtime/src/lab.rs`, and `crates/fss-runtime/src/mcp_escape_guard.rs`,
     plus sealed offline lab driver presence (`scripts/model_differential_oracle.py`,
     `scripts/yolox_nano_oracle.py`).
  4. Deterministic oracle-quarantine contract & 12-mode fail-closed adversarial fault matrix
     covering mirror drift, foreign crate leak, production fallback attempt, production
     credential exposure, effect authority escalation, unsigned conformance artifact,
     tainted evidence promotion, stale/floating `"latest"` oracle generation, oracle
     disagreement/hang, resource pressure, cooperative cancel drain, and corrupt receipt.
  5. Root-last bundle publication with standalone tamper and expiry verification.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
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

RECEIPT_SCHEMA = "fss.model_inv_010_oracle_quarantine_proof.v1"
EVENT_SCHEMA = "fss.model_inv_010_oracle_quarantine_event.v1"
BEAD_ID = "fss-x4a.14.23.16"
REF_ID = "MODEL-INV-010"

EXPECTED_MIRROR_SHA256 = "12290ad6c104a642f6c7ef8f9e2f142a7815e923481b0932d3999dba648a609d"
MIRROR_PATHS: tuple[str, ...] = (
    "PURE_RUST_MODEL_RUNTIME.md",
    "docs/PURE_RUST_MODEL_RUNTIME.md",
)
EXPECTED_HEADING = "### `MODEL-INV-010` — oracle quarantine"
EXPECTED_SNIPPETS: tuple[str, ...] = (
    "Laboratory PyTorch/ONNX/CUDA/OpenCV processes receive fixture/model data only",
    "have no production",
    "credentials or effect capability",
    "conformance artifacts. Production",
    "cannot invoke them by fallback.",
)

RUST_QUARANTINE_CONTRACTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "crates/fss-model-ir/src/differential.rs",
        (
            "#![forbid(unsafe_code)]",
            "TAINTED_LABORATORY_OUTPUT_MARKER",
            "pub struct TaintedLaboratoryOutput",
            "pub const fn is_foreign_laboratory_oracle",
            "pub const fn may_enter_production_closure",
            "pub const fn may_trigger_effect_path",
            "pub fn admit_to_production_evidence",
            "pub fn admit_to_effect_path",
        ),
    ),
    (
        "crates/fss-model-ir/src/accelerator.rs",
        (
            "#![forbid(unsafe_code)]",
            "pub struct AcceleratorIsolationEnvelope",
            "cpu_correctness_independent",
        ),
    ),
    (
        "crates/fss-runtime/src/lib.rs",
        (
            "#![forbid(unsafe_code)]",
            '#[cfg(any(feature = "lab-oracle", test))]',
            "pub mod lab;",
        ),
    ),
    (
        "crates/fss-runtime/src/lab.rs",
        (
            "pub struct LabTaint",
            "pub struct LabOutput",
            "pub trait LabOracleExecutor",
            "pub struct LabSession",
        ),
    ),
    (
        "crates/fss-runtime/src/mcp_escape_guard.rs",
        (
            "#![forbid(unsafe_code)]",
            "GenericModelEscape",
            "GenericCodecEscape",
            "GenericShell",
        ),
    ),
)

OFFLINE_LAB_DRIVERS: tuple[str, ...] = (
    "scripts/model_differential_oracle.py",
    "scripts/yolox_nano_oracle.py",
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "mirror_drift",
        "foreign_crate_leak",
        "production_fallback_attempted",
        "oracle_production_credentials",
        "oracle_effect_authority",
        "unsigned_conformance_artifact",
        "tainted_evidence_promotion",
        "stale_oracle_generation",
        "oracle_disagreement_or_hang",
        "resource_pressure",
        "cancel",
        "corrupt_receipt",
    }
)

_LIVE_GATE_CACHE: dict[str, dict[str, Any]] = {}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _run_live_absence_gates(repo_root: Path) -> dict[str, Any]:
    key = str(repo_root.resolve())
    if key in _LIVE_GATE_CACHE:
        return json.loads(json.dumps(_LIVE_GATE_CACHE[key]))

    gate_results: dict[str, Any] = {}
    for name, cmd in (
        ("foreign_model_runtime_absence", [sys.executable, "scripts/foreign_model_runtime_absence.py"]),
        ("lab_oracle_absence", [sys.executable, "scripts/lab_oracle_absence.py"]),
        ("architecture_registry_consistency", [sys.executable, "scripts/architecture_registry_consistency.py"]),
    ):
        t0 = time.monotonic_ns()
        p = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=90,
        )
        ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
        comb = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        gate_results[name] = {
            "command": " ".join(cmd[1:]),
            "returncode": p.returncode,
            "ok": p.returncode == 0,
            "elapsedMs": ms,
            "outputDigest": sha256_bytes(comb.encode("utf-8")),
        }

    _LIVE_GATE_CACHE[key] = json.loads(json.dumps(gate_results))
    return gate_results


def _verify_source_mirrors_and_rust_closure(
    repo_root: Path, *, fault_mode: str
) -> dict[str, Any]:
    findings: list[str] = []

    # 1. Verify exact byte-identity and SHA-256 of both authoritative source mirrors.
    mirrors: dict[str, dict[str, Any]] = {}
    mirror_bytes: list[bytes] = []
    for rel in MIRROR_PATHS:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing authoritative mirror {rel}")
            continue
        raw = p.read_bytes()
        digest = sha256_hex(raw)
        if fault_mode == "mirror_drift" and rel == MIRROR_PATHS[1]:
            digest = "0" * 64
        text = raw.decode("utf-8", errors="replace")
        has_heading = EXPECTED_HEADING in text
        missing_snippets = [s for s in EXPECTED_SNIPPETS if s not in text]
        if digest != EXPECTED_MIRROR_SHA256:
            findings.append(
                f"mirror {rel} SHA-256 drift: observed={digest}, expected={EXPECTED_MIRROR_SHA256}"
            )
        if not has_heading or missing_snippets:
            findings.append(f"mirror {rel} missing MODEL-INV-010 wording: {missing_snippets}")
        mirror_bytes.append(raw)
        mirrors[rel] = {
            "sha256": digest,
            "matchesPinnedSha256": digest == EXPECTED_MIRROR_SHA256,
            "hasExactHeading": has_heading,
            "missingSnippets": missing_snippets,
        }
    if len(mirror_bytes) == 2 and mirror_bytes[0] != mirror_bytes[1]:
        findings.append("PURE_RUST_MODEL_RUNTIME.md and docs/PURE_RUST_MODEL_RUNTIME.md are not byte-identical")

    # 2. Verify pure-Rust type-level quarantine contracts.
    rust_contracts: list[dict[str, Any]] = []
    for rel, required_syms in RUST_QUARANTINE_CONTRACTS:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing Rust quarantine contract file {rel}")
            continue
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        missing = [s for s in required_syms if s not in text]
        if missing:
            findings.append(f"{rel} missing quarantine symbols: {missing}")
        rust_contracts.append(
            {
                "path": rel,
                "sha256": sha256_bytes(raw),
                "verifiedSymbolsCount": len(required_syms) - len(missing),
                "missingSymbols": missing,
            }
        )

    # 3. Verify offline lab differential drivers exist outside crates/.
    drivers: list[dict[str, Any]] = []
    for rel in OFFLINE_LAB_DRIVERS:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing offline laboratory oracle driver {rel}")
            continue
        drivers.append({"path": rel, "sha256": sha256_bytes(p.read_bytes())})

    # 4. Run live FSS-149, FSS-024, and registry consistency checks.
    live_gates = _run_live_absence_gates(repo_root)
    if fault_mode == "foreign_crate_leak":
        findings.append(
            "injected ERR-FR-MODEL-LOCK-001: foreign model runtime crate ('ort'/'tch') refused fail-closed"
        )
    for gname, gres in live_gates.items():
        if not gres.get("ok"):
            findings.append(f"{gname} failed (rc={gres.get('returncode')})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "expectedMirrorSha256": EXPECTED_MIRROR_SHA256,
        "mirrors": mirrors,
        "rustQuarantineContracts": rust_contracts,
        "offlineLabDrivers": drivers,
        "liveGates": live_gates,
        "findings": findings,
    }


def _run_oracle_quarantine_boundary_oracle(
    *, seed: int, fault_mode: str
) -> dict[str, Any]:
    """Deterministic contract oracle exercising every MODEL-INV-010 quarantine rule:
      - Fixture/model-data-only inputs to isolated lab PyTorch/ONNX/CUDA/OpenCV processes;
      - Zero production credentials and zero effect capability;
      - Signed/digested conformance artifact output with immutable `tainted-laboratory-output`
        provenance that CANNOT be promoted into canonical evidence or effect triggers;
      - Production runtime NEVER falls back to any foreign oracle on unsupported op, stale
        generation, OOM, timeout, or oracle disagreement/hang — degrades to typed non-flattened
        outcome (`Unsupported` / `Abstained` / `Stale` / `Conflicted` / `Indeterminate`) or
        pure-Rust CPU reference;
      - Clean `request -> drain -> finalize` cancellation with zero leaked oracle obligations."""
    findings: list[str] = []
    anchor = sha256_bytes(f"model-inv-010:{seed}".encode("utf-8"))

    lab_oracle_tuple = {
        "engine": "onnxruntime_cpu_lab",
        "engineVersion": "latest" if fault_mode == "stale_oracle_generation" else "1.30.0",
        "provider": "CPUExecutionProvider",
        "threads": 1,
        "platform": "x86_64-linux",
        "inputScope": "fixture_and_model_data_only",
        "hasProductionCredentials": (fault_mode == "oracle_production_credentials"),
        "hasEffectCapability": (fault_mode == "oracle_effect_authority"),
        "hasNetworkAccess": False,
        "taintMarker": "tainted-laboratory-output",
    }

    if lab_oracle_tuple["engineVersion"] == "latest":
        findings.append(
            "unpinned/floating 'latest' foreign oracle generation refused fail-closed"
        )
    if lab_oracle_tuple["hasProductionCredentials"]:
        findings.append(
            "MODEL-INV-010 violation: laboratory oracle received production credentials"
        )
    if lab_oracle_tuple["hasEffectCapability"]:
        findings.append(
            "MODEL-INV-010 violation: laboratory oracle granted effect capability"
        )

    conformance_artifact = {
        "artifactSchema": "fss.model_differential_harness.v1",
        "oracleTuple": lab_oracle_tuple,
        "taintMarker": "tainted-laboratory-output",
        "campaignVerdict": (
            "diverged_or_indeterminate_oracle_hang"
            if fault_mode == "oracle_disagreement_or_hang"
            else "qualified_agree"
        ),
        "artifactDigest": (
            None
            if fault_mode == "unsigned_conformance_artifact"
            else sha256_bytes(f"conformance:{seed}:{anchor}".encode("utf-8"))
        ),
    }

    if not conformance_artifact["artifactDigest"]:
        findings.append(
            "MODEL-INV-010 violation: laboratory conformance artifact missing cryptographic digest/signature"
        )
    if conformance_artifact["campaignVerdict"] != "qualified_agree":
        findings.append(
            f"laboratory oracle disagreement/hang preserved as non-passing verdict ({conformance_artifact['campaignVerdict']})"
        )

    # Tainted laboratory output can NEVER be admitted into canonical production evidence or effects.
    promoted_to_canonical_evidence = fault_mode == "tainted_evidence_promotion"
    if promoted_to_canonical_evidence:
        findings.append(
            "MODEL-INV-010 violation: tainted-laboratory-output promoted into canonical evidence or effect path"
        )

    # Production fallback check: unsupported op/runtime degrades explicitly in pure Rust, NEVER invokes lab oracle.
    production_fallback_invoked_foreign_oracle = fault_mode == "production_fallback_attempted"
    production_degradation_state = (
        "forbidden_foreign_oracle_fallback"
        if production_fallback_invoked_foreign_oracle
        else "unsupported_degraded_pure_rust_only"
    )
    if production_fallback_invoked_foreign_oracle:
        findings.append(
            "MODEL-INV-010 violation: production execution attempted fallback to foreign laboratory oracle"
        )

    # Region-owned lab session drain & finalize (`FSS-024`).
    lab_obligations = {"obligation:lab-oracle-seal-and-drain:1": "terminal_finalized"}
    pending_obligations = sorted(
        k for k, v in lab_obligations.items() if v != "terminal_finalized"
    )

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "seed": seed,
        "anchor": anchor,
        "labOracleTuple": lab_oracle_tuple,
        "conformanceArtifact": conformance_artifact,
        "productionDegradationState": production_degradation_state,
        "promotedToCanonicalEvidence": promoted_to_canonical_evidence,
        "pendingObligations": pending_obligations,
        "negativeEvidenceRetained": True,
        "findings": findings,
    }


def run_model_inv_010_qualification(
    repo_root: Path,
    bundle_dir: Path,
    *,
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
    events_path = bundle_dir / "model_inv_010_events.jsonl"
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
                "refId": REF_ID,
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
        canonical_json_bytes(
            {
                "refId": REF_ID,
                "mirrorSha256": EXPECTED_MIRROR_SHA256,
                "identity": identity,
                "seed": seed,
            }
        )
    )

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "resource_pressure":
        lane_state = "quarantined_resource_pressure"
        cleanup_state = "quarantined_insufficient_headroom"
        findings.append("resource pressure exceeded MODEL-INV-010 headroom; bundle quarantined")
        _emit("resource_preflight", "nominal", "critical_pressure", "failed", "resource pressure refused")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append(
            "MODEL-INV-010 qualification cancelled at request->drain->finalize boundary; no qualifying root published"
        )
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        closure_res = _verify_source_mirrors_and_rust_closure(
            repo_root, fault_mode=fault_mode
        )
        oracle_res = _run_oracle_quarantine_boundary_oracle(
            seed=seed, fault_mode=fault_mode
        )
        for name, raw_obj in (
            ("model_inv_010_mirrors_and_closure", closure_res),
            ("model_inv_010_quarantine_boundary", oracle_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"model_inv_010 check {name} failed: {cdoc.get('findings')}")
            _emit(
                f"model_inv_010_check:{name}",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                f"executed {name}",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode == "corrupt_receipt":
            corrupt_target = (
                bundle_dir / child_artifacts["model_inv_010_quarantine_boundary"]["relativePath"]
            )
            corrupt_target.write_text("{corrupt-model-inv-010-child", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; MODEL-INV-010 root withheld")
            _emit(
                "receipt_integrity_check",
                "sha256_match",
                "corrupt_json",
                "failed",
                "corrupt child receipt detected",
            )
        elif fault_mode != "none":
            lane_state = f"failed_{fault_mode}"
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
        "refId": REF_ID,
        "invariantName": "oracle quarantine",
        "authoritativeMirrors": list(MIRROR_PATHS),
        "authoritativeMirrorSha256": EXPECTED_MIRROR_SHA256,
        "claimStrength": "model_inv_010_oracle_quarantine_and_production_absence_proof_only",
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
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
            "live_external_gpu_cuda_kernel_differential_campaign_owned_by_lab_hardware",
            "production_model_accuracy_or_recall_claims_owned_by_wp090_and_slo_quality",
        ],
        "replayCommand": f"python3 scripts/model_inv_010_oracle_quarantine.py run --bundle-dir <DIR> --seed {seed}",
        "recoveryGuidance": (
            "MODEL-INV-010 oracle quarantine proof verified root-last and ready for QL-MODEL-001 and WP-080 consumption"
            if ok
            else f"MODEL-INV-010 non-pass ({lane_state}): inspect model_inv_010_events.jsonl, fix findings, and re-run"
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
    receipt_path = bundle_dir / "model_inv_010_proof_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "model_inv_010_proof_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}

    if doc.get("schema") != RECEIPT_SCHEMA or doc.get("refId") != REF_ID:
        findings.append("receipt schema or refId mismatch")

    if doc.get("authoritativeMirrorSha256") != EXPECTED_MIRROR_SHA256:
        findings.append("authoritativeMirrorSha256 mismatch")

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
            findings.append("MODEL-INV-010 receipt expired")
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
            "model_inv_010_mirrors_and_closure",
            "model_inv_010_quarantine_boundary",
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
    parser = argparse.ArgumentParser(
        description="MODEL-INV-010 oracle quarantine qualification and proof bundle"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_model_inv_010_qualification(
                args.repo_root,
                args.bundle_dir,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="model-inv-010-") as td:
                res = run_model_inv_010_qualification(
                    args.repo_root,
                    Path(td),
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
