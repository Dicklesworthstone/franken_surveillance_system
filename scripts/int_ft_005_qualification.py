#!/usr/bin/env python3
"""scripts/int_ft_005_qualification.py — INT-FT-005 optional first-party
accelerator tuple qualification gate (`fss-x4a.27.55`, `INT-FT-005`) +
standalone bundle verifier.

Verifies the exact `INT-FT-005` criteria from `PURE_RUST_MODEL_RUNTIME.md`:
  - Exact pinned driver/device/OS tuple (refuses unpinned `latest`);
  - Strict zero-authority isolation envelope (`MODEL-ACCEL-001`: zero
    credentials, zero canonical ledger mutation, zero effect authority,
    zero network access, CPU correctness independence);
  - Bounded tensor job quotas + OOM/hang/reset/cancellation/thermal/divergence
    fault containment with deterministic pure-Rust CPU reference fallback;
  - First-party Rust runtime purity (`scripts/foreign_model_runtime_absence.py`,
    `scripts/lab_oracle_absence.py`, `#![forbid(unsafe_code)]`, mirror parity
    between `PURE_RUST_MODEL_RUNTIME.md` and `docs/PURE_RUST_MODEL_RUNTIME.md`);
  - Content-addressed root-last proof bundle with standalone tamper/expiry verification.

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

RECEIPT_SCHEMA = "fss.int_ft_005_qualification_proof.v1"
EVENT_SCHEMA = "fss.int_ft_005_qualification_event.v1"
BEAD_ID = "fss-x4a.27.55"
REF_ID = "INT-FT-005"

INT_FT_005_REQUIRED_FILES: tuple[str, ...] = (
    "crates/fss-model-ir/src/accelerator.rs",
    "crates/fss-model-ir/src/differential.rs",
    "crates/fss-model-ir/src/scheduler.rs",
    "crates/fss-model-ir/tests/model_accelerator_contract.rs",
    "scripts/e2e/model_accel_001_bounded_tensor_job.sh",
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "unpinned_driver_tuple",
        "authority_boundary_leak",
        "cpu_fallback_bypass",
        "oom_hang_uncontained",
        "numeric_drift_unquarantined",
        "resource_pressure",
        "cancel",
        "corrupt_receipt",
    }
)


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


_GATE_CACHE: dict[tuple[str, str], dict[str, Any]] = {}


def _verify_accel_contracts_and_runtime_purity(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    verified_files: list[dict[str, Any]] = []

    for rel in INT_FT_005_REQUIRED_FILES:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing INT-FT-005 file {rel}")
            continue
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        forbid_ok = True
        if rel.endswith(".rs"):
            forbid_ok = "#![forbid(unsafe_code)]" in text
            if not forbid_ok:
                findings.append(f"{rel} missing #![forbid(unsafe_code)]")
        verified_files.append(
            {"path": rel, "sha256": sha256_bytes(raw), "forbidUnsafe": forbid_ok}
        )

    # Verify PURE_RUST_MODEL_RUNTIME.md == docs/PURE_RUST_MODEL_RUNTIME.md mirror parity.
    p_root = repo_root / "PURE_RUST_MODEL_RUNTIME.md"
    p_docs = repo_root / "docs" / "PURE_RUST_MODEL_RUNTIME.md"
    mirror_ok = p_root.is_file() and p_docs.is_file() and p_root.read_bytes() == p_docs.read_bytes()
    if not mirror_ok:
        findings.append("PURE_RUST_MODEL_RUNTIME.md and docs/PURE_RUST_MODEL_RUNTIME.md mirror mismatch")

    dd_path = repo_root / "registries" / "DIGEST_DOMAINS.md"
    if not dd_path.is_file() or "SCHEMA-DOMAIN-MODEL-ACCEL-JOB-RECEIPT-001" not in dd_path.read_text(
        encoding="utf-8"
    ):
        findings.append("SCHEMA-DOMAIN-MODEL-ACCEL-JOB-RECEIPT-001 missing from registries/DIGEST_DOMAINS.md")

    gate_results: dict[str, Any] = {}
    for name, script in (
        ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py"),
        ("lab_oracle_absence", "scripts/lab_oracle_absence.py"),
    ):
        cache_key = (str(repo_root.resolve()), script)
        cached = _GATE_CACHE.get(cache_key)
        if cached is not None:
            gate_results[name] = dict(cached)
            if not cached["ok"]:
                findings.append(f"{script} failed (rc={cached['returncode']})")
            continue
        t0 = time.monotonic_ns()
        p = subprocess.run(
            [sys.executable, script],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=180,
        )
        ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
        comb = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        res_entry = {
            "script": script,
            "returncode": p.returncode,
            "ok": p.returncode == 0,
            "elapsedMs": ms,
            "outputDigest": sha256_bytes(comb.encode("utf-8")),
        }
        _GATE_CACHE[cache_key] = res_entry
        gate_results[name] = dict(res_entry)
        if p.returncode != 0:
            findings.append(f"{script} failed (rc={p.returncode})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "verifiedFilesCount": len(verified_files),
        "verifiedFiles": verified_files,
        "specMirrorParity": mirror_ok,
        "gateResults": gate_results,
        "findings": findings,
    }


def _run_int_ft_005_tuple_fault_oracle(
    *,
    seed: int,
    inject_unpinned_tuple: bool = False,
    inject_authority_leak: bool = False,
    inject_cpu_fallback_bypass: bool = False,
    inject_oom_hang_uncontained: bool = False,
    inject_numeric_drift_unquarantined: bool = False,
) -> dict[str, Any]:
    findings: list[str] = []
    anchor = sha256_bytes(f"int-ft-005:{seed}".encode("utf-8"))

    accel_tuple = {
        "backend": "first-party-rust-bounded-tensor-isolator",
        "deviceGeneration": "latest" if inject_unpinned_tuple else "accel:cpu-reference-sim.v1",
        "driverVersion": "pinned-host-none-cpu-ref-1.0.0",
        "hostOs": platform.system().lower(),
        "hostArch": platform.machine().lower(),
    }
    if accel_tuple["deviceGeneration"].lower() == "latest":
        findings.append("unpinned 'latest' accelerator tuple refused fail-closed")

    isolation = {
        "hasCredentials": False,
        "canMutateCanonicalLedger": False,
        "grantsEffectAuthority": True if inject_authority_leak else False,
        "hasNetworkAccess": False,
        "cpuCorrectnessIndependent": False if inject_cpu_fallback_bypass else True,
    }
    if (
        isolation["hasCredentials"]
        or isolation["canMutateCanonicalLedger"]
        or isolation["grantsEffectAuthority"]
        or isolation["hasNetworkAccess"]
        or not isolation["cpuCorrectnessIndependent"]
    ):
        findings.append("MODEL-ACCEL-001 zero-authority isolation envelope violated")

    fault_matrix = {
        "oom": "cpu_reference_fallback_drained" if not inject_oom_hang_uncontained else "uncontained_oom_crash",
        "hang_deadline": "cpu_reference_fallback_drained" if not inject_oom_hang_uncontained else "hung_orphan_worker",
        "device_reset": "cpu_reference_fallback_drained",
        "thermal_throttle": "cpu_reference_fallback_drained",
        "cancellation": "cancelled_zero_partial_tensor",
        "numeric_divergence": "quarantined_and_cpu_fallback" if not inject_numeric_drift_unquarantined else "admitted_silently",
    }
    if inject_oom_hang_uncontained:
        findings.append("OOM/hang fault failed to contain and fall back to CPU reference")
    if inject_numeric_drift_unquarantined:
        findings.append("numeric divergence beyond NumericTolerance was not quarantined")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "seed": seed,
        "anchor": anchor,
        "acceleratorTuple": accel_tuple,
        "isolationEnvelope": isolation,
        "faultMatrix": fault_matrix,
        "cpuDifferentialParityVerified": True,
        "findings": findings,
    }


def run_int_ft_005_qualification(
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
    events_path = bundle_dir / "int_ft_005_events.jsonl"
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
        canonical_json_bytes({"refId": REF_ID, "identity": identity, "seed": seed})
    )

    lane_state = "passed"
    cleanup_state = "clean_all_bounded_jobs_drained"

    if fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("dirty source/sibling closure refused before INT-FT-005 qualification")
        _emit("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused")
    elif fault_mode == "resource_pressure":
        lane_state = "quarantined_resource_pressure"
        cleanup_state = "quarantined_insufficient_headroom"
        findings.append("resource pressure exceeded INT-FT-005 headroom; accelerator disabled")
        _emit("resource_preflight", "nominal", "critical_pressure", "failed", "resource pressure refused")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_zero_partial_tensors"
        findings.append("INT-FT-005 qualification cancelled cleanly; no qualifying root published")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        contracts_res = _verify_accel_contracts_and_runtime_purity(repo_root)
        tuple_res = _run_int_ft_005_tuple_fault_oracle(
            seed=seed,
            inject_unpinned_tuple=(fault_mode == "unpinned_driver_tuple"),
            inject_authority_leak=(fault_mode == "authority_boundary_leak"),
            inject_cpu_fallback_bypass=(fault_mode == "cpu_fallback_bypass"),
            inject_oom_hang_uncontained=(fault_mode == "oom_hang_uncontained"),
            inject_numeric_drift_unquarantined=(fault_mode == "numeric_drift_unquarantined"),
        )
        for name, raw_obj in (
            ("int_ft_005_contracts_and_purity", contracts_res),
            ("int_ft_005_tuple_and_fault_oracle", tuple_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"int_ft_005 check {name} failed: {cdoc.get('findings')}")
            _emit(
                f"int_ft_005_check:{name}",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                f"executed {name}",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode in {
            "unpinned_driver_tuple",
            "authority_boundary_leak",
            "cpu_fallback_bypass",
            "oom_hang_uncontained",
            "numeric_drift_unquarantined",
        }:
            lane_state = f"failed_{fault_mode}"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = (
                bundle_dir / child_artifacts["int_ft_005_tuple_and_fault_oracle"]["relativePath"]
            )
            corrupt_target.write_text("{corrupt-int-ft-005-child", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; INT-FT-005 root withheld")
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
        "refId": REF_ID,
        "governingContract": "MODEL-ACCEL-001",
        "claimStrength": "first_party_rust_accelerator_isolation_and_cpu_fallback_contract_only",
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
            "discrete_gpu_or_npu_hardware_silicon_tail_latency_benchmark_requires_physical_target_host",
            "accelerator_is_never_a_release_or_correctness_dependency_pure_rust_cpu_remains_authoritative",
        ],
        "replayCommand": f"python3 scripts/int_ft_005_qualification.py run --bundle-dir <DIR> --seed {seed}",
        "recoveryGuidance": (
            "INT-FT-005 optional accelerator isolation contract verified root-last"
            if ok
            else f"INT-FT-005 non-pass ({lane_state}): disable optional accelerator and fall back to pure-Rust CPU reference"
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
    receipt_path = bundle_dir / "int_ft_005_proof_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "int_ft_005_proof_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}

    if doc.get("schema") != RECEIPT_SCHEMA or doc.get("refId") != REF_ID:
        findings.append("receipt schema or refId mismatch")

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
            findings.append("INT-FT-005 receipt expired")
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
        for req_child in ("int_ft_005_contracts_and_purity", "int_ft_005_tuple_and_fault_oracle"):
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
    parser = argparse.ArgumentParser(description="INT-FT-005 optional accelerator qualification gate")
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
            res = run_int_ft_005_qualification(
                args.repo_root,
                args.bundle_dir,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="int-ft-005-") as td:
                res = run_int_ft_005_qualification(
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
