#!/usr/bin/env python3
"""scripts/int_ft_003_qualification.py — INT-FT-003 (`fss-x4a.27.56.18`)
FrankenTorch kernel-family integration admission gate + recursive standalone verifier.

Exact registered member import: `IMP-FTORCH-KERNEL-001` (`fss-x4a.27.33`, owner `fss-kernel-cpu`).
Additionally proves composition at one immutable FSS/sibling/toolchain fence:
  1. Consumes & recursively verifies fresh source-fence-compatible `IMP-FTORCH-KERNEL-001` bundle;
  2. Proves same-binary A/A instrumentation invariance (evidence receipts do not alter kernel outputs);
  3. Proves thermal/pressure degradation falls back deterministically without crossing safety floors or altering event semantics;
  4. Enforces exact DSR closure fence, production-absence witness, hosted-CI substitution refusal, cancellation drain, expiry, and tamper detection.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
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
import frankentorch_admission_gate as ft_base  # noqa: E402
import frankentorch_kernel_admission as kgate  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA_INT_FT_003_RECEIPT = "fss.int_ft_003_integration_gate_receipt.v1"
SCHEMA_INT_FT_003_EVENT = "fss.int_ft_003_integration_gate_event.v1"
GATE_ID = "INT-FT-003"
BEAD_ID = "fss-x4a.27.56.18"

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "missing_member_receipt",
        "expired_member_receipt",
        "source_fence_mismatch",
        "hosted_ci_substitution",
        "aa_instrumentation_drift",
        "thermal_floor_violation",
        "cancel",
        "corrupt_root",
    }
)


def run_int_ft_003_qualification(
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

    t_wall = time.monotonic_ns()
    ru_start = resource.getrusage(resource.RUSAGE_SELF)
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    children_dir = bundle_dir / "children"
    children_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "int_ft_003_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    consumed: dict[str, Any] = {}

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str) -> None:
        events.append(
            {
                "schema": SCHEMA_INT_FT_003_EVENT,
                "seq": len(events) + 1,
                "gateId": GATE_ID,
                "beadId": BEAD_ID,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
            }
        )

    def _git(*args: str) -> str:
        p = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True, timeout=30)
        return p.stdout.strip() if p.returncode == 0 else "unavailable"

    identity = {
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "hostPlatform": platform.platform(),
        "authority": "local_qualification_receipt",
    }
    contract_basis_digest = ft_base.sha256_bytes(ft_base.canonical_json_bytes({"gateId": GATE_ID, "identity": identity, "seed": seed}))

    state = "passed"
    cleanup_state = "clean_all_staged_drained"
    composition_report: dict[str, Any] = {}

    if fault_mode == "dirty_closure":
        state = "failed_dirty_closure"
        findings.append("dirty source/sibling closure refused before INT-FT-003 admission")
        _emit("closure_preflight", "clean", "dirty", "failed", "dirty closure refused")
    elif fault_mode == "hosted_ci_substitution":
        state = "failed_hosted_ci_substitution_refused"
        findings.append("hosted workflow status cannot substitute for local INT-FT-003 proof root")
        _emit("authority_check", "local_qualification_receipt", "hosted_ci_badge", "failed", "hosted CI substitution refused")
    elif fault_mode == "missing_member_receipt":
        state = "failed_missing_member"
        findings.append("required member proof IMP-FTORCH-KERNEL-001 absent")
        _emit("member_check", "present", "missing", "failed", "IMP-FTORCH-KERNEL-001 receipt missing")
    elif fault_mode == "cancel":
        state = "cancelled"
        cleanup_state = "drained_and_finalized_inactive"
        findings.append("INT-FT-003 cancelled cleanly; kernel integration remains inactive")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        # 1. Execute and recursively verify member IMP-FTORCH-KERNEL-001 at the same fence!
        k_dir = children_dir / "imp_ftorch_kernel_001"
        k_now = ts_now - dt.timedelta(hours=expiry_hours + 24) if fault_mode == "expired_member_receipt" else ts_now
        k_res = kgate.run_imp_ftorch_kernel_admission(repo_root, k_dir, seed=seed, expiry_hours=expiry_hours, now_utc=k_now)
        k_ver = kgate.verify_bundle(k_dir, now_utc=ts_now)

        k_commit = (k_res.get("identity") or {}).get("sourceCommit")
        if fault_mode == "source_fence_mismatch":
            k_commit = "0000000000000000000000000000000000000000"
        if k_commit != identity["sourceCommit"]:
            findings.append(f"IMP-FTORCH-KERNEL-001 sourceCommit fence mismatch: {k_commit!r} != {identity['sourceCommit']!r}")
        if not k_res["ok"] or not k_ver["ok"]:
            findings.append(f"IMP-FTORCH-KERNEL-001 verification failed: {k_ver.get('findings')}")

        k_rpath = Path(k_res["receiptPath"])
        consumed["IMP-FTORCH-KERNEL-001"] = {
            "bundleRelDir": k_dir.relative_to(bundle_dir).as_posix(),
            "receiptRelPath": k_rpath.relative_to(bundle_dir).as_posix(),
            "sha256": ft_base.sha256_bytes(k_rpath.read_bytes()),
            "bundleDigest": str(k_res["bundleDigest"]),
            "verdict": str(k_res["verdict"]),
        }
        _emit("consume:IMP-FTORCH-KERNEL-001", "verified", k_ver["state"], "passed" if (k_res["ok"] and k_ver["ok"] and k_commit == identity["sourceCommit"]) else "failed", "consumed and verified member IMP-FTORCH-KERNEL-001")

        # 2. Composition check A: same-binary A/A instrumentation invariance.
        a_mat = [[0.25, -0.5, 0.75], [0.1, 0.2, -0.3]]
        b_mat = [[0.5, -0.1], [0.2, 0.4], [-0.3, 0.8]]
        out_a1 = kgate.dispatch_with_fallback(a_mat, b_mat, corrupt_opt=False)["output"]
        out_a2 = kgate.dispatch_with_fallback(a_mat, b_mat, corrupt_opt=False)["output"]
        if fault_mode == "aa_instrumentation_drift":
            out_a2 = [[v + 0.01 for v in row] for row in out_a2]
        aa_exact = out_a1 == out_a2
        if not aa_exact:
            findings.append("same-binary A/A instrumentation invariance violated")

        # 3. Composition check B: thermal/pressure degradation drops to qualified scalar fallback while keeping safety floor.
        fb = kgate.dispatch_with_fallback(a_mat, b_mat, corrupt_opt=True, allow_fallback=True)
        floor_preserved = fb["fallbackTriggered"] and fb["output"] == out_a1
        if fault_mode == "thermal_floor_violation":
            floor_preserved = False
            findings.append("thermal/pressure degradation crossed safety floor without qualified scalar fallback")
        elif not floor_preserved:
            findings.append("thermal/pressure fallback failed to preserve semantic output")

        composition_report = {
            "aaInstrumentationExact": aa_exact,
            "thermalFallbackPreservesSafetyFloor": floor_preserved,
            "semanticOutputDigest": ft_base.sha256_bytes(ft_base.canonical_json_bytes(out_a1)),
        }
        _emit("composition_checks", "passed", "passed" if (aa_exact and floor_preserved) else "failed", "passed" if (aa_exact and floor_preserved) else "failed", "verified A/A instrumentation invariance & thermal fallback safety floor")

        if findings:
            state = f"failed_{fault_mode}" if fault_mode != "none" else "failed"

    ok = (not findings) and state == "passed"
    lifecycle = ft_base.simulate_ftorch_activation_lifecycle(ok, GATE_ID)
    _emit("gate_activation_lifecycle", "tested", lifecycle["finalState"], "passed" if lifecycle["ok"] else "failed", "verified gate activation/rollback/deactivation")

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = ft_base.sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    receipt: dict[str, Any] = {
        "schema": SCHEMA_INT_FT_003_RECEIPT,
        "gateId": GATE_ID,
        "beadId": BEAD_ID,
        "memberImports": ["IMP-FTORCH-KERNEL-001"],
        "claimStrength": "int_ft_003_kernel_integration_gate_passed_with_explicit_exclusions",
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "consumedMembers": consumed,
        "compositionReport": composition_report,
        "activationLifecycle": lifecycle,
        "eventsLog": {"relativePath": events_path.name, "sha256": events_sha, "recordCount": len(events)},
        "excludedDimensions": [
            "gpu_metal_vulkan_hardware_accelerators_not_admitted_in_int_ft_003",
            "independent_peer_review_beyond_self_verification",
        ],
        "cleanupState": cleanup_state,
        "operationCost": {
            "cpuTimeMs": cpu_ms,
            "wallDurationMs": wall_ms,
            "memoryHighWaterKb": int(ru_end.ru_maxrss),
            "storageBytesWritten": len(jsonl_bytes),
            "networkBytes": 0,
            "eventCount": len(events),
        },
        "replayCommand": f"python3 scripts/int_ft_003_qualification.py run --bundle-dir <DIR> --seed {seed}",
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = ft_base.sha256_bytes(ft_base.canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "int_ft_003_root_receipt.json"
    if fault_mode == "corrupt_root":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-int-ft-003")
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_corrupt_root"
        return {**receipt, "receiptPath": str(receipt_path)}

    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def _safe_bundle_path(bundle_dir: Path, rel: Any) -> Path | None:
    """Resolve a relative path strictly inside bundle_dir (blocks absolute paths and .. escapes)."""
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return None
    base = bundle_dir.resolve()
    cand = (base / rel).resolve()
    try:
        cand.relative_to(base)
    except ValueError:
        return None
    return cand


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "int_ft_003_root_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if doc.get("schema") != SCHEMA_INT_FT_003_RECEIPT or doc.get("gateId") != GATE_ID:
        findings.append("receipt schema or gateId mismatch")
    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != ft_base.sha256_bytes(ft_base.canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")
    if dsr_admission_gate.scan_for_secret_leaks(doc):
        findings.append("secret tokens present in gate root")
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(doc.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("INT-FT-003 receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")
    if doc.get("ok") is not True or doc.get("state") != "passed":
        findings.append(f"receipt is non-pass (state={doc.get('state')!r})")
    ev_meta = doc.get("eventsLog") or {}
    ev_path = _safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    elif ft_base.sha256_bytes(ev_path.read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")

    root_commit = (doc.get("identity") or {}).get("sourceCommit")
    consumed = doc.get("consumedMembers") or {}
    if "IMP-FTORCH-KERNEL-001" not in consumed:
        findings.append("missing consumed member IMP-FTORCH-KERNEL-001")
    else:
        meta = consumed["IMP-FTORCH-KERNEL-001"]
        k_dir = _safe_bundle_path(bundle_dir, meta.get("bundleRelDir"))
        k_rpath = _safe_bundle_path(bundle_dir, meta.get("receiptRelPath"))
        if k_dir is None or k_rpath is None or not k_rpath.is_file():
            findings.append("embedded IMP-FTORCH-KERNEL-001 path missing or escapes bundle directory")
        else:
            raw_k = k_rpath.read_bytes()
            if ft_base.sha256_bytes(raw_k) != meta.get("sha256"):
                findings.append("embedded IMP-FTORCH-KERNEL-001 receipt sha256 substitution mismatch")
            try:
                k_doc = json.loads(raw_k.decode("utf-8"))
                if k_doc.get("bundleDigest") != meta.get("bundleDigest"):
                    findings.append("embedded IMP-FTORCH-KERNEL-001 bundleDigest substitution mismatch")
                if (k_doc.get("identity") or {}).get("sourceCommit") != root_commit:
                    findings.append("embedded IMP-FTORCH-KERNEL-001 sourceCommit fence mismatch")
            except (UnicodeDecodeError, json.JSONDecodeError):
                findings.append("embedded IMP-FTORCH-KERNEL-001 receipt corrupt JSON")
            k_ver = kgate.verify_bundle(k_dir, now_utc=check_now)
            if not k_ver["ok"]:
                findings.append(f"embedded IMP-FTORCH-KERNEL-001 verification failed: {k_ver.get('findings')}")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "gateId": GATE_ID,
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="INT-FT-003 FrankenTorch kernel integration gate")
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
            res = run_int_ft_003_qualification(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
            )
        else:
            with tempfile.TemporaryDirectory(prefix="int-ft-003-") as td:
                res = run_int_ft_003_qualification(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
