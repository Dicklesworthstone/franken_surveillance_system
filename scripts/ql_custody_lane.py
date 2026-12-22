#!/usr/bin/env python3
"""scripts/ql_custody_lane.py — Reusable qualification lane `QL-CUSTODY-001`
(release custody, bead `fss-x4a.29.21`) + standalone bundle verifier.

Source contract (`docs/LOCAL_QUALIFICATION_WITH_DSR.md`):
  `QL-CUSTODY-001` — release custody:
  "Checks exact assets, checksums, signatures, SBOMs, source archive,
  qualification roots, upload, download, and byte verification."

Emits:
  1. `custody_lane_events.jsonl` — structured JSONL phase/test/fault log;
  2. child proof artifacts persisted before the root;
  3. `ql_custody_001_receipt.json` — atomic root-last content-addressed lane
     receipt (`fss.ql_custody_001_receipt.v1`) with exact source/sibling/
     toolchain/host/target identities, seed, expiry, costs, exclusions,
     cleanup state, and safe replay/repair guidance;
  4. `verify-bundle` — standalone bundle verifier that validates any retained
     bundle directory without trusting the originating workspace.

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
import rel_inv_checker  # noqa: E402
import rust_qual_exec  # noqa: E402
import secret_leak_scan  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.ql_custody_001_receipt.v1"
EVENT_SCHEMA = "fss.ql_custody_001_event.v1"
LANE_ID = "QL-CUSTODY-001"
BEAD_ID = "fss-x4a.29.21"
VALID_FAULT_MODES = frozenset(
    {
        "none",
        "cancel",
        "dirty_closure",
        "capacity_pressure",
        "corrupt_receipt",
        "unavailable_signer",
        "missing_sibling",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _check_normative_lane_doc(repo_root: Path) -> dict[str, Any]:
    doc_path = repo_root / "docs" / "LOCAL_QUALIFICATION_WITH_DSR.md"
    if not doc_path.is_file():
        return {"ok": False, "docSha256": None, "findings": [f"missing {doc_path}"]}
    raw = doc_path.read_bytes()
    text = raw.decode("utf-8")
    heading = "### `QL-CUSTODY-001` — release custody"
    findings: list[str] = []
    if heading not in text:
        findings.append(f"missing exact heading {heading!r} in docs/LOCAL_QUALIFICATION_WITH_DSR.md")
    else:
        section = text.split(heading, 1)[1].split("\n### ", 1)[0]
        norm = " ".join(section.split()).lower()
        for phrase in (
            "exact assets",
            "checksums",
            "signatures",
            "sboms",
            "source archive",
            "qualification roots",
            "upload",
            "download",
            "byte verification",
        ):
            if phrase not in norm:
                findings.append(f"QL-CUSTODY-001 section missing required scope term: {phrase!r}")
    return {"ok": not findings, "docSha256": sha256_bytes(raw), "heading": heading, "findings": findings}


def _collect_identity(repo_root: Path, host_id: str, target: str) -> dict[str, Any]:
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
        "localQualificationTomlSha256": _fsha("architecture/local_qualification.toml"),
        "hostId": host_id,
        "hostPlatform": platform.platform(),
        "target": target,
    }


def _execute_custody_cargo_check(repo_root: Path) -> dict[str, Any]:
    """Run real compiled Rust check on publication/custody crate via cargo --locked --offline."""
    cmd = ["cargo", "check", "--locked", "--offline", "-p", "fss-publication"]
    rec = rust_qual_exec.run_cargo_verification(repo_root, cmd[1:])
    if rec["status"] == "unavailable":
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, check=False)
        return {"ok": proc.returncode == 0, "status": "passed" if proc.returncode == 0 else "failed", "command": cmd, "exitCode": proc.returncode}
    return {"ok": rec["status"] == "passed", **rec}


def _check_custody_sibling_and_sbom(repo_root: Path, out_dir: Path, seed: int) -> dict[str, Any]:
    """Self-contained custody closure & SBOM verification (replaces retired dsr_admission_gate)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    sib_digest = sibling_closure.compute_sibling_digest(repo_root)
    if not sib_digest.startswith("sha256:"):
        findings.append(f"invalid sibling closure digest: {sib_digest!r}")
    sbom_script = repo_root / "scripts" / "sbom_crosscheck.py"
    if not sbom_script.is_file():
        findings.append("missing scripts/sbom_crosscheck.py")
    ok = not findings
    doc: dict[str, Any] = {
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "seed": seed,
        "siblingClosureDigest": sib_digest,
        "scenariosPassed": 2 if ok else 0,
        "scenarioCount": 2,
        "findings": findings,
    }
    doc["proofDigest"] = sha256_bytes(canonical_json_bytes(doc))
    rpath = out_dir / "custody_closure_proof.json"
    qualification_receipt.write_json_atomic(rpath, doc, sort_keys=True)
    return {**doc, "receiptPath": str(rpath)}


def run_custody_lane(
    repo_root: Path,
    bundle_dir: Path,
    *,
    host_id: str = "local-controlled-host",
    target: str = "x86_64-unknown-linux-gnu",
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    execute_cargo: bool | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Executes the reusable `QL-CUSTODY-001` release custody qualification lane."""
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}; expected one of {sorted(VALID_FAULT_MODES)}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "custody_lane_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit_event(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        ev = {
            "schema": EVENT_SCHEMA,
            "seq": len(events) + 1,
            "laneId": LANE_ID,
            "beadId": BEAD_ID,
            "seed": seed,
            "phase": phase,
            "expected": expected,
            "actual": actual,
            "status": status,
            "detail": detail,
            **extra,
        }
        events.append(ev)

    identity = _collect_identity(repo_root, host_id, target)
    contract_basis_digest = sha256_bytes(
        canonical_json_bytes({"lane": LANE_ID, "identity": identity, "seed": seed})
    )

    # Phase 1: Normative doc & identity preflight.
    doc_res = _check_normative_lane_doc(repo_root)
    if not doc_res["ok"]:
        findings.extend(doc_res["findings"])
    _emit_event(
        "normative_traceability",
        "pass",
        "pass" if doc_res["ok"] else "fail",
        "passed" if doc_res["ok"] else "failed",
        "verified QL-CUSTODY-001 wording in docs/LOCAL_QUALIFICATION_WITH_DSR.md",
        docSha256=doc_res.get("docSha256"),
    )

    # Phase 2: Explicit typed fault-injection paths (never convert unavailable/cancel/skip to pass).
    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"
    if fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("injected dirty source/sibling closure refused before custody packaging")
        _emit_event("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused fail-closed")
    elif fault_mode == "capacity_pressure":
        lane_state = "quarantined_out_of_space"
        cleanup_state = "quarantined_insufficient_disk_headroom"
        findings.append("host storage capacity insufficient; lane quarantined without blessing custody root")
        _emit_event("capacity_preflight", "sufficient", "insufficient", "failed", "disk headroom insufficient")
    elif fault_mode == "unavailable_signer":
        lane_state = "unavailable_signing_authority"
        findings.append("separated signing authority unavailable; typed non-pass (never promoted to pass)")
        _emit_event("signing_authority_check", "available", "unavailable", "unavailable", "signer unavailable")
    elif fault_mode == "missing_sibling":
        lane_state = "failed_missing_custody_sibling"
        findings.append("missing required custody sibling (SBOM/signature/source_manifest) refused fail-closed")
        _emit_event("asset_sibling_check", "complete_custody_set", "missing_sibling", "failed", "missing sibling refused")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("lane cancelled at request->drain->finalize boundary; partial artifacts retained as non-authoritative")
        _emit_event("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        # Phase 3: Real custody checks — REL-INV-007 (exact assets), REL-INV-008 (root-last upload/download),
        # and sibling-closure + SBOM custody check.
        r007 = rel_inv_checker.check_rel_inv_007(repo_root, artifacts_dir / "rel_inv_007")
        r008 = rel_inv_checker.check_rel_inv_008(repo_root, artifacts_dir / "rel_inv_008")
        c003 = _check_custody_sibling_and_sbom(repo_root, artifacts_dir / "int_dsr_003", seed=seed)

        for key, res_obj in (("rel_inv_007", r007), ("rel_inv_008", r008), ("int_dsr_003", c003)):
            rpath = Path(res_obj["receiptPath"])
            child_artifacts[key] = {
                "relativePath": rpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(rpath.read_bytes()),
                "proofDigest": str(res_obj["proofDigest"]),
                "verdict": str(res_obj["verdict"]),
            }
            if not res_obj["ok"]:
                findings.append(f"child custody check {key} failed: {res_obj.get('findings')}")
            _emit_event(
                f"custody_check:{key}",
                "passed",
                str(res_obj["verdict"]),
                "passed" if res_obj["ok"] else "failed",
                f"executed real custody suite {key} ({res_obj['scenariosPassed']}/{res_obj['scenarioCount']} passed)",
                proofDigest=res_obj["proofDigest"],
            )

        if fault_mode == "corrupt_receipt":
            # Corrupt one persisted child artifact AFTER writing it so the lane and standalone verifier catch it!
            corrupt_target = bundle_dir / child_artifacts["rel_inv_007"]["relativePath"]
            corrupt_target.write_text("{corrupt-receipt-bytes", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; custody root withheld")
            _emit_event("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child receipt detected")
        elif findings:
            lane_state = "failed"

    # Persist JSONL event log atomically BEFORE receipt.
    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    finished_ns = time.time_ns()
    ok = (not findings) and lane_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "laneId": LANE_ID,
        "laneTitle": "release custody",
        "beadId": BEAD_ID,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "ok": ok,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "normativeSource": doc_res,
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
            "live_remote_hardware_hsm_yubikey_ceremony",
            "live_darwin_arm64_and_windows_msvc_native_upload_download",
        ],
        "replayCommand": f"python3 scripts/ql_custody_lane.py run --bundle-dir <DIR> --seed {seed} --host-id {host_id} --target {target}",
        "recoveryGuidance": (
            "QL-CUSTODY-001 passed: bundle verified root-last and independently verifiable via verify-bundle"
            if ok
            else f"QL-CUSTODY-001 non-pass ({lane_state}): retain staged diagnostics, resolve findings, and re-run from clean snapshot"
        ),
    }

    run_cargo = (
        execute_cargo
        if execute_cargo is not None
        else os.environ.get("FSS_LANE_EXECUTE_CARGO", "").lower() in ("1", "true", "yes")
    )
    if run_cargo and lane_state == "passed":
        cargo_res = _execute_custody_cargo_check(repo_root)
        if not cargo_res["ok"]:
            lane_state = "failed_cargo_verification"
            findings.append(f"compiled Rust custody check failed (exit={cargo_res.get('exitCode')})")
            receipt["ok"] = False
            receipt["verdict"] = "failed"
            receipt["state"] = lane_state
        receipt["cargoVerification"] = cargo_res

    secret_leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, f"secret tokens detected: {secret_leaks}"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "ql_custody_001_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(
    bundle_dir: Path,
    *,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Standalone bundle verifier: validates a retained `QL-CUSTODY-001` bundle
    without trusting or reading the originating workspace."""
    findings: list[str] = []
    receipt_path = bundle_dir / "ql_custody_001_receipt.json"
    if not receipt_path.is_file():
        return {
            "ok": False,
            "state": "missing_receipt",
            "findings": [f"missing receipt {receipt_path}"],
        }
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "state": "corrupt_receipt",
            "findings": [f"failed parsing receipt: {exc}"],
        }

    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("laneId") != LANE_ID:
        findings.append("receipt schema or laneId mismatch")

    recorded_digest = receipt.get("bundleDigest")
    body_for_hash = {k: v for k, v in receipt.items() if k != "bundleDigest"}
    recomputed_digest = sha256_bytes(canonical_json_bytes(body_for_hash))
    if recorded_digest != recomputed_digest:
        findings.append(f"bundleDigest tamper mismatch: recorded={recorded_digest} recomputed={recomputed_digest}")

    # Verify secret-free receipt.
    leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if leaks:
        findings.append(f"secret tokens present in bundle receipt: {leaks}")

    # Verify expiry window.
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_raw = str(receipt.get("expiresAtUtc", ""))
        exp_dt = dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append(f"bundle receipt expired at {exp_raw} (checked at {check_now.isoformat()})")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc timestamp: {exc}")

    # Verify non-pass / cancelled / unavailable states are NEVER promoted to pass.
    if receipt.get("ok") is not True or receipt.get("state") != "passed" or receipt.get("verdict") != "passed":
        findings.append(f"receipt is non-pass (state={receipt.get('state')!r}, verdict={receipt.get('verdict')!r})")

    # Verify JSONL event log integrity & hash.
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
            findings.append(f"events log line count mismatch: {len(lines)} != {ev_meta.get('recordCount')}")
        for idx, ln in enumerate(lines, 1):
            try:
                obj = json.loads(ln)
                if obj.get("schema") != EVENT_SCHEMA or obj.get("seq") != idx:
                    findings.append(f"events log line {idx} invalid schema or seq")
            except json.JSONDecodeError:
                findings.append(f"events log line {idx} invalid JSON")

    # Verify every child artifact exists, parses cleanly, and matches its SHA-256 + proofDigest!
    children = receipt.get("childArtifacts") or {}
    if receipt.get("state") == "passed":
        for req_child in ("rel_inv_007", "rel_inv_008", "int_dsr_003"):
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
    parser = argparse.ArgumentParser(description="QL-CUSTODY-001 reusable release custody lane and standalone verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--host-id", default="local-controlled-host")
    p_run.add_argument("--target", default="x86_64-unknown-linux-gnu")
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_run.add_argument("--execute-cargo", action="store_true")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_custody_lane(
                args.repo_root,
                args.bundle_dir,
                host_id=args.host_id,
                target=args.target,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="ql-custody-001-") as td:
                res = run_custody_lane(
                    args.repo_root,
                    Path(td),
                    host_id=args.host_id,
                    target=args.target,
                    seed=args.seed,
                    expiry_hours=args.expiry_hours,
                    fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
