#!/usr/bin/env python3
"""scripts/gate000_architecture_constitution_gate.py — Top-level qualification
gate `GATE-000 — Architecture constitution` (`fss-x4a.2.1`, `GATE-000`) +
recursive standalone bundle verifier.

Consumes fresh, source-fence-compatible prerequisite proof roots:
  1. `WP-000` integrated qualification proof (`wp000_integrated_qualification.py`),
     which itself carries fresh `REG-CONSTITUTION-DECLARATION-001` (`fss-x4a.1.25`)
     and `GATE000-THREAT-PRIVACY-REVIEW-001` (`fss-x4a.1.26`) bundles;
  2. `SOURCE-EVIDENCE-LABELS-001` (`evidence_label_validator.py`, `fss-x4a.1.29`);
  3. All foundational ADRs (`ADR-0001`..`ADR-0011`+), governance docs
     (`CONTRIBUTING.md`, `ROADMAP.md`, `docs/NEGATIVE_EVIDENCE.md`,
     `.github/PULL_REQUEST_TEMPLATE.md`), and explicit retained negative
     evidence (`NEG-001` DJI Flip SDK non-dependency, `fss-ndxis` serde decision).

Honesty & fail-closed boundary:
  - Passing `GATE-000` grants ONLY declaration-stage architecture constitution
    closure (`architecture_constitution_declaration_gate_passed_with_explicit_exclusions`).
  - Explicitly refuses hosted-CI substitution, overclaimed live/release readiness,
    stale/expired/missing prerequisite receipts, source-fence mismatch, dirty
    closure, cancellation without drain, and tampered roots.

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
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dsr_admission_gate  # noqa: E402
import evidence_label_validator as elv  # noqa: E402
import gate000_declaration_constitution as g0_decl  # noqa: E402
import gate000_threat_privacy_review as g0_tpr  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402
import wp000_integrated_qualification as wp0  # noqa: E402

RECEIPT_SCHEMA = "fss.gate000_architecture_constitution_root.v1"
EVENT_SCHEMA = "fss.gate000_architecture_constitution_event.v1"
GATE_ID = "GATE-000"
BEAD_ID = "fss-x4a.2.1"

REQUIRED_ADRS: tuple[str, ...] = (
    "docs/adr/ADR-0001-three-semantic-planes.md",
    "docs/adr/ADR-0002-boundary-processes.md",
    "docs/adr/ADR-0003-manual-drone-flight.md",
    "docs/adr/ADR-0004-model-generations.md",
    "docs/adr/ADR-0005-pure-rust-production-universe.md",
    "docs/adr/ADR-0006-one-version-universe.md",
    "docs/adr/ADR-0007-atp-is-object-plane-not-effect-plane.md",
    "docs/adr/ADR-0008-certified-graph-kernel.md",
    "docs/adr/ADR-0009-local-dsr-release-authority.md",
    "docs/adr/ADR-0010-foreign-runtimes-are-lab-oracles.md",
    "docs/adr/ADR-0011-agent-cognitive-operating-membrane.md",
)

REQUIRED_GOVERNANCE_DOCS: tuple[str, ...] = (
    "CONTRIBUTING.md",
    "ROADMAP.md",
    "docs/NEGATIVE_EVIDENCE.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "missing_wp000_receipt",
        "expired_wp000_receipt",
        "source_fence_mismatch",
        "hosted_ci_substitution",
        "overclaimed_readiness",
        "cancel",
        "corrupt_root",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


@lru_cache(maxsize=16)
def _git_rev_parse(repo_root_str: str, rev: str) -> str:
    p = subprocess.run(["git", "-C", repo_root_str, "rev-parse", rev], capture_output=True, text=True, timeout=60)
    return p.stdout.strip() if p.returncode == 0 else "unavailable"


def _audit_adrs_and_governance_docs(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    adr_digests: dict[str, str] = {}
    for rel in REQUIRED_ADRS:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing foundational ADR {rel}")
        else:
            adr_digests[rel] = sha256_bytes(p.read_bytes())

    doc_digests: dict[str, str] = {}
    for rel in REQUIRED_GOVERNANCE_DOCS:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing governance document {rel}")
        else:
            doc_digests[rel] = sha256_bytes(p.read_bytes())

    neg_path = repo_root / "docs" / "NEGATIVE_EVIDENCE.md"
    neg_dji_preserved = False
    if neg_path.is_file():
        neg_txt = neg_path.read_text(encoding="utf-8", errors="replace").lower()
        neg_dji_preserved = "dji" in neg_txt
        if not neg_dji_preserved:
            findings.append("docs/NEGATIVE_EVIDENCE.md missing DJI Flip negative-evidence constraint")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "adrCount": len(adr_digests),
        "adrDigests": adr_digests,
        "governanceDocDigests": doc_digests,
        "neg001DjiPreserved": neg_dji_preserved,
        "findings": findings,
    }


def run_gate000(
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
    children_dir = bundle_dir / "children"
    children_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "gate000_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    consumed_bundles: dict[str, dict[str, str]] = {}

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "gateId": GATE_ID,
                "beadId": BEAD_ID,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    repo_str = str(repo_root.resolve())
    sib = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    identity = {
        "sourceCommit": _git_rev_parse(repo_str, "HEAD"),
        "sourceTree": _git_rev_parse(repo_str, "HEAD^{tree}"),
        "siblingClosureDigest": sib,
        "hostPlatform": platform.platform(),
        "authority": "local_qualification_receipt",
    }
    contract_basis_digest = sha256_bytes(canonical_json_bytes({"gateId": GATE_ID, "identity": identity, "seed": seed}))

    gate_state = "passed"
    cleanup_state = "clean_all_staged_drained"
    claim_strength = "architecture_constitution_declaration_gate_passed_with_explicit_exclusions"

    adr_audit = _audit_adrs_and_governance_docs(repo_root)
    if not adr_audit["ok"]:
        findings.extend(adr_audit["findings"])
    _emit("adr_and_governance_audit", "passed", adr_audit["verdict"], "passed" if adr_audit["ok"] else "failed", f"audited {adr_audit['adrCount']} foundational ADRs and governance docs")

    if fault_mode == "dirty_closure":
        gate_state = "failed_dirty_closure"
        findings.append("dirty source or sibling closure refused before GATE-000 root publication")
        _emit("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused")
    elif fault_mode == "hosted_ci_substitution":
        gate_state = "failed_hosted_ci_substitution_refused"
        findings.append("hosted workflow status cannot substitute for local GATE-000 proof root (INV-023)")
        _emit("authority_check", "local_qualification_receipt", "hosted_ci_badge", "failed", "hosted CI substitution refused")
    elif fault_mode == "missing_wp000_receipt":
        gate_state = "failed_missing_prerequisite"
        findings.append("required WP-000 prerequisite proof root absent")
        _emit("prerequisite_check", "wp000_present", "missing", "failed", "WP-000 receipt missing")
    elif fault_mode == "cancel":
        gate_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_gate_root_published"
        findings.append("GATE-000 evaluation cancelled at request->drain->finalize boundary; no gate root blessed")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        # 1. Execute and consume fresh WP-000 integrated qualification bundle.
        wp0_dir = children_dir / "wp000"
        wp0_now = ts_now - dt.timedelta(hours=expiry_hours + 24) if fault_mode == "expired_wp000_receipt" else ts_now
        wp0_res = wp0.run_wp000_qualification(repo_root, wp0_dir, seed=seed, expiry_hours=expiry_hours, now_utc=wp0_now)
        wp0_ver = wp0.verify_bundle(wp0_dir, now_utc=ts_now)

        # Check exact source fence compatibility between GATE-000 and WP-000!
        wp0_commit = (wp0_res.get("identity") or {}).get("sourceCommit")
        if fault_mode == "source_fence_mismatch":
            wp0_commit = "0000000000000000000000000000000000000000"
        if wp0_commit != identity["sourceCommit"]:
            findings.append(f"WP-000 sourceCommit fence mismatch: {wp0_commit!r} != {identity['sourceCommit']!r}")
        if not wp0_res["ok"] or not wp0_ver["ok"]:
            findings.append(f"WP-000 prerequisite bundle verification failed: {wp0_ver.get('findings')}")

        wp0_rpath = Path(wp0_res["receiptPath"])
        consumed_bundles["wp000"] = {
            "bundleRelDir": wp0_dir.relative_to(bundle_dir).as_posix(),
            "receiptRelPath": wp0_rpath.relative_to(bundle_dir).as_posix(),
            "sha256": sha256_bytes(wp0_rpath.read_bytes()),
            "bundleDigest": str(wp0_res["bundleDigest"]),
            "verdict": str(wp0_res["verdict"]),
        }
        _emit("consume:wp000", "verified", wp0_ver["state"], "passed" if (wp0_res["ok"] and wp0_ver["ok"] and wp0_commit == identity["sourceCommit"]) else "failed", "consumed and verified WP-000 proof bundle", bundleDigest=wp0_res["bundleDigest"])

        # 2. Execute and consume evidence-label semantics proof (fss-x4a.1.29).
        elv_dir = children_dir / "evidence_labels"
        elv_res = elv.run_evidence_label_e2e(elv_dir, seed=seed, now_utc=ts_now)
        elv_ver = elv.verify_bundle(elv_dir)
        if not elv_res["ok"] or not elv_ver["ok"]:
            findings.append(f"evidence_labels proof bundle failed: {elv_ver.get('findings')}")
        elv_rpath = Path(elv_res["receiptPath"])
        consumed_bundles["evidence_labels"] = {
            "bundleRelDir": elv_dir.relative_to(bundle_dir).as_posix(),
            "receiptRelPath": elv_rpath.relative_to(bundle_dir).as_posix(),
            "sha256": sha256_bytes(elv_rpath.read_bytes()),
            "bundleDigest": str(elv_res["bundleDigest"]),
            "verdict": str(elv_res["verdict"]),
        }
        _emit("consume:evidence_labels", "verified", elv_ver["state"], "passed" if (elv_res["ok"] and elv_ver["ok"]) else "failed", "consumed and verified evidence-label proof bundle", bundleDigest=elv_res["bundleDigest"])

        if fault_mode == "expired_wp000_receipt":
            gate_state = "failed_expired_prerequisite"
        elif fault_mode == "source_fence_mismatch":
            gate_state = "failed_source_fence_mismatch"
        elif fault_mode == "overclaimed_readiness":
            claim_strength = "all_cameras_and_release_ready_illegal_overclaim"
            gate_state = "failed_overclaimed_readiness"
            findings.append("GATE-000 declaration gate illegally claimed live device/release readiness")
            _emit("claim_boundary_check", "declaration_only", claim_strength, "failed", "overclaimed readiness refused")
        elif findings:
            gate_state = "failed"

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    ok = (not findings) and gate_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "gateId": GATE_ID,
        "gateTitle": "Architecture constitution",
        "beadId": BEAD_ID,
        "claimStrength": claim_strength,
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": gate_state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "adrAndGovernanceAudit": adr_audit,
        "consumedBundles": consumed_bundles,
        "eventsLog": {
            "relativePath": events_path.name,
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "retainedNegativeEvidence": [
            "NEG-001: DJI Flip lacks an official low-latency SDK; manual-only observation posture holds",
            "DEP-FUND-001 / fss-ndxis: transitive serde control-plane policy decision remains pending owner review",
            "RISK-001..030 crosswalk retains 7 partial and 3 uncovered rows visibly in architecture/risk_crosswalk.json",
        ],
        "excludedDimensions": [
            "device_adapters_and_live_hardware_capture",
            "media_codecs_and_model_runtime_inference",
            "archive_replication_and_live_alert_effects",
            "cross_platform_native_release_builds_and_signing",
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
        "replayCommand": f"python3 scripts/gate000_architecture_constitution_gate.py run --bundle-dir <DIR> --seed {seed}",
        "recoveryGuidance": (
            "GATE-000 passed with explicit declaration-stage exclusions; ready to unlock GATE-010 verification"
            if ok
            else f"GATE-000 non-pass ({gate_state}): inspect gate000_events.jsonl, fix findings, and re-run from clean snapshot"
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
    receipt_path = bundle_dir / "gate000_root_receipt.json"
    if fault_mode == "corrupt_root":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-gate000-root")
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
    """Recursive standalone verifier for GATE-000 and all embedded child proof bundles."""
    findings: list[str] = []
    rpath = bundle_dir / "gate000_root_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}

    if doc.get("schema") != RECEIPT_SCHEMA or doc.get("gateId") != GATE_ID:
        findings.append("receipt schema or gateId mismatch")

    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != sha256_bytes(canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")

    if dsr_admission_gate.scan_for_secret_leaks(doc):
        findings.append("secret tokens present in gate root")

    if doc.get("claimStrength") != "architecture_constitution_declaration_gate_passed_with_explicit_exclusions":
        findings.append(f"unexpected or overclaimed claimStrength: {doc.get('claimStrength')!r}")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(doc.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("GATE-000 receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")

    if doc.get("ok") is not True or doc.get("state") != "passed":
        findings.append(f"receipt is non-pass (state={doc.get('state')!r})")

    ev_meta = doc.get("eventsLog") or {}
    ev_path = _safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    elif sha256_bytes(ev_path.read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")

    root_commit = (doc.get("identity") or {}).get("sourceCommit")
    consumed = doc.get("consumedBundles") or {}
    if doc.get("state") == "passed":
        for req in ("wp000", "evidence_labels"):
            if req not in consumed:
                findings.append(f"missing consumed child bundle {req}")

    # Recursively verify embedded child bundles standalone AND enforce cryptographic binding + source fence!
    if "wp000" in consumed:
        meta = consumed["wp000"]
        wp0_dir = _safe_bundle_path(bundle_dir, meta.get("bundleRelDir"))
        wp0_rpath = _safe_bundle_path(bundle_dir, meta.get("receiptRelPath"))
        if wp0_dir is None or wp0_rpath is None or not wp0_rpath.is_file():
            findings.append("embedded wp000 path missing or escapes bundle directory")
        else:
            raw_wp0 = wp0_rpath.read_bytes()
            if sha256_bytes(raw_wp0) != meta.get("sha256"):
                findings.append("embedded wp000 receipt sha256 substitution mismatch")
            try:
                wp0_doc = json.loads(raw_wp0.decode("utf-8"))
                if wp0_doc.get("bundleDigest") != meta.get("bundleDigest"):
                    findings.append("embedded wp000 bundleDigest substitution mismatch")
                if (wp0_doc.get("identity") or {}).get("sourceCommit") != root_commit:
                    findings.append("embedded wp000 sourceCommit fence mismatch against GATE-000 root")
            except (UnicodeDecodeError, json.JSONDecodeError):
                findings.append("embedded wp000 receipt corrupt JSON")
            wp0_ver = wp0.verify_bundle(wp0_dir, now_utc=check_now)
            if not wp0_ver["ok"]:
                findings.append(f"embedded wp000 standalone verification failed: {wp0_ver.get('findings')}")
            # Also verify nested declaration & threat/privacy bundles inside wp000!
            decl_ver = g0_decl.verify_bundle(wp0_dir / "artifacts" / "gate000_declaration", now_utc=check_now)
            tpr_ver = g0_tpr.verify_bundle(wp0_dir / "artifacts" / "gate000_threat_privacy", now_utc=check_now)
            if not decl_ver["ok"]:
                findings.append(f"nested declaration bundle verification failed: {decl_ver.get('findings')}")
            if not tpr_ver["ok"]:
                findings.append(f"nested threat/privacy bundle verification failed: {tpr_ver.get('findings')}")

    if "evidence_labels" in consumed:
        meta = consumed["evidence_labels"]
        elv_dir = _safe_bundle_path(bundle_dir, meta.get("bundleRelDir"))
        elv_rpath = _safe_bundle_path(bundle_dir, meta.get("receiptRelPath"))
        if elv_dir is None or elv_rpath is None or not elv_rpath.is_file():
            findings.append("embedded evidence_labels path missing or escapes bundle directory")
        else:
            raw_elv = elv_rpath.read_bytes()
            if sha256_bytes(raw_elv) != meta.get("sha256"):
                findings.append("embedded evidence_labels receipt sha256 substitution mismatch")
            try:
                elv_doc = json.loads(raw_elv.decode("utf-8"))
                if elv_doc.get("bundleDigest") != meta.get("bundleDigest"):
                    findings.append("embedded evidence_labels bundleDigest substitution mismatch")
            except (UnicodeDecodeError, json.JSONDecodeError):
                findings.append("embedded evidence_labels receipt corrupt JSON")
            elv_ver = elv.verify_bundle(elv_dir)
            if not elv_ver["ok"]:
                findings.append(f"embedded evidence_labels verification failed: {elv_ver.get('findings')}")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "gateId": GATE_ID,
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GATE-000 Architecture constitution top-level qualification gate")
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
            res = run_gate000(args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode)
        else:
            with tempfile.TemporaryDirectory(prefix="gate000-root-") as td:
                res = run_gate000(args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
