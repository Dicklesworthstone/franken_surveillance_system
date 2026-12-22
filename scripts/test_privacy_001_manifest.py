#!/usr/bin/env python3
"""Content-addressed proof manifest runner, builder, and fail-closed GATE-120 verifier for TEST-PRIVACY-001.

Normative family (`registries/TESTS.md`, bead `fss-x4a.28.21`):
  "mask-before-boundary, retention, deletion closure, bundle redaction"

Executes real compiled Rust contract suites across all 4 normative pillars plus `secret_leak_scan`:
  1. mask_before_boundary:
       - fss-reference::fss_092_privacy_mask_reprojection_contract
       - fss-reference::privacy_mask_reprojection_contract
       - fss-reference::vit_011_payment_zone_contract
       - fss-reference::fss_041_uvc_audio_disabled_zero_artifacts
       - fss-cli::privacy_mask_cli_contract
  2. retention:
       - fss-core::doc_010_audio_opt_in_and_hard_off
       - fss-reference::retention_deadline_contract
       - fss-reference::retention_cohort_contract
  3. deletion_closure:
       - fss-reference::deletion_index_proof_contract
       - fss-reference::source_deletion_closure_contract
       - fss-reference::deletion_audit_role_contract
       - fss-reference::evidence_hold_contract
       - fss-cli::deletion_scope_cli_contract
       - fss-qual-sim::slo_delete_001_qualification_contract
  4. bundle_redaction:
       - fss-reference::vit_010_rights_lease_contract
       - fss-cli::vit_010_rights_lease_e2e_contract
       - fss-cli::raw_export_privacy_cli_contract
       - scripts/secret_leak_scan.py

Fails closed on zero tests passed, any failed/ignored/filtered test, secret pattern in logs,
missing pillar, tampered log/manifest digest, expired manifest, or missing QL-PRIVACY-001 wiring.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import time
import tomllib
from typing import Any

MANIFEST_SCHEMA_VERSION = 1
PROOF_FAMILY_ID = "TEST-PRIVACY-001"
BEAD_ID = "fss-x4a.28.21"
GATE_ID = "GATE-120"

REQUIRED_PILLARS: tuple[str, ...] = (
    "mask_before_boundary",
    "retention",
    "deletion_closure",
    "bundle_redaction",
)

# Targets required to be wired into `scripts/lanes/privacy.sh` (QL-PRIVACY-001).
REQUIRED_QL_PRIVACY_WIRING: tuple[str, ...] = (
    "fss_092_privacy_mask_reprojection_contract",
    "privacy_mask_reprojection_contract",
    "privacy_mask_cli_contract",
    "vit_011_payment_zone_contract",
    "fss_041_uvc_audio_disabled_zero_artifacts",
    "vit_010_rights_lease_contract",
    "vit_010_rights_lease_e2e_contract",
    "raw_export_privacy_cli_contract",
    "deletion_audit_role_contract",
    "deletion_index_proof_contract",
    "source_deletion_closure_contract",
    "deletion_scope_cli_contract",
    "slo_delete_001_qualification_contract",
)

# Ordered execution plan (stage_id, pillar, kind, cargo_package_or_none, targets_or_script).
STAGE_PLAN: tuple[tuple[str, str, str, str | None, tuple[str, ...]], ...] = (
    (
        "mask_reprojection_and_audio_ref",
        "mask_before_boundary",
        "cargo_test",
        "fss-reference",
        (
            "fss_092_privacy_mask_reprojection_contract",
            "privacy_mask_reprojection_contract",
            "vit_011_payment_zone_contract",
            "fss_041_uvc_audio_disabled_zero_artifacts",
        ),
    ),
    (
        "mask_before_egress_cli",
        "mask_before_boundary",
        "cargo_test",
        "fss-cli",
        ("privacy_mask_cli_contract",),
    ),
    (
        "retention_audio_hard_off_core",
        "retention",
        "cargo_test",
        "fss-core",
        ("doc_010_audio_opt_in_and_hard_off",),
    ),
    (
        "retention_deadline_and_cohort_ref",
        "retention",
        "cargo_test",
        "fss-reference",
        ("retention_deadline_contract", "retention_cohort_contract"),
    ),
    (
        "deletion_closure_holds_and_audit_ref",
        "deletion_closure",
        "cargo_test",
        "fss-reference",
        (
            "deletion_index_proof_contract",
            "source_deletion_closure_contract",
            "deletion_audit_role_contract",
            "evidence_hold_contract",
        ),
    ),
    (
        "deletion_scope_cli",
        "deletion_closure",
        "cargo_test",
        "fss-cli",
        ("deletion_scope_cli_contract",),
    ),
    (
        "deletion_slo_qualification",
        "deletion_closure",
        "cargo_test",
        "fss-qual-sim",
        ("slo_delete_001_qualification_contract",),
    ),
    (
        "bundle_redaction_rights_lease_ref",
        "bundle_redaction",
        "cargo_test",
        "fss-reference",
        ("vit_010_rights_lease_contract",),
    ),
    (
        "bundle_redaction_export_cli",
        "bundle_redaction",
        "cargo_test",
        "fss-cli",
        ("vit_010_rights_lease_e2e_contract", "raw_export_privacy_cli_contract"),
    ),
    (
        "secret_leak_scan",
        "bundle_redaction",
        "policy_check",
        None,
        ("scripts/secret_leak_scan.py",),
    ),
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def parse_cargo_test_log(log_text: str, *, expected_suites: int = 1) -> dict[str, Any]:
    """Parses real cargo test output and fails closed on 0 passed, failed > 0, ignored > 0, or missing suites."""
    summary_re = re.compile(
        r"test result: (?P<result>ok|FAILED)\. (?P<passed>\d+) passed; (?P<failed>\d+) failed; "
        r"(?P<ignored>\d+) ignored; (?P<measured>\d+) measured; (?P<filtered>\d+) filtered out"
    )
    matches = list(summary_re.finditer(log_text))
    if not matches:
        return {"valid": False, "error": "ERR-NO-CARGO-TEST-RESULT"}
    if len(matches) < expected_suites:
        return {
            "valid": False,
            "error": f"ERR-MISSING-SUITE-RESULTS:expected={expected_suites}:observed={len(matches)}",
        }
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    total_filtered = 0
    for m in matches:
        if m.group("result") != "ok":
            return {"valid": False, "error": "ERR-CARGO-TEST-FAILED"}
        suite_passed = int(m.group("passed"))
        if suite_passed == 0:
            return {"valid": False, "error": "ERR-EMPTY-SUITE-ZERO-PASSED"}
        total_passed += suite_passed
        total_failed += int(m.group("failed"))
        total_ignored += int(m.group("ignored"))
        total_filtered += int(m.group("filtered"))
    if total_passed == 0 or total_failed > 0 or total_ignored > 0 or total_filtered > 0:
        return {
            "valid": False,
            "error": (
                f"ERR-PARTIAL-OR-SKIPPED-TESTS:passed={total_passed}:"
                f"failed={total_failed}:ignored={total_ignored}:filtered={total_filtered}"
            ),
        }
    return {
        "valid": True,
        "suites": len(matches),
        "passed": total_passed,
        "failed": total_failed,
        "ignored": total_ignored,
        "filtered": total_filtered,
    }


def check_ql_privacy_wiring(repo_root: pathlib.Path) -> tuple[bool, list[str]]:
    privacy_sh = (repo_root / "scripts" / "lanes" / "privacy.sh").read_text(encoding="utf-8")
    missing = [t for t in REQUIRED_QL_PRIVACY_WIRING if t not in privacy_sh]
    return (not missing, missing)


def execute_live_stages(repo_root: pathlib.Path, run_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Executes every compiled Rust test stage and policy check in STAGE_PLAN, failing closed on errors."""
    run_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["RCH_ENABLED"] = "false"
    env["CARGO_NET_OFFLINE"] = "true"
    env["RUSTUP_AUTO_INSTALL"] = "0"
    env["CARGO_TERM_COLOR"] = "never"

    stages: list[dict[str, Any]] = []
    for stage_id, pillar, kind, pkg, items in STAGE_PLAN:
        if kind == "cargo_test":
            assert pkg is not None
            cmd = ["cargo", "test", "--locked", "--offline", "-j", "8", "-p", pkg]
            for target in items:
                cmd.extend(["--test", target])
            cmd.extend(["--", "--nocapture"])
            expected_suites = len(items)
        else:
            cmd = [sys.executable, str(repo_root / items[0]), "--path", str(run_dir.absolute())]
            expected_suites = 0

        print(f"[test-privacy-001] Running stage: {stage_id} ({pillar})", flush=True)
        t0 = time.monotonic()
        proc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, check=False)
        dur_ms = max(1, int((time.monotonic() - t0) * 1000))
        log_path = run_dir / f"{stage_id}.log"
        combined = proc.stdout + ("\n" if proc.stdout and proc.stderr else "") + proc.stderr
        log_path.write_text(combined, encoding="utf-8")
        if proc.returncode != 0:
            tail = combined[-800:]
            raise RuntimeError(f"stage {stage_id} failed (exit={proc.returncode}): {tail}")
        stages.append(
            {
                "stageId": stage_id,
                "pillar": pillar,
                "kind": kind,
                "expectedSuites": expected_suites,
                "durationMs": dur_ms,
                "logPath": str(log_path),
                "command": " ".join(cmd),
            }
        )
    return stages


def build_manifest(
    *,
    repo_root: pathlib.Path,
    run_dir: pathlib.Path,
    stage_records: list[dict[str, Any]],
    stamp: str,
    validity_seconds: int = 86_400 * 30,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    wired, missing_wire = check_ql_privacy_wiring(repo_root)
    if not wired:
        raise RuntimeError(f"QL-PRIVACY-001 (scripts/lanes/privacy.sh) missing targets: {missing_wire}")

    toolchain = tomllib.loads((repo_root / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    lock_digest = sha256_prefixed((repo_root / "Cargo.lock").read_bytes())
    cap_digest = sha256_prefixed((repo_root / "architecture" / "capabilities.json").read_bytes())
    inv_digest = sha256_prefixed((repo_root / "architecture" / "invariants.json").read_bytes())
    git_head = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True).strip()
    now_epoch_s = int(time.time())

    jsonl_records: list[dict[str, Any]] = []
    verified_stages: list[dict[str, Any]] = []
    total_rust_passed = 0
    seen_pillars: set[str] = set()

    for idx, st in enumerate(stage_records, start=1):
        log_path = pathlib.Path(st["logPath"])
        raw_log = log_path.read_bytes()
        log_text = raw_log.decode("utf-8", errors="replace")
        for pat in SECRET_PATTERNS:
            if pat.search(log_text):
                raise RuntimeError(f"stage {st['stageId']} leaked secret pattern into log {log_path}")
        parsed = None
        if st["kind"] == "cargo_test":
            parsed = parse_cargo_test_log(log_text, expected_suites=int(st.get("expectedSuites", 1)))
            if not parsed["valid"]:
                raise RuntimeError(f"stage {st['stageId']} invalid cargo log: {parsed['error']}")
            total_rust_passed += int(parsed["passed"])
        seen_pillars.add(st["pillar"])
        log_digest = sha256_prefixed(raw_log)
        verified_stages.append(
            {
                "stageId": st["stageId"],
                "pillar": st["pillar"],
                "kind": st["kind"],
                "command": st["command"],
                "durationMs": int(st["durationMs"]),
                "logFile": log_path.name,
                "logDigest": log_digest,
                "logBytes": len(raw_log),
                "testSummary": parsed,
                "status": "passed",
            }
        )
        jsonl_records.append(
            {
                "test_id": f"{PROOF_FAMILY_ID}::{st['stageId']}",
                "phase": st["pillar"],
                "seed": 28210 + idx,
                "schedule_id": f"privacy-seq-{idx:02d}",
                "anchor_root": lock_digest,
                "authority_scope": f"{GATE_ID}:QL-PRIVACY-001:mask-retention-deletion-redaction",
                "generations": f"{toolchain};git={git_head[:12]}",
                "expected_outcome": "passed_zero_skips_zero_leaks",
                "actual_outcome": "passed_zero_skips_zero_leaks",
                "duration_ms": int(st["durationMs"]),
                "resource_vector": {
                    "log_bytes": len(raw_log),
                    "tests_passed": parsed["passed"] if parsed else 1,
                },
                "artifact_hash": log_digest,
                "failure_identity": "none",
                "repro_cmd": "bash scripts/e2e/test_privacy_001.sh --working-tree",
            }
        )

    missing_pillars = sorted(set(REQUIRED_PILLARS) - seen_pillars)
    if missing_pillars:
        raise RuntimeError(f"TEST-PRIVACY-001 missing required pillars: {missing_pillars}")
    if total_rust_passed == 0:
        raise RuntimeError("TEST-PRIVACY-001 recorded zero compiled Rust tests passed")

    jsonl_path = run_dir / "test_privacy_001_events.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in jsonl_records:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    jsonl_digest = sha256_prefixed(jsonl_path.read_bytes())

    manifest_body = {
        "schemaVersion": MANIFEST_SCHEMA_VERSION,
        "proofFamilyId": PROOF_FAMILY_ID,
        "beadId": BEAD_ID,
        "gateId": GATE_ID,
        "owningLane": "QL-PRIVACY-001",
        "stamp": stamp,
        "issuedAtEpochS": now_epoch_s,
        "expiresAtEpochS": now_epoch_s + validity_seconds,
        "host": {
            "system": platform.system().lower(),
            "machine": platform.machine().lower(),
        },
        "sourceCommit": git_head,
        "toolchain": toolchain,
        "cargoLockDigest": lock_digest,
        "capabilitiesDigest": cap_digest,
        "invariantsDigest": inv_digest,
        "qlPrivacyWired": True,
        "requiredPillars": list(REQUIRED_PILLARS),
        "totalRustTestsPassed": total_rust_passed,
        "stages": verified_stages,
        "jsonlFile": jsonl_path.name,
        "jsonlRecordCount": len(jsonl_records),
        "jsonlDigest": jsonl_digest,
        "status": "passed",
        "reproCmd": "bash scripts/e2e/test_privacy_001.sh --working-tree",
    }
    manifest_digest = sha256_prefixed(canonical_json_bytes(manifest_body))
    manifest = {**manifest_body, "manifestDigest": manifest_digest}

    manifest_path = run_dir / "manifest.json"
    tmp_path = run_dir / ".manifest.json.tmp"
    tmp_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(manifest_path)
    return manifest, jsonl_records


def verify_manifest(manifest_path: pathlib.Path, *, now_epoch_s: int | None = None) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {"verified": False, "error": "ERR-MANIFEST-MISSING"}
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"verified": False, "error": f"ERR-MANIFEST-CORRUPT:{exc}"}
    if not isinstance(doc, dict) or doc.get("proofFamilyId") != PROOF_FAMILY_ID:
        return {"verified": False, "error": "ERR-WRONG-PROOF-FAMILY"}
    if doc.get("schemaVersion") != MANIFEST_SCHEMA_VERSION:
        return {"verified": False, "error": "ERR-UNSUPPORTED-SCHEMA-VERSION"}
    if doc.get("status") != "passed":
        return {"verified": False, "error": "ERR-NON-PASS-STATUS"}
    recorded = doc.get("manifestDigest")
    body = {k: v for k, v in doc.items() if k != "manifestDigest"}
    expected = sha256_prefixed(canonical_json_bytes(body))
    if recorded != expected:
        return {"verified": False, "error": "ERR-MANIFEST-DIGEST-MISMATCH"}

    now_s = int(time.time()) if now_epoch_s is None else now_epoch_s
    if now_s >= int(doc.get("expiresAtEpochS", 0)):
        return {"verified": False, "error": "ERR-MANIFEST-EXPIRED"}

    stages = doc.get("stages", [])
    if not isinstance(stages, list) or not stages:
        return {"verified": False, "error": "ERR-NO-STAGES"}
    seen_pillars: set[str] = set()
    run_dir = manifest_path.parent
    total_rust = 0
    for st in stages:
        seen_pillars.add(str(st.get("pillar", "")))
        lp = run_dir / str(st.get("logFile", ""))
        if not lp.is_file():
            return {"verified": False, "error": f"ERR-STAGE-LOG-MISSING:{st.get('stageId')}"}
        raw = lp.read_bytes()
        if sha256_prefixed(raw) != st.get("logDigest"):
            return {"verified": False, "error": f"ERR-STAGE-LOG-DIGEST-MISMATCH:{st.get('stageId')}"}
        if st.get("kind") == "cargo_test":
            ts = st.get("testSummary") or {}
            if not ts.get("valid") or int(ts.get("passed", 0)) == 0 or int(ts.get("failed", 0)) > 0 or int(ts.get("ignored", 0)) > 0:
                return {"verified": False, "error": f"ERR-INVALID-STAGE-TEST-SUMMARY:{st.get('stageId')}"}
            total_rust += int(ts.get("passed", 0))

    if not set(REQUIRED_PILLARS).issubset(seen_pillars):
        return {"verified": False, "error": "ERR-INCOMPLETE-PILLARS"}
    if total_rust == 0:
        return {"verified": False, "error": "ERR-ZERO-RUST-TESTS"}

    jsonl_path = run_dir / str(doc.get("jsonlFile", ""))
    if not jsonl_path.is_file():
        return {"verified": False, "error": "ERR-JSONL-MISSING"}
    if sha256_prefixed(jsonl_path.read_bytes()) != doc.get("jsonlDigest"):
        return {"verified": False, "error": "ERR-JSONL-DIGEST-MISMATCH"}

    return {
        "verified": True,
        "proofFamilyId": PROOF_FAMILY_ID,
        "manifestDigest": recorded,
        "stageCount": len(stages),
        "totalRustTestsPassed": total_rust,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TEST-PRIVACY-001 runner, manifest builder, and GATE-120 verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=pathlib.Path, required=True)
    p_run.add_argument("--run-dir", type=pathlib.Path, required=True)
    p_run.add_argument("--stamp", required=True)

    p_build = sub.add_parser("build")
    p_build.add_argument("--repo-root", type=pathlib.Path, required=True)
    p_build.add_argument("--run-dir", type=pathlib.Path, required=True)
    p_build.add_argument("--stages-json", type=pathlib.Path, required=True)
    p_build.add_argument("--stamp", required=True)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--manifest", type=pathlib.Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        stages = execute_live_stages(args.repo_root.resolve(), args.run_dir.absolute())
        manifest, recs = build_manifest(
            repo_root=args.repo_root.resolve(),
            run_dir=args.run_dir.resolve(),
            stage_records=stages,
            stamp=args.stamp,
        )
        ver = verify_manifest(args.run_dir.resolve() / "manifest.json")
        if not ver["verified"]:
            print(json.dumps(ver, sort_keys=True), file=sys.stderr)
            return 2
        print(
            json.dumps(
                {
                    "status": manifest["status"],
                    "manifestDigest": manifest["manifestDigest"],
                    "jsonlRecords": len(recs),
                    "totalRustTestsPassed": manifest["totalRustTestsPassed"],
                    "verified": True,
                },
                sort_keys=True,
            )
        )
        return 0
    if args.cmd == "build":
        stages = json.loads(args.stages_json.read_text(encoding="utf-8"))
        manifest, recs = build_manifest(
            repo_root=args.repo_root.resolve(),
            run_dir=args.run_dir.resolve(),
            stage_records=stages,
            stamp=args.stamp,
        )
        print(
            json.dumps(
                {
                    "status": manifest["status"],
                    "manifestDigest": manifest["manifestDigest"],
                    "jsonlRecords": len(recs),
                    "totalRustTestsPassed": manifest["totalRustTestsPassed"],
                },
                sort_keys=True,
            )
        )
        return 0

    ver = verify_manifest(args.manifest.resolve())
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
