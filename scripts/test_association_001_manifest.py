#!/usr/bin/env python3
"""Content-addressed proof manifest runner, builder, and fail-closed GATE-080 verifier for TEST-ASSOCIATION-001.

Normative family (`registries/TESTS.md`, bead `fss-x4a.28.15`):
  "cross-camera ID precision/recall under occlusion and timing error"

Executes real compiled Rust contract suites across all 4 normative pillars plus `secret_leak_scan`:
  1. cross_camera_precision_recall:
       - fss-twin::fss_099_cross_camera_association
       - fss-twin::association_contract
       - fss-twin::association_hypotheses_contract
       - fss-twin::feature_association_contract
       - fss-twin::multiview_feature_association_contract
       - fss-twin::rectified_feature_association_contract
       - fss-twin::temporal_feature_association_contract
       - fss-twin::temporal_feature_association_pipeline_contract
  2. occlusion_and_handoff:
       - fss-geometry::handoff_contract
       - fss-geometry::motion_contract
       - fss-twin::frontier_handoff_contract
       - fss-twin::observed_handoff_contract
  3. timing_error_and_clock:
       - fss-geometry::clock_drift_contract
       - fss-geometry::clock_validation_contract
       - fss-geometry::temporal_alignment_contract
       - fss-geometry::temporal_triangulation_contract
  4. assignment_and_shared_failure_domains:
       - fss-graph-algorithms::weighted_certification
       - fss-graph-algorithms::fss_161_d_separation_failure_domains_contract
       - fss-fusion::fusion_contract
       - fss-fusion::second_verifier_independence_tests
       - scripts/secret_leak_scan.py

Fails closed on zero tests passed, any failed/ignored/filtered test, secret pattern in logs,
missing pillar, tampered log/manifest digest, expired manifest, or missing QL-GEOMETRY-001 wiring.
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
PROOF_FAMILY_ID = "TEST-ASSOCIATION-001"
BEAD_ID = "fss-x4a.28.15"
GATE_ID = "GATE-080"

REQUIRED_PILLARS: tuple[str, ...] = (
    "cross_camera_precision_recall",
    "occlusion_and_handoff",
    "timing_error_and_clock",
    "assignment_and_shared_failure_domains",
)

# Targets required to be wired into `scripts/lanes/geometry.sh` (QL-GEOMETRY-001).
REQUIRED_QL_GEOMETRY_WIRING: tuple[str, ...] = (
    "fss_099_cross_camera_association",
    "association_contract",
    "association_hypotheses_contract",
    "feature_association_contract",
    "multiview_feature_association_contract",
    "rectified_feature_association_contract",
    "temporal_feature_association_contract",
    "temporal_feature_association_pipeline_contract",
    "handoff_contract",
    "frontier_handoff_contract",
    "observed_handoff_contract",
    "clock_drift_contract",
    "temporal_alignment_contract",
    "weighted_certification",
)

STAGE_PLAN: tuple[tuple[str, str, str, str | None, tuple[str, ...]], ...] = (
    (
        "cross_camera_association_precision_recall",
        "cross_camera_precision_recall",
        "cargo_test",
        "fss-twin",
        (
            "fss_099_cross_camera_association",
            "association_contract",
            "association_hypotheses_contract",
            "feature_association_contract",
            "multiview_feature_association_contract",
            "rectified_feature_association_contract",
            "temporal_feature_association_contract",
            "temporal_feature_association_pipeline_contract",
        ),
    ),
    (
        "occlusion_handoff_geometry",
        "occlusion_and_handoff",
        "cargo_test",
        "fss-geometry",
        (
            "handoff_contract",
            "motion_contract",
        ),
    ),
    (
        "occlusion_handoff_twin",
        "occlusion_and_handoff",
        "cargo_test",
        "fss-twin",
        (
            "frontier_handoff_contract",
            "observed_handoff_contract",
        ),
    ),
    (
        "timing_error_and_clock_drift",
        "timing_error_and_clock",
        "cargo_test",
        "fss-geometry",
        (
            "clock_drift_contract",
            "clock_validation_contract",
            "temporal_alignment_contract",
            "temporal_triangulation_contract",
        ),
    ),
    (
        "assignment_and_d_separation_graph",
        "assignment_and_shared_failure_domains",
        "cargo_test",
        "fss-graph-algorithms",
        (
            "weighted_certification",
            "fss_161_d_separation_failure_domains_contract",
        ),
    ),
    (
        "corroboration_fusion_independence",
        "assignment_and_shared_failure_domains",
        "cargo_test",
        "fss-fusion",
        (
            "fusion_contract",
            "second_verifier_independence_tests",
        ),
    ),
    (
        "secret_hygiene_scan",
        "assignment_and_shared_failure_domains",
        "policy_script",
        None,
        ("scripts/secret_leak_scan.py",),
    ),
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{24,}"),
)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def parse_cargo_test_log(log_text: str, expected_suites: int = 1) -> dict[str, Any]:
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


def check_ql_geometry_wiring(repo_root: pathlib.Path) -> tuple[bool, list[str]]:
    geom_sh = (repo_root / "scripts" / "lanes" / "geometry.sh").read_text(encoding="utf-8")
    missing = [t for t in REQUIRED_QL_GEOMETRY_WIRING if t not in geom_sh]
    return (not missing, missing)


def execute_live_stages(repo_root: pathlib.Path, run_dir: pathlib.Path) -> list[dict[str, Any]]:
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

        print(f"[test-association-001] Running stage: {stage_id} ({pillar})", flush=True)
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
    wired, missing_wire = check_ql_geometry_wiring(repo_root)
    if not wired:
        raise RuntimeError(f"QL-GEOMETRY-001 (scripts/lanes/geometry.sh) missing targets: {missing_wire}")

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
                "seed": 28150 + idx,
                "schedule_id": f"assoc-seq-{idx:02d}",
                "anchor_root": lock_digest,
                "authority_scope": f"{GATE_ID}:QL-GEOMETRY-001:cross-camera-association-occlusion-timing",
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
                "repro_cmd": "bash scripts/e2e/test_association_001.sh --working-tree",
            }
        )

    missing_pillars = sorted(set(REQUIRED_PILLARS) - seen_pillars)
    if missing_pillars:
        raise RuntimeError(f"TEST-ASSOCIATION-001 missing required pillars: {missing_pillars}")
    if total_rust_passed == 0:
        raise RuntimeError("TEST-ASSOCIATION-001 recorded zero compiled Rust tests passed")

    jsonl_path = run_dir / "test_association_001_events.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in jsonl_records:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    jsonl_digest = sha256_prefixed(jsonl_path.read_bytes())

    body = {
        "schemaVersion": MANIFEST_SCHEMA_VERSION,
        "proofFamilyId": PROOF_FAMILY_ID,
        "beadId": BEAD_ID,
        "gateId": GATE_ID,
        "owningLane": "QL-GEOMETRY-001",
        "status": "passed",
        "timestampUtc": stamp,
        "issuedEpochS": now_epoch_s,
        "expiresEpochS": now_epoch_s + validity_seconds,
        "identities": {
            "gitHead": git_head,
            "toolchain": toolchain,
            "platform": platform.platform(),
            "cargoLockDigest": lock_digest,
            "capabilitiesRegistryDigest": cap_digest,
            "invariantsRegistryDigest": inv_digest,
        },
        "requiredPillars": list(REQUIRED_PILLARS),
        "qlGeometryWired": True,
        "totalRustTestsPassed": total_rust_passed,
        "stages": verified_stages,
        "jsonlFile": jsonl_path.name,
        "jsonlRecordCount": len(jsonl_records),
        "jsonlDigest": jsonl_digest,
        "reproCmd": "bash scripts/e2e/test_association_001.sh --working-tree",
    }
    manifest_digest = sha256_prefixed(canonical_json_bytes(body))
    manifest = {**body, "manifestDigest": manifest_digest}

    manifest_path = run_dir / "manifest.json"
    tmp = manifest_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(manifest_path)
    return manifest, jsonl_records


def verify_manifest(manifest_path: pathlib.Path, *, now_epoch_s: int | None = None) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {"verified": False, "error": "ERR-MANIFEST-MISSING"}
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    if doc.get("proofFamilyId") != PROOF_FAMILY_ID or doc.get("gateId") != GATE_ID:
        return {"verified": False, "error": "ERR-IDENTITY-MISMATCH"}
    if doc.get("status") != "passed":
        return {"verified": False, "error": "ERR-STATUS-NON-PASS"}

    recorded = doc.get("manifestDigest")
    body = {k: v for k, v in doc.items() if k != "manifestDigest"}
    expected_digest = sha256_prefixed(canonical_json_bytes(body))
    if recorded != expected_digest:
        return {"verified": False, "error": "ERR-MANIFEST-DIGEST-MISMATCH"}

    now = int(time.time()) if now_epoch_s is None else now_epoch_s
    if int(doc.get("expiresEpochS", 0)) <= now:
        return {"verified": False, "error": "ERR-MANIFEST-EXPIRED"}

    if not doc.get("qlGeometryWired"):
        return {"verified": False, "error": "ERR-QL-GEOMETRY-UNWIRED"}

    stages = doc.get("stages", [])
    if not isinstance(stages, list) or not stages:
        return {"verified": False, "error": "ERR-NO-STAGES"}

    run_dir = manifest_path.parent
    seen_pillars: set[str] = set()
    total_rust = 0
    for st in stages:
        if st.get("status") != "passed":
            return {"verified": False, "error": f"ERR-STAGE-NON-PASS:{st.get('stageId')}"}
        log_name = str(st.get("logFile", ""))
        if not log_name or "/" in log_name or "\\" in log_name or ".." in log_name:
            return {"verified": False, "error": f"ERR-UNSAFE-LOG-PATH:{log_name}"}
        lp = run_dir / log_name
        if not lp.is_file() or lp.is_symlink():
            return {"verified": False, "error": f"ERR-STAGE-LOG-MISSING:{log_name}"}
        raw = lp.read_bytes()
        if sha256_prefixed(raw) != st.get("logDigest"):
            return {"verified": False, "error": f"ERR-STAGE-LOG-TAMPERED:{log_name}"}
        text = raw.decode("utf-8", errors="replace")
        for pat in SECRET_PATTERNS:
            if pat.search(text):
                return {"verified": False, "error": f"ERR-SECRET-LEAK-IN-LOG:{log_name}"}
        if st.get("kind") == "cargo_test":
            ts = st.get("testSummary") or {}
            if not ts.get("valid") or int(ts.get("passed", 0)) <= 0 or int(ts.get("failed", 0)) > 0 or int(ts.get("ignored", 0)) > 0:
                return {"verified": False, "error": f"ERR-INVALID-TEST-SUMMARY:{st.get('stageId')}"}
            total_rust += int(ts["passed"])
        seen_pillars.add(str(st.get("pillar", "")))

    missing_pillars = sorted(set(REQUIRED_PILLARS) - seen_pillars)
    if missing_pillars:
        return {"verified": False, "error": f"ERR-MISSING-PILLARS:{missing_pillars}"}
    if total_rust == 0 or total_rust != int(doc.get("totalRustTestsPassed", 0)):
        return {"verified": False, "error": "ERR-RUST-TEST-COUNT-MISMATCH"}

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
    parser = argparse.ArgumentParser(description="TEST-ASSOCIATION-001 runner, manifest builder, and GATE-080 verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=pathlib.Path, required=True)
    p_run.add_argument("--run-dir", type=pathlib.Path, required=True)
    p_run.add_argument("--stamp", required=True)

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

    ver = verify_manifest(args.manifest.resolve())
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
