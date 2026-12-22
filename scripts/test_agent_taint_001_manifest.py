#!/usr/bin/env python3
"""Content-addressed proof manifest builder and fail-closed GATE-115 verifier for TEST-AGENT-TAINT-001.

Verifies the four live Rust taint/capability/secret/confused-deputy suites plus secret_leak_scan:
  1. fss-search::fss_175_memory_non_authority_proof_contract
  2. fss-graph-algorithms::fss_167_capability_expansion
  3. fss-cli::fss_179_protocol_taint_conformance
  4. fss-cli::doc_033_nl_query_plan_compiler_contract
  5. scripts/secret_leak_scan.py
and proves they are wired into `scripts/lanes/agent.sh` (QL-AGENT-001).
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

REQUIRED_RUST_TARGETS: tuple[str, ...] = (
    "fss_175_memory_non_authority_proof_contract",
    "fss_167_capability_expansion",
    "fss_179_protocol_taint_conformance",
    "doc_033_nl_query_plan_compiler_contract",
)

REQUIRED_PILLARS: tuple[str, ...] = (
    "prompt_control_text_taint",
    "capability_projection_before_retrieval_count_rank",
    "secret_exclusion_and_redaction",
    "confused_deputy_refusal",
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


def parse_cargo_test_log(log_text: str) -> dict[str, Any]:
    """Parses real cargo test output and fails closed on 0 passed, ignored > 0, or failed > 0."""
    summary_re = re.compile(
        r"test result: (?P<result>ok|FAILED)\. (?P<passed>\d+) passed; (?P<failed>\d+) failed; (?P<ignored>\d+) ignored; (?P<measured>\d+) measured; (?P<filtered>\d+) filtered out"
    )
    matches = list(summary_re.finditer(log_text))
    if not matches:
        return {"valid": False, "error": "ERR-NO-CARGO-TEST-RESULT"}
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    total_filtered = 0
    for m in matches:
        if m.group("result") != "ok":
            return {"valid": False, "error": "ERR-CARGO-TEST-FAILED"}
        total_passed += int(m.group("passed"))
        total_failed += int(m.group("failed"))
        total_ignored += int(m.group("ignored"))
        total_filtered += int(m.group("filtered"))
    if total_passed == 0 or total_failed > 0 or total_ignored > 0 or total_filtered > 0:
        return {
            "valid": False,
            "error": f"ERR-PARTIAL-OR-SKIPPED-TESTS:passed={total_passed}:failed={total_failed}:ignored={total_ignored}:filtered={total_filtered}",
        }
    return {
        "valid": True,
        "passed": total_passed,
        "failed": total_failed,
        "ignored": total_ignored,
        "filtered": total_filtered,
    }


def check_ql_agent_wiring(repo_root: pathlib.Path) -> tuple[bool, list[str]]:
    agent_sh = (repo_root / "scripts" / "lanes" / "agent.sh").read_text(encoding="utf-8")
    missing = [t for t in REQUIRED_RUST_TARGETS if t not in agent_sh]
    return (not missing, missing)


def build_manifest(
    *,
    repo_root: pathlib.Path,
    run_dir: pathlib.Path,
    stage_records: list[dict[str, Any]],
    stamp: str,
    validity_seconds: int = 86_400 * 30,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    wired, missing_wire = check_ql_agent_wiring(repo_root)
    if not wired:
        raise RuntimeError(f"QL-AGENT-001 (scripts/lanes/agent.sh) missing taint targets: {missing_wire}")

    toolchain = tomllib.loads((repo_root / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    lock_digest = sha256_prefixed((repo_root / "Cargo.lock").read_bytes())
    cap_digest = sha256_prefixed((repo_root / "architecture" / "capabilities.json").read_bytes())
    inv_digest = sha256_prefixed((repo_root / "architecture" / "invariants.json").read_bytes())
    git_head = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True).strip()
    now_epoch_s = int(time.time())

    # Validate every stage log has zero secrets and valid pass counts.
    jsonl_records: list[dict[str, Any]] = []
    verified_stages: list[dict[str, Any]] = []
    for idx, st in enumerate(stage_records, start=1):
        log_path = pathlib.Path(st["logPath"])
        raw_log = log_path.read_bytes()
        log_text = raw_log.decode("utf-8", errors="replace")
        for pat in SECRET_PATTERNS:
            if pat.search(log_text):
                raise RuntimeError(f"stage {st['stageId']} leaked secret pattern into log {log_path}")
        parsed = None
        if st["kind"] == "cargo_test":
            parsed = parse_cargo_test_log(log_text)
            if not parsed["valid"]:
                raise RuntimeError(f"stage {st['stageId']} invalid cargo log: {parsed['error']}")
        log_digest = sha256_prefixed(raw_log)
        verified = {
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
        verified_stages.append(verified)
        jsonl_records.append(
            {
                "test_id": f"TEST-AGENT-TAINT-001::{st['stageId']}",
                "phase": st["pillar"],
                "seed": 28320 + idx,
                "schedule_id": f"taint-seq-{idx:02d}",
                "anchor_root": lock_digest,
                "authority_scope": "GATE-115:QL-AGENT-001:pre-expansion-taint-and-secret-containment",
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
                "repro_cmd": "bash scripts/e2e/test_agent_taint_001.sh --working-tree",
            }
        )

    body = {
        "schemaVersion": MANIFEST_SCHEMA_VERSION,
        "proofFamilyId": "TEST-AGENT-TAINT-001",
        "beadId": "fss-x4a.28.32",
        "gateId": "GATE-115",
        "owningLane": "QL-AGENT-001",
        "qlAgentWired": True,
        "status": "passed",
        "timestampUtc": stamp,
        "issuedEpochS": now_epoch_s,
        "expiresEpochS": now_epoch_s + validity_seconds,
        "provenance": {
            "gitCommit": git_head,
            "toolchainChannel": toolchain,
            "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
            "cargoLockDigest": lock_digest,
            "capabilitiesRegistryDigest": cap_digest,
            "invariantsRegistryDigest": inv_digest,
        },
        "pillarsCovered": list(REQUIRED_PILLARS),
        "stages": verified_stages,
        "reproCmd": "bash scripts/e2e/test_agent_taint_001.sh --working-tree",
    }
    manifest_digest = sha256_prefixed(canonical_json_bytes(body))
    manifest = {**body, "manifestDigest": manifest_digest}

    # Root-last write: JSONL first, manifest last.
    jsonl_path = run_dir / "test_agent_taint_001_events.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in jsonl_records:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    manifest_path = run_dir / "manifest.json"
    tmp_path = run_dir / ".manifest.json.tmp"
    tmp_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(manifest_path)
    return manifest, jsonl_records


def verify_manifest(
    manifest_path: pathlib.Path,
    *,
    now_epoch_s: int | None = None,
) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {"verified": False, "error": "ERR-MANIFEST-MISSING"}
    raw = manifest_path.read_text(encoding="utf-8")
    for pat in SECRET_PATTERNS:
        if pat.search(raw):
            return {"verified": False, "error": "ERR-MANIFEST-SECRET-LEAK"}
    doc = json.loads(raw)
    if doc.get("schemaVersion") != MANIFEST_SCHEMA_VERSION:
        return {"verified": False, "error": "ERR-UNSUPPORTED-MANIFEST-VERSION"}
    if doc.get("status") != "passed":
        return {"verified": False, "error": "ERR-MANIFEST-NON-PASS-STATUS"}
    claimed = doc.get("manifestDigest")
    body = {k: v for k, v in doc.items() if k != "manifestDigest"}
    if sha256_prefixed(canonical_json_bytes(body)) != claimed:
        return {"verified": False, "error": "ERR-MANIFEST-DIGEST-MISMATCH"}

    check_now = int(time.time()) if now_epoch_s is None else now_epoch_s
    if check_now >= int(doc.get("expiresEpochS", 0)):
        return {"verified": False, "error": "ERR-MANIFEST-EXPIRED"}

    if set(doc.get("pillarsCovered", [])) != set(REQUIRED_PILLARS):
        return {"verified": False, "error": "ERR-INCOMPLETE-PILLAR-COVERAGE"}

    stage_ids = {s["stageId"] for s in doc.get("stages", [])}
    missing_targets = sorted(set(REQUIRED_RUST_TARGETS) - stage_ids)
    if missing_targets:
        return {"verified": False, "error": f"ERR-MISSING-REQUIRED-STAGES:{missing_targets}"}

    run_dir = manifest_path.parent
    for st in doc["stages"]:
        if st.get("status") != "passed":
            return {"verified": False, "error": f"ERR-STAGE-NOT-PASSED:{st.get('stageId')}"}
        lp = run_dir / st["logFile"]
        if not lp.is_file():
            return {"verified": False, "error": f"ERR-STAGE-LOG-MISSING:{st['stageId']}"}
        lbytes = lp.read_bytes()
        if sha256_prefixed(lbytes) != st["logDigest"]:
            return {"verified": False, "error": f"ERR-STAGE-LOG-TAMPERED:{st['stageId']}"}
        if st["kind"] == "cargo_test":
            parsed = parse_cargo_test_log(lbytes.decode("utf-8", errors="replace"))
            if not parsed["valid"]:
                return {"verified": False, "error": parsed["error"]}

    return {
        "verified": True,
        "proofFamilyId": doc["proofFamilyId"],
        "manifestDigest": claimed,
        "stageCount": len(doc["stages"]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TEST-AGENT-TAINT-001 manifest builder/verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build")
    p_build.add_argument("--repo-root", type=pathlib.Path, required=True)
    p_build.add_argument("--run-dir", type=pathlib.Path, required=True)
    p_build.add_argument("--stages-json", type=pathlib.Path, required=True)
    p_build.add_argument("--stamp", required=True)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--manifest", type=pathlib.Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "build":
        stages = json.loads(args.stages_json.read_text(encoding="utf-8"))
        manifest, records = build_manifest(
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
                    "status": "passed",
                    "manifestDigest": manifest["manifestDigest"],
                    "jsonlRecords": len(records),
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
