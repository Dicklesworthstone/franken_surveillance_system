#!/usr/bin/env python3
"""scripts/test_schedule_001_proof.py — Content-addressed proof manifest builder
and standalone fail-closed GATE-020 verifier for TEST-SCHEDULE-001 (`fss-x4a.28.3`).

Zero third-party dependencies (Python stdlib + sibling repository scripts only).

Subcommands:
  build   --log <e2e.jsonl> --output <manifest.json> [--repo-root <dir>]
  verify  --manifest <manifest.json> [--log <e2e.jsonl>] [--compare-manifest <other.json>] [--repo-root <dir>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "fss.test_schedule_001_proof_manifest.v1"
FAMILY_ID = "TEST-SCHEDULE-001"
BEAD_ID = "fss-x4a.28.3"
REQUIRED_BEFORE = "GATE-020"
OWNING_LANE = "QL-LAB-001"
MAX_RECORD_BYTES = 65_536

REQUIRED_CASES: tuple[str, ...] = (
    "ts001_multi_seed_deterministic_replay",
    "ts001_multi_worker_canonical_convergence",
    "ts001_virtual_time_advancement_and_deadlines",
    "ts001_cancellation_interleavings_drain_all_obligations",
    "ts001_effect_commit_cancel_and_lease_revocation_races",
    "ts001_hierarchical_region_cancel_and_non_cooperative_indeterminate",
    "ts001_crash_cut_points_and_cold_journal_recovery",
    "ts001_concurrent_budget_pressure_and_atomic_overdraft_refusal",
    "ts001_adversarial_stale_snapshot_duplicate_and_formal_008_cancel_staging",
    "ts001_owned_async_task_effect_cancel_and_obligation_isolation",
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(r"(?i)\bAuthorization:\s*(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"(?i)\b(?:password|passwd|secret_key|api_key)\s*=\s*(?!<redacted>)[^\s,\"'}]+"),
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def scan_for_secrets(text: str) -> list[str]:
    hits: list[str] = []
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits


def read_repo_identities(repo_root: Path) -> dict[str, str]:
    toolchain_toml = repo_root / "rust-toolchain.toml"
    cargo_lock = repo_root / "Cargo.lock"
    tests_reg = repo_root / "registries" / "TESTS.md"

    toolchain = "unavailable"
    if toolchain_toml.is_file():
        data = tomllib.loads(toolchain_toml.read_text(encoding="utf-8"))
        toolchain = str(data.get("toolchain", {}).get("channel", "unavailable"))

    def _git(args: list[str], fallback: str) -> str:
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), *args],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return proc.stdout.strip() or fallback
        except Exception:
            return fallback

    return {
        "sourceCommit": "git:" + _git(["rev-parse", "HEAD"], "unknown"),
        "sourceTree": "git-tree:" + _git(["rev-parse", "HEAD^{tree}"], "unknown"),
        "toolchain": toolchain,
        "cargoLockSha256": sha256_bytes(cargo_lock.read_bytes()) if cargo_lock.is_file() else "missing",
        "testsRegistrySha256": sha256_bytes(tests_reg.read_bytes()) if tests_reg.is_file() else "missing",
        "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
    }


def parse_e2e_log(log_path: Path) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]]]:
    findings: list[dict[str, str]] = []
    cases: dict[str, dict[str, Any]] = {}
    raw_text = log_path.read_text(encoding="utf-8")
    secret_hits = scan_for_secrets(raw_text)
    if secret_hits:
        findings.append(
            {
                "code": "ERR-PROOF-SECRET-LEAK",
                "detail": f"secret sentinel matched in log ({len(secret_hits)} pattern(s))",
            }
        )

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        if len(raw_line.encode("utf-8")) > MAX_RECORD_BYTES:
            findings.append(
                {
                    "code": "ERR-PROOF-BOUND-EXCEEDED",
                    "detail": f"log line {line_no} exceeds {MAX_RECORD_BYTES} bytes",
                }
            )
            continue
        try:
            rec = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            findings.append(
                {
                    "code": "ERR-PROOF-MALFORMED-LOG",
                    "detail": f"log line {line_no} invalid JSON: {exc}",
                }
            )
            continue
        if not isinstance(rec, dict):
            continue
        step = rec.get("step")
        if step not in REQUIRED_CASES:
            continue
        verdict = rec.get("verdict")
        observed = rec.get("observed")
        expected = rec.get("expected")
        if verdict != "pass":
            findings.append(
                {
                    "code": "ERR-PROOF-SKIPPED-OR-FAILED",
                    "detail": f"case {step!r} verdict={verdict!r} (expected 'pass')",
                }
            )
            continue
        if not isinstance(observed, dict) or observed != expected:
            findings.append(
                {
                    "code": "ERR-PROOF-SEMANTIC-DIVERGENCE",
                    "detail": f"case {step!r} observed payload missing or differs from expected",
                }
            )
            continue
        if observed.get("family") != FAMILY_ID:
            findings.append(
                {
                    "code": "ERR-PROOF-FAMILY-MISMATCH",
                    "detail": f"case {step!r} family={observed.get('family')!r}",
                }
            )
            continue
        if observed.get("leaked_obligations") != 0 or observed.get("invariants_clean") is not True:
            findings.append(
                {
                    "code": "ERR-PROOF-INVARIANT-VIOLATION",
                    "detail": f"case {step!r} reported leaks or invariant failure",
                }
            )
            continue
        digest = observed.get("schedule_digest")
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            findings.append(
                {
                    "code": "ERR-PROOF-MISSING-DIGEST",
                    "detail": f"case {step!r} missing canonical schedule_digest",
                }
            )
            continue
        cases[step] = {
            "step": step,
            "verdict": "pass",
            "requirementIds": list(observed.get("requirement_ids", [])),
            "seed": int(observed.get("seed", 0)),
            "workers": int(observed.get("workers", 1)),
            "faultId": str(observed.get("fault_id", "")),
            "cases": int(observed.get("cases", 0)),
            "scheduleDigest": digest,
            "leakedObligations": 0,
            "invariantsClean": True,
        }

    for required in REQUIRED_CASES:
        if required not in cases:
            findings.append(
                {
                    "code": "ERR-PROOF-MISSING-CASE",
                    "detail": f"required case {required!r} missing from log",
                }
            )
    return cases, findings


def build_manifest(
    *,
    log_path: Path,
    repo_root: Path,
    command_line: str,
) -> tuple[dict[str, Any] | None, list[dict[str, str]]]:
    if not log_path.is_file():
        return None, [{"code": "ERR-PROOF-MISSING-LOG", "detail": f"missing log file: {log_path}"}]

    cases, findings = parse_e2e_log(log_path)
    if findings:
        return None, findings

    identities = read_repo_identities(repo_root)
    if identities["cargoLockSha256"] == "missing" or identities["testsRegistrySha256"] == "missing":
        return None, [
            {
                "code": "ERR-PROOF-MISSING-REGISTRY",
                "detail": "Cargo.lock or registries/TESTS.md missing in repo root",
            }
        ]

    ordered_cases = [cases[name] for name in REQUIRED_CASES]
    semantic_fingerprint = sha256_bytes(
        canonical_json_bytes([(c["step"], c["scheduleDigest"], c["seed"], c["workers"]) for c in ordered_cases])
    )
    body: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "family": FAMILY_ID,
        "beadId": BEAD_ID,
        "requiredBefore": REQUIRED_BEFORE,
        "owningLane": OWNING_LANE,
        "commandLine": command_line,
        "identities": identities,
        "logSha256": sha256_bytes(log_path.read_bytes()),
        "caseCount": len(ordered_cases),
        "totalSubcases": sum(c["cases"] for c in ordered_cases),
        "semanticFingerprint": semantic_fingerprint,
        "cases": ordered_cases,
        "verdict": "pass",
    }
    body["manifestDigest"] = sha256_bytes(canonical_json_bytes(body))
    return body, []


def verify_manifest(
    *,
    manifest_path: Path,
    repo_root: Path,
    log_path: Path | None = None,
    compare_manifest_path: Path | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    if not manifest_path.is_file():
        return {
            "ok": False,
            "verdict": "fail",
            "findings": [{"code": "ERR-PROOF-MISSING-MANIFEST", "detail": f"missing {manifest_path}"}],
        }

    raw = manifest_path.read_text(encoding="utf-8")
    if scan_for_secrets(raw):
        findings.append(
            {
                "code": "ERR-PROOF-SECRET-LEAK",
                "detail": "secret sentinel detected in manifest",
            }
        )

    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "verdict": "fail",
            "findings": [{"code": "ERR-PROOF-MALFORMED-MANIFEST", "detail": str(exc)}],
        }

    if not isinstance(manifest, dict):
        return {
            "ok": False,
            "verdict": "fail",
            "findings": [{"code": "ERR-PROOF-MALFORMED-MANIFEST", "detail": "manifest root is not an object"}],
        }

    recorded_digest = manifest.get("manifestDigest")
    body = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    computed_digest = sha256_bytes(canonical_json_bytes(body))
    if recorded_digest != computed_digest:
        findings.append(
            {
                "code": "ERR-PROOF-TAMPERED-DIGEST",
                "detail": f"manifestDigest mismatch: recorded={recorded_digest!r} computed={computed_digest!r}",
            }
        )

    if manifest.get("schema") != SCHEMA_VERSION or manifest.get("family") != FAMILY_ID:
        findings.append(
            {
                "code": "ERR-PROOF-SCHEMA-MISMATCH",
                "detail": f"unexpected schema={manifest.get('schema')!r} family={manifest.get('family')!r}",
            }
        )

    if manifest.get("verdict") != "pass":
        findings.append(
            {
                "code": "ERR-PROOF-SKIPPED-OR-FAILED",
                "detail": f"manifest verdict={manifest.get('verdict')!r}",
            }
        )

    current = read_repo_identities(repo_root)
    ids = manifest.get("identities", {})
    for key in ("toolchain", "cargoLockSha256", "testsRegistrySha256"):
        if ids.get(key) != current.get(key):
            findings.append(
                {
                    "code": "ERR-PROOF-STALE-REGISTRY",
                    "detail": f"{key} mismatch: manifest={ids.get(key)!r} current={current.get(key)!r}",
                }
            )

    case_list = manifest.get("cases", [])
    by_step: dict[str, dict[str, Any]] = {}
    if not isinstance(case_list, list):
        findings.append({"code": "ERR-PROOF-MALFORMED-MANIFEST", "detail": "cases is not a list"})
    else:
        for item in case_list:
            if not isinstance(item, dict) or not isinstance(item.get("step"), str):
                findings.append({"code": "ERR-PROOF-MALFORMED-MANIFEST", "detail": "invalid case entry"})
                continue
            step = item["step"]
            by_step[step] = item
            if item.get("verdict") != "pass":
                findings.append(
                    {
                        "code": "ERR-PROOF-SKIPPED-OR-FAILED",
                        "detail": f"case {step!r} verdict={item.get('verdict')!r}",
                    }
                )
            if item.get("leakedObligations") != 0 or item.get("invariantsClean") is not True:
                findings.append(
                    {
                        "code": "ERR-PROOF-INVARIANT-VIOLATION",
                        "detail": f"case {step!r} non-zero leaks or invariant violation",
                    }
                )

    for required in REQUIRED_CASES:
        if required not in by_step:
            findings.append(
                {
                    "code": "ERR-PROOF-MISSING-CASE",
                    "detail": f"required case {required!r} missing from manifest",
                }
            )

    if log_path is not None:
        if not log_path.is_file():
            findings.append({"code": "ERR-PROOF-MISSING-LOG", "detail": f"missing log {log_path}"})
        else:
            log_digest = sha256_bytes(log_path.read_bytes())
            if log_digest != manifest.get("logSha256"):
                findings.append(
                    {
                        "code": "ERR-PROOF-TAMPERED-DIGEST",
                        "detail": f"logSha256 mismatch: manifest={manifest.get('logSha256')!r} actual={log_digest!r}",
                    }
                )
            _, log_findings = parse_e2e_log(log_path)
            findings.extend(log_findings)

    if compare_manifest_path is not None:
        if not compare_manifest_path.is_file():
            findings.append(
                {
                    "code": "ERR-PROOF-MISSING-MANIFEST",
                    "detail": f"missing compare manifest {compare_manifest_path}",
                }
            )
        else:
            other = json.loads(compare_manifest_path.read_text(encoding="utf-8"))
            if other.get("semanticFingerprint") != manifest.get("semanticFingerprint"):
                findings.append(
                    {
                        "code": "ERR-PROOF-NON-REPRODUCIBLE",
                        "detail": (
                            f"semanticFingerprint diverged across runs: "
                            f"{manifest.get('semanticFingerprint')!r} vs {other.get('semanticFingerprint')!r}"
                        ),
                    }
                )

    return {
        "ok": not findings,
        "verdict": "pass" if not findings else "fail",
        "family": FAMILY_ID,
        "manifestDigest": recorded_digest,
        "semanticFingerprint": manifest.get("semanticFingerprint"),
        "caseCount": len(by_step),
        "findings": findings,
    }


def write_json_atomic(path: Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    tmp.write_bytes(canonical_json_bytes(obj))
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TEST-SCHEDULE-001 proof manifest builder and GATE-020 verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Build content-addressed proof manifest from E2E JSONL log")
    p_build.add_argument("--log", required=True, type=Path)
    p_build.add_argument("--output", required=True, type=Path)
    p_build.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    p_build.add_argument(
        "--command-line",
        default="scripts/e2e/run.sh scripts/e2e/test_schedule_001.sh",
    )

    p_verify = sub.add_parser("verify", help="Verify retained proof manifest fail-closed for GATE-020")
    p_verify.add_argument("--manifest", required=True, type=Path)
    p_verify.add_argument("--log", type=Path, default=None)
    p_verify.add_argument("--compare-manifest", type=Path, default=None)
    p_verify.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])

    args = parser.parse_args(argv)
    if args.cmd == "build":
        manifest, findings = build_manifest(
            log_path=args.log,
            repo_root=args.repo_root,
            command_line=args.command_line,
        )
        if findings or manifest is None:
            print(json.dumps({"ok": False, "verdict": "fail", "findings": findings}, sort_keys=True))
            return 1
        write_json_atomic(args.output, manifest)
        print(
            json.dumps(
                {
                    "ok": True,
                    "verdict": "pass",
                    "manifestPath": str(args.output),
                    "manifestDigest": manifest["manifestDigest"],
                    "semanticFingerprint": manifest["semanticFingerprint"],
                    "caseCount": manifest["caseCount"],
                    "totalSubcases": manifest["totalSubcases"],
                },
                sort_keys=True,
            )
        )
        return 0

    result = verify_manifest(
        manifest_path=args.manifest,
        repo_root=args.repo_root,
        log_path=args.log,
        compare_manifest_path=args.compare_manifest,
    )
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
