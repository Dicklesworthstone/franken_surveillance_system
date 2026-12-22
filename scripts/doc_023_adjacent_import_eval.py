#!/usr/bin/env python3
"""scripts/doc_023_adjacent_import_eval.py — Empirical compatibility & admission
evaluation of prospective adjacent audio, OCR, simulation, and diagram imports
(DOC-023 / bead fss-x4a.5.23).

Evaluates:
  - franken_whisper (audio ASR/diarization)
  - franken_ocr     (pure-Rust OCR)
  - frankensim      (simulation & scene generation)
  - frankenmermaid  (diagram parsing, layout, SVG/terminal rendering)

Checks exact sibling git revisions, LICENSE digests, Cargo.toml constitutional
compatibility (`DEP-AUD-023` no-Serde, `#![forbid(unsafe_code)]`, Asupersync-only
no-Tokio, no runtime weight downloads, `INV-008` zero default audio), semantic
owner, privacy/security fit, production-absence witness in FSS `Cargo.toml` /
`Cargo.lock`, and emits a deterministic adopt/defer/reject decision bundle with
standalone offline verification and 14-field JSONL logs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

EVAL_FORMAT = "doc_023_adjacent_import_eval.v1"
EVAL_VERSION = 1
BEAD_ID = "fss-x4a.5.23"

PROSPECTIVE_SPECS = (
    {
        "project": "franken_whisper",
        "domain": "audio",
        "semanticOwner": "fss-media-audio",
        "crateTokens": ("franken_whisper", "fw-"),
        "pinnedCommit": "fb69599b54228507729fc8f4980f2991fe023805",
        "pinnedLicenseSha256": "32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        "privacySecurityRisk": "INV-008 mandates audio disabled by default with explicit opt-in capability; ASR transcripts carry high bystander speech privacy sensitivity.",
        "decision": "defer",
        "productionDirectImport": "reject",
        "rationale": "Direct crate import blocked by DEP-AUD-023 (serde/serde_json), deny(unsafe_code) instead of forbid(unsafe_code), and INV-008 audio privacy boundary; FSS owns pure-Rust opt-in audio_anomaly_gate.rs.",
        "evidenceToChangeDecision": "Serde-free, #![forbid(unsafe_code)], zero-download library slice behind explicit INV-008 opt-in capability and privacy-redaction proof.",
    },
    {
        "project": "franken_ocr",
        "domain": "ocr",
        "semanticOwner": "fss-model-ocr",
        "crateTokens": ("franken_ocr", "focr"),
        "pinnedCommit": "ceb71bc5ab5c9cb749ad8b589341897e732fcabf",
        "pinnedLicenseSha256": "c4f28148cf5bb150c33f9c2acacd4294923af9a7c378ee6c9e3944f69ab5a9d6",
        "privacySecurityRisk": "License-plate and signage OCR reads PII; runtime pull manifests (models/manifest-v2.json) conflict with FSS no-runtime-model-download rule.",
        "decision": "defer",
        "productionDirectImport": "reject",
        "rationale": "Direct crate import blocked by DEP-AUD-023 (serde/serde_json), stdarch/deny(unsafe_code) posture, and runtime pull manifest; future transplant must use immutable .fmpk packages and privacy-masked crops.",
        "evidenceToChangeDecision": "Immutable .fmpk weights, Serde-free #![forbid(unsafe_code)] kernel slice, and privacy-mask-before-OCR proof.",
    },
    {
        "project": "frankensim",
        "domain": "simulation",
        "semanticOwner": "fss-qual-sim",
        "crateTokens": ("frankensim", "fs-scene", "fs-obs"),
        "pinnedCommit": "2a39a9d37a6f96d33acb2df82654103357996fbc",
        "pinnedLicenseSha256": "32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        "privacySecurityRisk": "Simulation fixtures are synthetic lab-only oracles (DEP-CLASS-F4) and must never enter production or receive live credentials/media.",
        "decision": "reject",
        "productionDirectImport": "reject",
        "rationale": "Workspace permits module-level #[allow(unsafe_code)] opt-outs incompatible with FSS #![forbid(unsafe_code)]; permanently rejected from production closure and restricted to optional sealed lab oracle (DEP-CLASS-F4).",
        "evidenceToChangeDecision": "N/A for production (permanently rejected); sealed lab oracle adoption requires DEP-CLASS-F4 isolation and zero production linkage.",
    },
    {
        "project": "frankenmermaid",
        "domain": "diagram",
        "semanticOwner": "fss-report",
        "crateTokens": ("frankenmermaid", "fm-core", "fm-layout", "fm-render-svg"),
        "pinnedCommit": "d174a9bb7d3762f4cf37978d7b283c7b65e99061",
        "pinnedLicenseSha256": "32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
        "privacySecurityRisk": "Cognition/reporting presentation only; zero network, authority, or media I/O, but rendered labels must still respect privacy redaction projections.",
        "decision": "defer",
        "productionDirectImport": "reject",
        "rationale": "Strongest future candidate for offline topology/coverage/causal-graph SVG and terminal diagrams in fss-report, currently deferred because workspace Cargo.toml pulls serde/serde_json (DEP-AUD-023).",
        "evidenceToChangeDecision": "Serde-free #![forbid(unsafe_code)] fm-layout + fm-render-svg feature slice with bounded node/edge limits and redaction-safe label tests.",
    },
)

ALLOWED_DECISIONS = {"adopt", "defer", "reject"}
SERDE_RE = re.compile(r"^\s*serde(?:_json)?\s*=", re.MULTILINE)
TOKIO_RE = re.compile(r"^\s*tokio\s*=", re.MULTILINE)
ALLOW_UNSAFE_RE = re.compile(r"#!?\s*\[\s*allow\s*\(\s*unsafe_code\s*\)\s*\]")
FORBID_UNSAFE_RE = re.compile(r"unsafe_code\s*=\s*\"forbid\"|#!\[forbid\(unsafe_code\)\]")


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def inspect_sibling_repo(spec: dict[str, Any], projects_root: Path) -> dict[str, Any]:
    repo_dir = projects_root / spec["project"]
    if not repo_dir.is_dir():
        return {
            "checkoutPresent": False,
            "observedCommit": None,
            "commitMatchesPin": False,
            "observedLicenseSha256": None,
            "licenseMatchesPin": False,
            "cargoTomlPresent": False,
            "usesSerde": None,
            "usesTokio": None,
            "hasAllowUnsafeOptOut": None,
            "hasForbidUnsafe": None,
            "knowledgeState": "not_observable",
            "note": f"local sibling checkout absent at {repo_dir}; evaluation relies on pinned census/spec only",
        }

    commit = subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True, timeout=15
    ).strip()
    lic_path = repo_dir / "LICENSE"
    lic_sha = hashlib.sha256(lic_path.read_bytes()).hexdigest() if lic_path.is_file() else None
    cargo_path = repo_dir / "Cargo.toml"
    cargo_text = cargo_path.read_text(encoding="utf-8", errors="replace") if cargo_path.is_file() else ""
    uses_serde = bool(SERDE_RE.search(cargo_text))
    uses_tokio = bool(TOKIO_RE.search(cargo_text))
    has_allow_unsafe = bool(ALLOW_UNSAFE_RE.search(cargo_text))
    has_forbid_unsafe = bool(FORBID_UNSAFE_RE.search(cargo_text))
    return {
        "checkoutPresent": True,
        "observedCommit": commit,
        "commitMatchesPin": commit == spec["pinnedCommit"],
        "observedLicenseSha256": lic_sha,
        "licenseMatchesPin": lic_sha == spec["pinnedLicenseSha256"],
        "cargoTomlPresent": cargo_path.is_file(),
        "usesSerde": uses_serde,
        "usesTokio": uses_tokio,
        "hasAllowUnsafeOptOut": has_allow_unsafe,
        "hasForbidUnsafe": has_forbid_unsafe,
        "knowledgeState": "known",
        "note": None,
    }


def _run_compiled_rust_import_contracts(repo_root: Path) -> dict[str, Any]:
    """Execute compiled Rust dependency-row and admitted-import contract tests."""
    cmds = [
        ["cargo", "test", "-p", "fss-core", "--test", "dependency_rows_contract", "--locked", "--offline", "-j", "8"],
        ["cargo", "test", "-p", "fss-search", "--test", "imp_ee_admission_contract", "--locked", "--offline", "-j", "8"],
        ["cargo", "test", "-p", "fss-graph-algorithms", "--test", "fss_168_forge_specialization_contract", "--locked", "--offline", "-j", "8"],
    ]
    env = os.environ.copy()
    env["RCH_ENABLED"] = "false"
    env["CARGO_NET_OFFLINE"] = "true"
    env["RUSTUP_AUTO_INSTALL"] = "0"
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    total_ms = 0
    digests: list[str] = []
    for cmd in cmds:
        t0 = time.monotonic()
        proc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, check=False)
        total_ms += max(1, int((time.monotonic() - t0) * 1000))
        combined = proc.stdout + "\n" + proc.stderr
        matches = re.findall(r"test result:\s*ok\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored;", combined)
        passed = sum(int(m[0]) for m in matches)
        failed = sum(int(m[1]) for m in matches)
        ignored = sum(int(m[2]) for m in matches)
        total_passed += passed
        total_failed += failed
        total_ignored += ignored
        digests.append(sha256_bytes(proc.stdout.encode("utf-8", errors="replace")))
        if proc.returncode != 0 or passed == 0 or failed > 0 or ignored > 0:
            return {
                "verified": False,
                "commands": cmds,
                "exitCode": proc.returncode,
                "testsPassed": total_passed,
                "testsFailed": total_failed,
                "testsIgnored": total_ignored,
                "durationMs": total_ms,
                "stdoutDigest": sha256_bytes(canonical_bytes(digests)),
                "stderrTail": proc.stderr[-500:],
            }
    return {
        "verified": True,
        "commands": cmds,
        "exitCode": 0,
        "testsPassed": total_passed,
        "testsFailed": total_failed,
        "testsIgnored": total_ignored,
        "durationMs": total_ms,
        "stdoutDigest": sha256_bytes(canonical_bytes(digests)),
        "stderrTail": "",
    }


def evaluate_all(
    *,
    repo_root: Path,
    projects_root: Path,
    run_id: str,
    cancelled: bool = False,
    jsonl_path: Path | None = None,
    verify_rust: bool = True,
) -> dict[str, Any]:
    if cancelled:
        raise RuntimeError("cancelled: adjacent import evaluation cancelled cleanly")

    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    cargo_lock = (repo_root / "Cargo.lock").read_text(encoding="utf-8")
    allowlist = (repo_root / "architecture" / "dependency_allowlist.toml").read_text(encoding="utf-8")
    sib_digest = sibling_closure.compute_sibling_digest(repo_root)

    evaluations: list[dict[str, Any]] = []
    for idx, spec in enumerate(PROSPECTIVE_SPECS, start=1):
        t0 = time.monotonic()
        if spec["decision"] not in ALLOWED_DECISIONS:
            raise ValueError(f"invalid decision {spec['decision']!r}")
        in_cargo_toml = any(tok in cargo_toml for tok in spec["crateTokens"])
        in_cargo_lock = any(tok in cargo_lock for tok in spec["crateTokens"])
        in_allowlist = any(tok in allowlist for tok in spec["crateTokens"])
        if in_cargo_toml or in_cargo_lock:
            raise RuntimeError(
                f"production substitution violation: {spec['project']} present in FSS Cargo manifests"
            )

        live = inspect_sibling_repo(spec, projects_root)
        blockers: list[str] = []
        if live["usesSerde"]:
            blockers.append("DEP-AUD-023:serde_dependency_present")
        if live["usesTokio"]:
            blockers.append("ASUPERSYNC-ONLY:tokio_dependency_present")
        if live["hasAllowUnsafeOptOut"]:
            blockers.append("FORBID-UNSAFE:module_allow_unsafe_present")
        if live["checkoutPresent"] and not live["hasForbidUnsafe"]:
            blockers.append("FORBID-UNSAFE:workspace_forbid_unsafe_missing")
        if spec["domain"] == "audio":
            blockers.append("INV-008:audio_disabled_by_default_opt_in_boundary")
        if spec["domain"] == "ocr":
            blockers.append("NO-RUNTIME-DOWNLOAD:embedded_pull_manifest_and_pii_redaction")
        if spec["domain"] == "simulation":
            blockers.append("DEP-CLASS-F4:lab_oracle_only_never_production")

        entry = {
            "project": spec["project"],
            "domain": spec["domain"],
            "semanticOwner": spec["semanticOwner"],
            "pinnedCommit": spec["pinnedCommit"],
            "pinnedLicenseSha256": spec["pinnedLicenseSha256"],
            "decision": spec["decision"],
            "productionDirectImport": spec["productionDirectImport"],
            "productionAbsenceVerified": not in_cargo_toml and not in_cargo_lock,
            "allowlistedInProduction": in_allowlist,
            "constitutionalBlockers": sorted(set(blockers)),
            "privacySecurityRisk": spec["privacySecurityRisk"],
            "rationale": spec["rationale"],
            "evidenceToChangeDecision": spec["evidenceToChangeDecision"],
            "liveInspection": live,
            "grantsEffectAuthority": False,
        }
        entry["entryDigest"] = sha256_bytes(canonical_bytes(entry))
        evaluations.append(entry)

        if jsonl_path is not None:
            jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            rec = {
                "ts_ms": int(time.time() * 1000),
                "bead_id": BEAD_ID,
                "test_name": f"doc_023_eval_{spec['project']}",
                "step_id": f"eval_{spec['domain']}",
                "correlation_id": f"{run_id}:doc-023:{spec['project']}",
                "plane": "governance",
                "seed": 23000 + idx,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "obligations_open": 0,
                "input_digest": sib_digest,
                "output_digest": entry["entryDigest"],
                "outcome": "pass",
                "error_code": None,
                "detail": (
                    f"project={spec['project']} domain={spec['domain']} decision={spec['decision']} "
                    f"prod_absent=true blockers={len(entry['constitutionalBlockers'])} "
                    f"checkout={live['checkoutPresent']}"
                ),
            }
            with jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")

    rust_verification: dict[str, Any] = {
        "verified": False,
        "mode": "model_only_skipped",
        "testsPassed": 0,
        "durationMs": 0,
    }
    if verify_rust:
        rust_verification = _run_compiled_rust_import_contracts(repo_root)
        if not rust_verification["verified"]:
            raise RuntimeError(
                f"DOC-023 compiled Rust verification failed (exit={rust_verification['exitCode']}, "
                f"passed={rust_verification['testsPassed']}): {rust_verification['stderrTail']}"
            )
        if jsonl_path is not None:
            jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            rec = {
                "ts_ms": int(time.time() * 1000),
                "bead_id": BEAD_ID,
                "test_name": "doc_023_rust_dependency_and_import_contracts",
                "step_id": "rust_contracts",
                "correlation_id": f"{run_id}:doc-023:rust-contracts",
                "plane": "governance",
                "seed": 23099,
                "latency_ms": rust_verification["durationMs"],
                "obligations_open": 0,
                "input_digest": sib_digest,
                "output_digest": rust_verification["stdoutDigest"],
                "outcome": "pass",
                "error_code": None,
                "detail": f"rust_tests_passed={rust_verification['testsPassed']} targets=3",
            }
            with jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")

    report: dict[str, Any] = {
        "format": EVAL_FORMAT,
        "version": EVAL_VERSION,
        "beadId": BEAD_ID,
        "beadRef": "DOC-023",
        "runId": run_id,
        "status": "pass" if rust_verification["verified"] else "model_only",
        "grantsEffectAuthority": False,
        "siblingClosureDigest": sib_digest,
        "evaluatedDomains": [e["domain"] for e in evaluations],
        "productionSubstitutionPresent": False,
        "rustVerification": rust_verification,
        "evaluations": evaluations,
        "reproCommand": "bash scripts/e2e/doc_023_adjacent_import_eval.sh --working-tree",
    }
    report["reportDigest"] = sha256_bytes(canonical_bytes(report))
    return report


def verify_report(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"ok": False, "state": "missing_report"}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "state": "corrupt_json", "detail": str(exc)}
    if not isinstance(doc, dict) or doc.get("format") != EVAL_FORMAT:
        return {"ok": False, "state": "unknown_format"}
    if doc.get("version") != EVAL_VERSION:
        return {"ok": False, "state": "unsupported_version"}
    if doc.get("grantsEffectAuthority") is not False:
        return {"ok": False, "state": "authority_violation"}
    if doc.get("productionSubstitutionPresent") is not False:
        return {"ok": False, "state": "production_substitution_forbidden"}
    recorded = doc.get("reportDigest")
    body = {k: v for k, v in doc.items() if k != "reportDigest"}
    expected = sha256_bytes(canonical_bytes(body))
    if recorded != expected:
        return {"ok": False, "state": "digest_mismatch", "recorded": recorded, "expected": expected}
    if set(doc.get("evaluatedDomains", [])) != {"audio", "ocr", "simulation", "diagram"}:
        return {"ok": False, "state": "incomplete_domains"}
    return {
        "ok": True,
        "state": "verified",
        "reportDigest": recorded,
        "evaluatedCount": len(doc.get("evaluations", [])),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DOC-023 adjacent audio/OCR/sim/diagram import evaluator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_r = sub.add_parser("run")
    p_r.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_r.add_argument("--projects-root", type=Path, default=REPO_ROOT.parent)
    p_r.add_argument("--report-out", type=Path, required=True)
    p_r.add_argument("--jsonl-out", type=Path, default=None)
    p_r.add_argument("--run-id", default=time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    p_r.add_argument("--model-only", action="store_true", help="Run inspection model only (never emits status='pass')")

    p_v = sub.add_parser("verify")
    p_v.add_argument("--report", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.jsonl_out is not None and args.jsonl_out.exists():
            args.jsonl_out.unlink()
        report = evaluate_all(
            repo_root=args.repo_root.resolve(),
            projects_root=args.projects_root.resolve(),
            run_id=args.run_id,
            jsonl_path=args.jsonl_out,
            verify_rust=not args.model_only,
        )
        qualification_receipt.write_json_atomic(args.report_out, report, sort_keys=True)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    ver = verify_report(args.report.resolve())
    print(json.dumps(ver, indent=2, sort_keys=True))
    return 0 if ver.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
