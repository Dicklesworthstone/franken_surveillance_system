#!/usr/bin/env python3
"""Anti-Zero-Cargo Proof Theater Checker (`RC-18` / `RC-T01`).

AST-audits qualification, admission, experiment, and lane scripts to reject
synthetic proof theater: any script that emits `"status": "passed"` or
`"verdict": "passed"` into a qualification/admission receipt WITHOUT actually
executing a compiled Rust binary/test (`cargo`, `rustc`, `fss`, `fss-daemon`)
or formal verifier (`lake`, `tlc`) via `subprocess`.

Zero external dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"

COMPILED_EXECUTABLES = (
    "cargo",
    "rustc",
    "lean",
    "elan",
    "lake",
    "tlc",
    "tlc2.TLC",
    "fss-daemon",
    "target/debug/fss",
    "target/release/fss",
    "scripts/qualify.sh",
    "ffmpeg",
    "ffprobe",
)

SUBPROCESS_CALL_NAMES = frozenset({"run", "check_output", "check_call", "Popen", "call"})

RECEIPT_SCRIPT_TOKENS = (
    "qualification",
    "admission",
    "experiment",
    "ql_",
    "gate000",
    "wp0",
    "wp1",
)

# Policy/governance/registry/corpus checkers and shared utility helpers (NOT Rust qualification synthesizers).
INFRASTRUCTURE_EXEMPT = frozenset(
    {
        "qualification_receipt.py",
        "no_zero_cargo_theater_checker.py",
        "claim_proof_bundle_checker.py",
        "manifest_audit.py",
        "capacity_check.py",
        "check-policy.py",
        "frozen_registry_checker.py",
        "seed_requirement_checker.py",
        "evidence_label_validator.py",
        "resilient_cover_model_check.py",
        "public_claim_evaluator.py",
        "ns_4_public_claim_bridge.py",
        "offline_github_unavailable_drill.py",
        "vulnerability_disclosure_workflow.py",
        "secret_leak_scan.py",
        "rust_qual_exec.py",
        "semantic_plane_checker.py",
        "slo_validate.py",
        "repository_manifest_validator.py",
        "source_census_auditor.py",
        "check_hydration_transcript.py",
        "malformed_media_corpus_minimizer.py",
        "sheaf_audit.py",
    }
)


def _extract_string_literals(node: ast.AST) -> list[str]:
    return [
        n.value
        for n in ast.walk(node)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]


def _script_emits_pass_receipt(tree: ast.AST, source_text: str) -> bool:
    """Returns True if the script constructs or writes a passing receipt/verdict dict."""
    lower = source_text.lower()
    mentions_receipt = any(
        k in lower for k in ("receipt", "verdict", "qualification", "admission", "passed")
    )
    if not mentions_receipt:
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k_node, v_node in zip(node.keys, node.values):
                if isinstance(k_node, ast.Constant) and k_node.value in {"status", "verdict"}:
                    v_lits = _extract_string_literals(v_node)
                    if "passed" in v_lits or "pass" in v_lits:
                        return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            s = node.value.replace(" ", "")
            if (
                '"status":"passed"' in s
                or '"verdict":"passed"' in s
                or '"verdict":"pass"' in s
            ):
                return True
    return False


def _uses_lane_runner(tree: ast.AST) -> bool:
    """The shared runner needs a real import, locked argv and both ends of the receipt."""
    imported = any(isinstance(node, ast.Import) and any(
        part.name == "rust_qual_exec" and part.asname is None for part in node.names
    ) for node in ast.iter_child_nodes(tree))
    if not imported:
        return False
    commands = [node.value for node in ast.iter_child_nodes(tree) if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "CARGO_ARGS" for t in node.targets)]
    if len(commands) != 1 or not isinstance(commands[0], ast.List):
        return False
    items = commands[0].elts
    if not all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in items):
        return False
    args = [x.value for x in items]
    if (len(args) < 5 or args[0] not in ("test", "check")
            or args[1:4] != ["--locked", "--offline", "-p"] or not args[4].startswith("fss-")
            or args[0] == "test" and "--lib" not in args):
        return False
    calls = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "rust_qual_exec"):
            continue
        slot = {"run_lane_cargo": 1, "verify_lane_cargo": 2}.get(node.func.attr)
        if (slot is not None and len(node.args) > slot and isinstance(node.args[slot], ast.Name)
                and node.args[slot].id == "CARGO_ARGS"):
            calls.add(node.func.attr)
    return calls == {"run_lane_cargo", "verify_lane_cargo"}


def _script_invokes_compiled_verifier(tree: ast.AST) -> bool:
    """Returns True iff the script actually spawns a compiled Rust/formal/lab-binary verifier subprocess."""
    # A Git or fixture subprocess elsewhere cannot cover a disconnected lane.
    if any(isinstance(n, ast.Name) and n.id in {"CARGO_ARGS", "rust_qual_exec"} for n in ast.walk(tree)):
        return _uses_lane_runner(tree)
    # Collect string constants bound to variables or returned by helper functions (e.g. find_fss_binary).
    assigned_cmds: set[str] = set()
    compiled_helper_fns: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            fn_lits = " ".join(_extract_string_literals(node))
            if any(tok in fn_lits for tok in COMPILED_EXECUTABLES):
                compiled_helper_fns.add(node.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            lits = " ".join(_extract_string_literals(node.value))
            calls_helper = any(
                isinstance(n, ast.Call)
                and (
                    (isinstance(n.func, ast.Name) and n.func.id in compiled_helper_fns)
                    or (isinstance(n.func, ast.Attribute) and n.func.attr in compiled_helper_fns)
                )
                for n in ast.walk(node.value)
            )
            if calls_helper or any(tok in lits for tok in COMPILED_EXECUTABLES):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        assigned_cmds.add(tgt.id)

    literals = " ".join(_extract_string_literals(tree))
    has_compiled_literal_anywhere = any(tok in literals for tok in COMPILED_EXECUTABLES)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        call_name = (
            fn.attr
            if isinstance(fn, ast.Attribute)
            else fn.id
            if isinstance(fn, ast.Name)
            else ""
        )
        if call_name not in SUBPROCESS_CALL_NAMES:
            continue
        lits = " ".join(_extract_string_literals(node))
        if any(tok in lits for tok in COMPILED_EXECUTABLES):
            return True
        for arg in ast.walk(node):
            if isinstance(arg, ast.Name) and arg.id in assigned_cmds:
                return True
            if (
                has_compiled_literal_anywhere
                and isinstance(arg, ast.Name)
                and arg.id in {"cmd", "argv", "command", "fss_bin", "daemon_bin"}
            ):
                return True
    return False


def audit_script(path: Path) -> list[str]:
    """Audits one Python script and returns a list of zero-Cargo theater violations."""
    if path.name in INFRASTRUCTURE_EXEMPT:
        return []
    try:
        source_text = path.read_text(encoding="utf-8")
        tree = ast.parse(source_text, filename=str(path))
    except (OSError, SyntaxError) as exc:
        return [f"{path.name}: unparseable script ({exc})"]

    is_qual_named = any(tok in path.name for tok in RECEIPT_SCRIPT_TOKENS)
    if not (is_qual_named or "qualification-artifacts" in source_text or "receipt" in source_text.lower()):
        return []
    if not _script_emits_pass_receipt(tree, source_text):
        return []

    if _script_invokes_compiled_verifier(tree):
        return []

    return [
        f"{path.name}: zero-Cargo proof theater — emits 'passed' qualification/receipt status "
        "without executing any compiled Rust binary/test (cargo/rustc/fss) or formal verifier (lake/tlc)"
    ]


def audit_directory(scripts_dir: Path) -> dict[str, Any]:
    findings: list[str] = []
    scanned = 0
    for path in sorted(scripts_dir.glob("*.py")):
        scanned += 1
        findings.extend(audit_script(path))
    return {
        "auditKind": "no_zero_cargo_theater_audit_v1",
        "scriptsDir": scripts_dir.as_posix(),
        "scannedScripts": scanned,
        "violationCount": len(findings),
        "violations": findings,
        "status": "passed" if not findings else "failed",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit scripts for zero-Cargo proof theater.")
    parser.add_argument("--scripts-dir", type=Path, default=SCRIPTS_DIR)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = audit_directory(args.scripts_dir)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif report["violationCount"] == 0:
        print(
            f"no_zero_cargo_theater_checker: OK ({report['scannedScripts']} scripts scanned, 0 violations)"
        )
    else:
        print(
            f"no_zero_cargo_theater_checker: FAILED ({report['violationCount']} zero-Cargo proof theater violations):",
            file=sys.stderr,
        )
        for v in report["violations"]:
            print(f"  - {v}", file=sys.stderr)
    return 0 if report["violationCount"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
