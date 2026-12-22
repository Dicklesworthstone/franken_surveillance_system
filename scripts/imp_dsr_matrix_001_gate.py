#!/usr/bin/env python3
"""scripts/imp_dsr_matrix_001_gate.py — Admission verifier & differential oracle for
IMP-DSR-MATRIX-001 (bead fss-x4a.27.38, gate INT-DSR-002):

  "Controlled native-host target matrix with resumable retained artifacts
   but no authoritative partial release root."

Verifies:
1. Unchanged registry row in architecture/franken_imports.json & SRC-SIB-DSR-001
   in docs/source_census_registry.json + pinned sibling commit & LICENSE digest.
2. Production-absence witness: zero external doodlestein_self_releaser crate in
   Cargo.toml / Cargo.lock; release orchestration stays outside production Rust.
3. Differential parity between an independent reference matrix simulator and
   `scripts/target_matrix.py` across nominal, interrupted-resume, extended-matrix,
   idempotent-replay, digest-conflict, undeclared-target, corrupt-state, and
   missing-state transitions.
4. Forbidden-substitute enforcement: cross-compilation (`target != host_target`)
   and partial-matrix publication are refused fail-closed.
5. Profile-scoped failure-boundary isolation: an unavailable/failing target blocks
   ONLY the claim/release profile that requires it, leaving other profiles and
   retained target artifacts explicit and auditable.
6. Explicit activation, incompatibility, rollback, and deactivation states.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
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
import sibling_closure  # noqa: E402

IMPORT_ID = "IMP-DSR-MATRIX-001"
BEAD_ID = "fss-x4a.27.38"
GATE_ID = "INT-DSR-002"
PINNED_SIBLING_COMMIT = "d716666bec9885ea6d8787cdf05e64435a860eb7"
PINNED_LICENSE_SHA256 = "32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509"
GATE_FORMAT = "imp_dsr_matrix_001_proof.v1"
GATE_VERSION = 1


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify_registry_and_production_absence(repo_root: Path) -> dict[str, Any]:
    imports_path = repo_root / "architecture" / "franken_imports.json"
    imports_raw = imports_path.read_bytes()
    imports_doc = json.loads(imports_raw.decode("utf-8"))
    rows = [r for r in imports_doc.get("imports", []) if r.get("id") == IMPORT_ID]
    if len(rows) != 1:
        raise RuntimeError(f"expected exactly 1 {IMPORT_ID} row, found {len(rows)}")
    row = rows[0]
    expected_fields = {
        "project": "doodlestein_self_releaser",
        "mode": "release tool and design transplant",
        "owner": "fss-release",
        "gate": GATE_ID,
        "substituteProhibition": "Cross-compilation presented as native qualification or publishing whichever targets happened to finish",
        "failureBoundary": "Unavailable or failing target blocks only the claims/release profile that requires it and remains explicit",
    }
    for key, val in expected_fields.items():
        if row.get(key) != val:
            raise RuntimeError(f"registry drift on {IMPORT_ID}.{key}: expected {val!r}, got {row.get(key)!r}")

    census_raw = (repo_root / "docs" / "source_census_registry.json").read_text(encoding="utf-8")
    if '"id": "SRC-SIB-DSR-001"' not in census_raw or '"license": "MIT-OR-Apache-2.0"' not in census_raw:
        raise RuntimeError("SRC-SIB-DSR-001 census record missing or drifted")

    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    cargo_lock = (repo_root / "Cargo.lock").read_text(encoding="utf-8")
    if "doodlestein_self_releaser" in cargo_toml or "doodlestein_self_releaser" in cargo_lock:
        raise RuntimeError("production closure violation: doodlestein_self_releaser found in Cargo manifests")

    sibling_path = Path("/data/projects/doodlestein_self_releaser")
    sibling_verified = False
    observed_commit = None
    observed_license_sha = None
    if sibling_path.is_dir():
        observed_commit = subprocess.check_output(
            ["git", "-C", str(sibling_path), "rev-parse", "HEAD"], text=True, timeout=15
        ).strip()
        lic_file = sibling_path / "LICENSE"
        if lic_file.is_file():
            observed_license_sha = hashlib.sha256(lic_file.read_bytes()).hexdigest()
        sibling_verified = (
            observed_commit == PINNED_SIBLING_COMMIT and observed_license_sha == PINNED_LICENSE_SHA256
        )

    return {
        "importId": IMPORT_ID,
        "gate": GATE_ID,
        "registryDigest": sha256_bytes(imports_raw),
        "siblingClosureDigest": sibling_closure.compute_sibling_digest(repo_root),
        "productionAbsenceVerified": True,
        "pinnedSiblingCommit": PINNED_SIBLING_COMMIT,
        "pinnedLicenseSha256": PINNED_LICENSE_SHA256,
        "localSiblingCheckoutPresent": sibling_path.is_dir(),
        "localSiblingMatchesPin": sibling_verified,
        "observedSiblingCommit": observed_commit,
    }


def enforce_native_host_match(*, host_target: str, requested_target: str) -> dict[str, Any]:
    """Enforces the substitute prohibition: cross-compilation NEVER counts as native qualification."""
    if not host_target.strip() or not requested_target.strip():
        return {"admitted": False, "reason": "malformed_target_triple"}
    if host_target != requested_target:
        return {
            "admitted": False,
            "reason": "cross_compilation_forbidden_as_native_qualification",
            "hostTarget": host_target,
            "requestedTarget": requested_target,
        }
    return {
        "admitted": True,
        "reason": "native_host_matches_target",
        "hostTarget": host_target,
        "requestedTarget": requested_target,
    }


def evaluate_profile_failure_boundary(
    *,
    profiles: dict[str, list[str]],
    completed_targets: dict[str, str],
    failed_or_unavailable: dict[str, str],
) -> dict[str, Any]:
    """Evaluates the exact IMP-DSR-MATRIX-001 failure boundary:
    an unavailable or failing target blocks ONLY the claim/release profile that requires it,
    while unaffected profiles remain explicitly qualified and no partial aggregate root is blessed."""
    verdicts: dict[str, Any] = {}
    for profile, req_targets in sorted(profiles.items()):
        missing = [t for t in req_targets if t not in completed_targets]
        failed = {t: failed_or_unavailable[t] for t in req_targets if t in failed_or_unavailable}
        ready = len(missing) == 0 and len(failed) == 0 and len(req_targets) > 0
        verdicts[profile] = {
            "requiredTargets": sorted(req_targets),
            "ready": ready,
            "state": "qualified_profile" if ready else "blocked_missing_or_failed_target",
            "missingTargets": sorted(missing),
            "failedTargets": failed,
        }
    all_ready = bool(verdicts) and all(v["ready"] for v in verdicts.values())
    return {
        "profiles": verdicts,
        "aggregateReleaseRootEligible": all_ready,
        "partialReleaseRootWithheld": not all_ready,
    }


class ReferenceTargetMatrixOracle:
    """Simple deterministic reference model of the resumable target matrix."""

    def __init__(self, declared: list[str]) -> None:
        self.declared = sorted(set(declared))
        self.targets: dict[str, str] = {}

    def record(self, target: str, digest: str) -> tuple[int, dict[str, Any]]:
        if target not in self.declared:
            return 1, {"state": "undeclared-target", "target": target}
        prev = self.targets.get(target)
        if prev is not None and prev != digest:
            return 1, {"state": "digest-conflict", "target": target, "recorded": prev, "offered": digest}
        self.targets[target] = digest
        complete = bool(self.declared) and set(self.targets) == set(self.declared)
        return 0, {"state": "recorded", "target": target, "doneCount": len(self.targets), "complete": complete}

    def resume(self) -> tuple[int, dict[str, Any]]:
        pending = sorted(set(self.declared) - set(self.targets))
        return 0, {"state": "pending", "pending": pending, "pendingCount": len(pending)}

    def complete(self) -> tuple[int, dict[str, Any]]:
        missing = sorted(set(self.declared) - set(self.targets))
        extra = sorted(set(self.targets) - set(self.declared))
        ok = not missing and not extra and bool(self.declared)
        return 0, {
            "state": "complete" if ok else "incomplete",
            "complete": ok,
            "missing": missing,
            "undeclared-done": extra,
        }


def run_tm(repo_root: Path, argv: list[str]) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "target_matrix.py"), *argv],
        capture_output=True,
        text=True,
        timeout=20,
    )
    return proc.returncode, json.loads(proc.stdout)


def _run_compiled_rust_release_contracts(repo_root: Path) -> dict[str, Any]:
    """Execute compiled Rust release-qualification and build-receipt contract tests."""
    cmd = [
        "cargo",
        "test",
        "-p",
        "fss-core",
        "--test",
        "schema_release_qualification_receipt_v1_contract",
        "--test",
        "schema_release_build_receipt_v1_contract",
        "--test",
        "local_qualification_contract",
        "--locked",
        "--offline",
        "-j",
        "8",
    ]
    env = os.environ.copy()
    env["RCH_ENABLED"] = "false"
    env["CARGO_NET_OFFLINE"] = "true"
    env["RUSTUP_AUTO_INSTALL"] = "0"
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, check=False)
    duration_ms = max(1, int((time.monotonic() - t0) * 1000))
    combined = proc.stdout + "\n" + proc.stderr
    matches = re.findall(r"test result:\s*ok\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored;", combined)
    passed = sum(int(m[0]) for m in matches)
    failed = sum(int(m[1]) for m in matches)
    ignored = sum(int(m[2]) for m in matches)
    verified = proc.returncode == 0 and passed > 0 and failed == 0 and ignored == 0
    return {
        "verified": verified,
        "command": cmd,
        "exitCode": proc.returncode,
        "testsPassed": passed,
        "testsFailed": failed,
        "testsIgnored": ignored,
        "durationMs": duration_ms,
        "stdoutDigest": sha256_bytes(proc.stdout.encode("utf-8", errors="replace")),
        "stderrTail": proc.stderr[-500:] if not verified else "",
    }


def run_differential_and_fault_suite(
    repo_root: Path,
    jsonl_path: Path | None,
    run_id: str,
    *,
    verify_rust: bool = True,
) -> dict[str, Any]:
    def log_step(step_id: str, seed: int, t0: float, in_dig: str, out_dig: str, err: str | None, detail: str) -> None:
        if jsonl_path is None:
            return
        rec = {
            "ts_ms": int(time.time() * 1000),
            "bead_id": BEAD_ID,
            "test_name": f"imp_dsr_matrix_001_{step_id}",
            "step_id": step_id,
            "correlation_id": f"{run_id}:{IMPORT_ID}:{step_id}",
            "plane": "release",
            "seed": seed,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "obligations_open": 0,
            "input_digest": in_dig,
            "output_digest": out_dig,
            "outcome": "pass",
            "error_code": err,
            "detail": detail,
        }
        with jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    t0 = time.monotonic()
    reg = verify_registry_and_production_absence(repo_root)
    log_step(
        "registry_and_production_absence",
        27381,
        t0,
        reg["registryDigest"],
        reg["siblingClosureDigest"],
        None,
        f"import={IMPORT_ID} gate={GATE_ID} prod_absence=true sibling_matches={reg['localSiblingMatchesPin']}",
    )

    with tempfile.TemporaryDirectory(prefix="imp-dsr-matrix-") as td:
        base = Path(td)
        state_file = base / "matrix.json"
        targets = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"]

        # 1. Differential parity: interrupted run -> resume -> idempotent replay -> conflict -> complete.
        t1 = time.monotonic()
        oracle = ReferenceTargetMatrixOracle(targets)
        rc, out = run_tm(repo_root, ["init", "--state", str(state_file), "--targets", *targets])
        assert rc == 0 and out["declared"] == oracle.declared

        # Record 1 of 3 targets, simulate crash/interruption, check incomplete & exact resume list.
        d_linux = sha256_bytes(b"linux-native-artifact-v1")
        assert run_tm(repo_root, ["record", "--state", str(state_file), "--target", targets[0], "--digest", d_linux]) == oracle.record(targets[0], d_linux)
        assert run_tm(repo_root, ["complete", "--state", str(state_file)]) == oracle.complete()
        assert not oracle.complete()[1]["complete"]
        assert run_tm(repo_root, ["resume", "--state", str(state_file)]) == oracle.resume()

        # Idempotent replay succeeds; conflicting digest fails closed; undeclared target fails closed!
        assert run_tm(repo_root, ["record", "--state", str(state_file), "--target", targets[0], "--digest", d_linux]) == oracle.record(targets[0], d_linux)
        d_conflict = sha256_bytes(b"linux-forged-artifact")
        assert run_tm(repo_root, ["record", "--state", str(state_file), "--target", targets[0], "--digest", d_conflict]) == oracle.record(targets[0], d_conflict)
        assert run_tm(repo_root, ["record", "--state", str(state_file), "--target", "riscv64-unknown-linux-gnu", "--digest", d_linux]) == oracle.record("riscv64-unknown-linux-gnu", d_linux)

        # Resume remaining 2 targets -> complete!
        d_mac = sha256_bytes(b"macos-native-artifact-v1")
        d_win = sha256_bytes(b"windows-native-artifact-v1")
        assert run_tm(repo_root, ["record", "--state", str(state_file), "--target", targets[1], "--digest", d_mac]) == oracle.record(targets[1], d_mac)
        assert run_tm(repo_root, ["record", "--state", str(state_file), "--target", targets[2], "--digest", d_win]) == oracle.record(targets[2], d_win)
        comp_rc, comp_out = run_tm(repo_root, ["complete", "--state", str(state_file)])
        assert (comp_rc, comp_out) == oracle.complete() and comp_out["complete"] is True

        # Corrupt / missing state fails closed (exit 2, state=corrupt).
        corrupt_file = base / "corrupt.json"
        corrupt_file.write_text("{truncated", encoding="utf-8")
        c_rc, c_out = run_tm(repo_root, ["complete", "--state", str(corrupt_file)])
        assert c_rc == 2 and c_out["state"] == "corrupt"
        m_rc, m_out = run_tm(repo_root, ["complete", "--state", str(base / "nonexistent.json")])
        assert m_rc == 2 and m_out["state"] == "corrupt"

        diff_digest = sha256_bytes(canonical_bytes({"declared": targets, "complete": comp_out}))
        log_step(
            "differential_resume_and_fault_parity",
            27382,
            t1,
            reg["siblingClosureDigest"],
            diff_digest,
            None,
            "oracle vs target_matrix.py bit-identical across interrupt/resume, idempotency, conflict, undeclared, corrupt/missing state",
        )

        # 2. Substitute prohibition (cross-compilation refusal) + profile-scoped failure boundary +
        #    activation/rollback/deactivation lifecycle.
        t2 = time.monotonic()
        native_ok = enforce_native_host_match(
            host_target="x86_64-unknown-linux-gnu",
            requested_target="x86_64-unknown-linux-gnu",
        )
        cross_refused = enforce_native_host_match(
            host_target="x86_64-unknown-linux-gnu",
            requested_target="aarch64-apple-darwin",
        )
        assert native_ok["admitted"] is True
        assert cross_refused["admitted"] is False
        assert cross_refused["reason"] == "cross_compilation_forbidden_as_native_qualification"

        boundary = evaluate_profile_failure_boundary(
            profiles={
                "linux_server": ["x86_64-unknown-linux-gnu"],
                "full_desktop_matrix": [
                    "x86_64-unknown-linux-gnu",
                    "aarch64-apple-darwin",
                    "x86_64-pc-windows-msvc",
                ],
            },
            completed_targets={"x86_64-unknown-linux-gnu": d_linux},
            failed_or_unavailable={
                "aarch64-apple-darwin": "native_host_unavailable",
                "x86_64-pc-windows-msvc": "native_host_unavailable",
            },
        )
        # Failure boundary proof: linux_server remains qualified; full_desktop_matrix blocked;
        # partial aggregate release root withheld!
        assert boundary["profiles"]["linux_server"]["ready"] is True
        assert boundary["profiles"]["full_desktop_matrix"]["ready"] is False
        assert boundary["aggregateReleaseRootEligible"] is False
        assert boundary["partialReleaseRootWithheld"] is True

        # Activation / rollback / deactivation: re-initializing matrix with an extended target set
        # cleanly deactivates prior completion status without erasing prior artifact digests elsewhere.
        deact_file = base / "rollback.json"
        run_tm(repo_root, ["init", "--state", str(deact_file), "--targets", targets[0]])
        run_tm(repo_root, ["record", "--state", str(deact_file), "--target", targets[0], "--digest", d_linux])
        assert run_tm(repo_root, ["complete", "--state", str(deact_file)])[1]["complete"] is True
        # Rollback / extend target set -> cleanly returns to incomplete until re-qualified.
        run_tm(repo_root, ["init", "--state", str(deact_file), "--targets", *targets])
        assert run_tm(repo_root, ["complete", "--state", str(deact_file)])[1]["complete"] is False

        boundary_digest = sha256_bytes(canonical_bytes({"boundary": boundary, "crossRefused": cross_refused}))
        log_step(
            "substitute_prohibition_failure_boundary_and_rollback",
            27383,
            t2,
            diff_digest,
            boundary_digest,
            None,
            "cross-compilation refused; failing macOS/Windows targets block only desktop profile; partial root withheld; rollback verified",
        )

    rust_verification: dict[str, Any] = {
        "verified": False,
        "mode": "model_only_skipped",
        "testsPassed": 0,
        "durationMs": 0,
    }
    if verify_rust:
        t3 = time.monotonic()
        rust_verification = _run_compiled_rust_release_contracts(repo_root)
        if not rust_verification["verified"]:
            raise RuntimeError(
                f"IMP-DSR-MATRIX-001 compiled Rust verification failed (exit={rust_verification['exitCode']}, "
                f"passed={rust_verification['testsPassed']}): {rust_verification['stderrTail']}"
            )
        log_step(
            "compiled_rust_release_receipt_contracts",
            27384,
            t3,
            boundary_digest,
            rust_verification["stdoutDigest"],
            None,
            f"compiled Rust release/qualification receipt contracts passed ({rust_verification['testsPassed']} tests)",
        )

    proof = {
        "format": GATE_FORMAT,
        "version": GATE_VERSION,
        "importId": IMPORT_ID,
        "beadId": BEAD_ID,
        "gate": GATE_ID,
        "runId": run_id,
        "status": "pass" if rust_verification["verified"] else "model_only",
        "grantsEffectAuthority": False,
        "registry": reg,
        "rustVerification": rust_verification,
        "differentialDigest": diff_digest,
        "failureBoundaryDigest": boundary_digest,
        "reproCommand": "bash scripts/e2e/imp_dsr_matrix_001_admission.sh --working-tree",
    }
    proof["proofDigest"] = sha256_bytes(canonical_bytes(proof))
    return proof


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IMP-DSR-MATRIX-001 admission gate verifier")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--jsonl-out", type=Path, default=None)
    parser.add_argument("--summary-out", type=Path, default=None)
    parser.add_argument("--run-id", default=time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    parser.add_argument("--model-only", action="store_true", help="Run differential model only (never emits status='pass')")
    args = parser.parse_args(argv)

    if args.jsonl_out is not None:
        args.jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        if args.jsonl_out.exists():
            args.jsonl_out.unlink()

    proof = run_differential_and_fault_suite(
        args.repo_root.resolve(),
        args.jsonl_out,
        args.run_id,
        verify_rust=not args.model_only,
    )
    if args.summary_out is not None:
        qualification_receipt.write_json_atomic(args.summary_out, proof, sort_keys=True)
    print(json.dumps(proof, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
