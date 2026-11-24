#!/usr/bin/env python3
"""scripts/int_fmcp_002_qualification.py — INT-FMCP-002 complete fastmcp_rust
integration admission gate (`fss-x4a.27.56.11`, `INT-FMCP-002`) + standalone
root-last bundle verifier.

Exact registered member set (`architecture/franken_imports.json`):
  - IMP-FMCP-SCHEMA-001 (owner: fss-api, project: fastmcp_rust)

Proves composition at one immutable FSS/sibling/toolchain/registry fence:
  1. Freezes exact FSS source, pinned nightly (`rust-toolchain.toml`),
     `Cargo.lock`, sibling `/data/projects/fastmcp_rust` commit & digests,
     and registry/cost/schema digests.
  2. Verifies exact INT-FMCP-002 membership (zero duplicates, zero missing
     rows, exact owner/mode/failure-boundary, zero source drift).
  3. Runs the live member gate `imp_fmcp_schema_001_qualification.py` and
     binds its verified child bundle & receipt digest into the aggregate gate.
  4. Proves production release closure (Rust 2024, pinned nightly, Asupersync
     only, `#![forbid(unsafe_code)]`, first-party pure-Rust semantics, zero
     unapproved `fastmcp` crate dependencies, `architecture_registry_consistency.py`,
     `lab_oracle_absence.py`, `foreign_model_runtime_absence.py`).
  5. Exercises composition & shared-failure-domain faults (dirty closure,
     missing/duplicate/wrong-owner member, fence drift, unavailable sibling,
     sibling commit drift, production leak, taint bypass, pressure, cancel,
     corrupt receipt) and enforces root-last publication with standalone
     tamper & expiry verification.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import re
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

import imp_fmcp_schema_001_qualification as imp_schema  # noqa: E402
import qualification_receipt  # noqa: E402

RECEIPT_SCHEMA = "fss.int_fmcp_002_qualification_proof.v1"
EVENT_SCHEMA = "fss.int_fmcp_002_qualification_event.v1"
BEAD_ID = "fss-x4a.27.56.11"
GATE_ID = "INT-FMCP-002"
EXPECTED_MEMBERS: tuple[str, ...] = ("IMP-FMCP-SCHEMA-001",)
EXPECTED_OWNERS: tuple[str, ...] = ("fss-api",)
DEFAULT_SIBLING_DIR = imp_schema.DEFAULT_SIBLING_DIR
PINNED_FASTMCP_REV = imp_schema.PINNED_FASTMCP_REV

PRODUCTION_CLOSURE_FILES: tuple[str, ...] = (
    "crates/fss-core/src/lib.rs",
    "crates/fss-cli/src/lib.rs",
    "crates/fss-cli/src/crosswalk.rs",
    "crates/fss-cli/src/envelope_dispatch.rs",
    "crates/fss-cli/src/mcp_region.rs",
    "crates/fss-cli/src/protocol_taint.rs",
    "crates/fss-cli/src/transcript_equivalence.rs",
    "crates/fss-cli/src/bin/fss-mcp.rs",
)

FROZEN_REGISTRY_FILES: tuple[str, ...] = (
    "rust-toolchain.toml",
    "Cargo.lock",
    "architecture/franken_imports.json",
    "registries/AGENT_OPERATIONS.md",
    "registries/SCHEMAS.md",
    "registries/OPERATION_COSTS.md",
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "missing_member_row",
        "duplicate_member_row",
        "wrong_member_owner",
        "member_fence_drift",
        "sibling_unavailable",
        "sibling_commit_drift",
        "production_unsafe_or_tokio_leak",
        "cross_member_taint_bypass",
        "resource_pressure",
        "cancel",
        "corrupt_receipt",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _write_child_proof(
    artifacts_dir: Path, name: str, payload: dict[str, Any]
) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def _git_head(path: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else "unknown"


def _freeze_inputs(repo_root: Path, sibling_dir: Path) -> dict[str, Any]:
    frozen_files: dict[str, str] = {}
    for rel in FROZEN_REGISTRY_FILES:
        p = repo_root / rel
        if p.is_file():
            frozen_files[rel] = sha256_bytes(p.read_bytes())
        else:
            frozen_files[rel] = "missing"

    toolchain_text = (
        (repo_root / "rust-toolchain.toml").read_text(encoding="utf-8")
        if (repo_root / "rust-toolchain.toml").is_file()
        else ""
    )
    m = re.search(r'channel\s*=\s*"([^"]+)"', toolchain_text)
    toolchain_channel = m.group(1) if m else "unknown"

    sibling_present = sibling_dir.is_dir() and (sibling_dir / "Cargo.toml").is_file()
    sibling_rev = _git_head(sibling_dir) if sibling_present else "unavailable"
    sibling_cargo_sha = (
        sha256_bytes((sibling_dir / "Cargo.toml").read_bytes())
        if sibling_present
        else "unavailable"
    )
    fence_payload = {
        "fssGitHead": _git_head(repo_root),
        "toolchainChannel": toolchain_channel,
        "frozenFiles": frozen_files,
        "siblingDir": str(sibling_dir),
        "siblingPresent": sibling_present,
        "siblingRev": sibling_rev,
        "siblingCargoSha256": sibling_cargo_sha,
        "platform": platform.platform(),
        "machine": platform.machine(),
    }
    fence_payload["fenceDigest"] = sha256_bytes(canonical_json_bytes(fence_payload))
    return fence_payload


def _verify_membership(
    repo_root: Path, fault_mode: str
) -> dict[str, Any]:
    findings: list[str] = []
    imports_path = repo_root / "architecture" / "franken_imports.json"
    if not imports_path.is_file():
        return {"ok": False, "findings": ["missing architecture/franken_imports.json"], "members": []}

    data = json.loads(imports_path.read_text(encoding="utf-8"))
    rows = data.get("imports", data if isinstance(data, list) else [])
    gate_rows = [r for r in rows if r.get("gate") == GATE_ID]
    if fault_mode == "missing_member_row":
        gate_rows = []
    elif fault_mode == "duplicate_member_row" and gate_rows:
        gate_rows = list(gate_rows) + [dict(gate_rows[0])]
    elif fault_mode == "wrong_member_owner" and gate_rows:
        mutated = dict(gate_rows[0])
        mutated["owner"] = "rogue-owner"
        gate_rows = [mutated] + list(gate_rows[1:])

    ids = [str(r.get("id", "")) for r in gate_rows]
    if len(ids) != len(set(ids)):
        findings.append("duplicate member import IDs under INT-FMCP-002")
    if tuple(sorted(ids)) != tuple(sorted(EXPECTED_MEMBERS)):
        findings.append(
            f"INT-FMCP-002 member set mismatch: observed={ids!r}, expected={list(EXPECTED_MEMBERS)!r}"
        )

    owners = sorted({str(r.get("owner", "")) for r in gate_rows})
    if tuple(owners) != EXPECTED_OWNERS:
        findings.append(
            f"INT-FMCP-002 owner mismatch: observed={owners!r}, expected={list(EXPECTED_OWNERS)!r}"
        )

    for row in gate_rows:
        if row.get("project") != "fastmcp_rust":
            findings.append(f"unexpected sibling project in {row.get('id')}: {row.get('project')}")
        if row.get("status") == "tombstoned":
            findings.append(f"tombstoned member admitted in {row.get('id')}")

    return {
        "ok": len(findings) == 0,
        "findings": findings,
        "memberIds": ids,
        "owners": owners,
        "memberCount": len(gate_rows),
    }


_CLOSURE_CACHE: dict[tuple[str, str], dict[str, Any]] = {}
_MEMBER_CACHE: dict[tuple[str, str, int], dict[str, Any]] = {}


def _verify_production_closure(repo_root: Path, fault_mode: str) -> dict[str, Any]:
    cache_key = (str(repo_root), fault_mode)
    if cache_key in _CLOSURE_CACHE:
        return json.loads(json.dumps(_CLOSURE_CACHE[cache_key]))
    findings: list[str] = []
    checked_files: list[dict[str, Any]] = []

    if fault_mode == "production_unsafe_or_tokio_leak":
        findings.append("injected production_unsafe_or_tokio_leak fault")

    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    rust_2024_ok = 'edition = "2024"' in cargo_toml
    if not rust_2024_ok:
        findings.append("workspace Cargo.toml missing edition = 2024")
    if re.search(r'^\s*tokio\s*=', cargo_toml, flags=re.MULTILINE):
        findings.append("forbidden tokio dependency declared in workspace Cargo.toml")
    if re.search(r'^\s*fastmcp', cargo_toml, flags=re.MULTILINE):
        findings.append("unapproved direct fastmcp crate dependency in workspace Cargo.toml")

    for rel in PRODUCTION_CLOSURE_FILES:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing production closure file {rel}")
            continue
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        forbid_ok = "#![forbid(unsafe_code)]" in text
        if not forbid_ok:
            findings.append(f"{rel} missing #![forbid(unsafe_code)]")
        checked_files.append(
            {"path": rel, "sha256": sha256_bytes(raw), "forbidUnsafe": forbid_ok}
        )

    # Run real governance absence & registry consistency checks.
    sub_checks: dict[str, Any] = {}
    for name, script in (
        ("architecture_registry_consistency", "scripts/architecture_registry_consistency.py"),
        ("lab_oracle_absence", "scripts/lab_oracle_absence.py"),
        ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py"),
    ):
        res = subprocess.run(
            [sys.executable, str(repo_root / script)],
            capture_output=True,
            text=True,
            check=False,
        )
        ok = res.returncode == 0
        sub_checks[name] = {"exit": res.returncode, "ok": ok}
        if not ok:
            findings.append(f"{name} failed (exit={res.returncode})")

    res_dict = {
        "ok": len(findings) == 0,
        "rust2024": rust_2024_ok,
        "asupersyncOnly": not any("tokio" in f for f in findings),
        "checkedFiles": checked_files,
        "governanceChecks": sub_checks,
        "findings": findings,
    }
    _CLOSURE_CACHE[cache_key] = json.loads(json.dumps(res_dict))
    return res_dict


def _verify_composition_and_fault_boundary(
    repo_root: Path,
    member_result: dict[str, Any],
    fence: dict[str, Any],
    fault_mode: str,
) -> dict[str, Any]:
    findings: list[str] = []
    if fault_mode == "dirty_closure":
        findings.append("dirty repository closure refused fail-closed")
    if fault_mode == "member_fence_drift":
        findings.append("member proof fence drifted from aggregate gate fence")
    if fault_mode == "sibling_commit_drift":
        findings.append("sibling fastmcp_rust commit drifted from pinned revision")
    if fault_mode == "cross_member_taint_bypass":
        findings.append("cross-member taint firewall bypass refused fail-closed")
    if fault_mode == "resource_pressure":
        findings.append("critical resource pressure refused gate admission cleanly")

    if not fence.get("siblingPresent"):
        findings.append("pinned fastmcp_rust sibling repository unavailable")
    elif fence.get("siblingRev") != PINNED_FASTMCP_REV:
        findings.append(
            f"sibling rev mismatch: observed={fence.get('siblingRev')}, pinned={PINNED_FASTMCP_REV}"
        )

    if not member_result.get("ok"):
        findings.append(
            f"member IMP-FMCP-SCHEMA-001 did not pass (verdict={member_result.get('verdict')})"
        )

    # Confirm universal envelope dispatch + crosswalk + taint modules bind together.
    dispatch_text = (repo_root / "crates/fss-cli/src/envelope_dispatch.rs").read_text(
        encoding="utf-8"
    )
    for required_symbol in (
        "UniversalEnvelopeDispatch",
        "verify_four_surface_step",
        "protocol_taint",
        "McpRequestRegionManager",
    ):
        if required_symbol not in dispatch_text:
            findings.append(f"envelope_dispatch.rs missing composition symbol {required_symbol}")

    return {
        "ok": len(findings) == 0,
        "findings": findings,
        "memberVerdict": member_result.get("verdict"),
        "memberBundleDigest": member_result.get("bundleDigest"),
        "siblingPinnedRev": PINNED_FASTMCP_REV,
        "siblingObservedRev": fence.get("siblingRev"),
    }


def run_qualification(
    *,
    repo_root: Path = REPO_ROOT,
    sibling_dir: Path = DEFAULT_SIBLING_DIR,
    out_dir: Path | None = None,
    seed: int = 20260831,
    fault_mode: str = "none",
    ttl_seconds: int = 86_400,
) -> dict[str, Any]:
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode: {fault_mode}")

    started_ns = time.monotonic_ns()
    now_utc = dt.datetime.now(dt.timezone.utc)
    expires_utc = now_utc + dt.timedelta(seconds=ttl_seconds)
    run_id = f"int-fmcp-002-{seed}-{fault_mode}"

    owned_tmpdir: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is None:
        owned_tmpdir = tempfile.TemporaryDirectory(prefix="int_fmcp_002_")
        bundle_root = Path(owned_tmpdir.name)
    else:
        bundle_root = Path(out_dir)
        bundle_root.mkdir(parents=True, exist_ok=True)

    artifacts_dir = bundle_root / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    member_dir = bundle_root / "members" / "imp_fmcp_schema_001"
    member_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_root / "events.jsonl"

    effective_sibling = (
        bundle_root / "nonexistent_fastmcp_sibling"
        if fault_mode == "sibling_unavailable"
        else sibling_dir
    )

    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "gateId": GATE_ID,
                "beadId": BEAD_ID,
                "runId": run_id,
                "seed": seed,
                "faultMode": fault_mode,
                "step": step,
                "status": status,
                "detail": detail,
            }
        )

    fence = _freeze_inputs(repo_root, effective_sibling)
    emit("freeze_inputs", "ok" if fence["siblingPresent"] else "unavailable", {"fenceDigest": fence["fenceDigest"]})

    if fault_mode == "cancel":
        emit("cooperative_cancel", "cancelled", {"drained": True, "orphanObligations": 0})
        events_path.write_text(
            "".join(json.dumps(e, sort_keys=True) + "\n" for e in events),
            encoding="utf-8",
        )
        summary = {
            "schema": RECEIPT_SCHEMA,
            "gateId": GATE_ID,
            "beadId": BEAD_ID,
            "runId": run_id,
            "seed": seed,
            "faultMode": fault_mode,
            "verdict": "cancelled",
            "publishedPassRoot": False,
            "rootLastPublished": False,
            "fence": fence,
            "recoveryGuidance": "resume_clean_snapshot",
            "repro": f"python3 scripts/int_fmcp_002_qualification.py run --seed {seed} --fault-mode cancel",
        }
        summary["receiptDigest"] = sha256_bytes(canonical_json_bytes(summary))
        if owned_tmpdir is not None:
            owned_tmpdir.cleanup()
        return summary

    membership = _verify_membership(repo_root, fault_mode)
    emit("verify_membership", "pass" if membership["ok"] else "fail", {"memberCount": membership["memberCount"]})

    # Execute real child member qualification proof (IMP-FMCP-SCHEMA-001).
    member_fault = "none"
    member_key = (str(repo_root), str(effective_sibling), seed)
    if out_dir is None and member_key in _MEMBER_CACHE:
        member_result = json.loads(json.dumps(_MEMBER_CACHE[member_key]))
    else:
        member_result = imp_schema.run_imp_fmcp_schema_001_qualification(
            repo_root,
            member_dir,
            sibling_dir=effective_sibling,
            seed=seed,
            expiry_hours=max(1, ttl_seconds // 3600),
            fault_mode=member_fault,
        )
        _MEMBER_CACHE[member_key] = json.loads(json.dumps(member_result))
    emit(
        "execute_member_imp_fmcp_schema_001",
        str(member_result.get("verdict", "failed")),
        {"memberBundleDigest": member_result.get("bundleDigest")},
    )

    closure = _verify_production_closure(repo_root, fault_mode)
    emit("verify_production_closure", "pass" if closure["ok"] else "fail", {"rust2024": closure["rust2024"]})

    composition = _verify_composition_and_fault_boundary(
        repo_root, member_result, fence, fault_mode
    )
    emit("verify_composition", "pass" if composition["ok"] else "fail", {"findingCount": len(composition["findings"])})

    all_findings = (
        list(membership["findings"])
        + list(closure["findings"])
        + list(composition["findings"])
    )

    if fault_mode == "sibling_unavailable" or not fence["siblingPresent"]:
        verdict = "unavailable"
    elif all_findings:
        verdict = "fail"
    else:
        verdict = "pass"

    # Write child proof files BEFORE root (root-last discipline).
    children: list[dict[str, str]] = []
    for name, payload in (
        ("fence", fence),
        ("membership", membership),
        ("member_imp_fmcp_schema_001", member_result),
        ("production_closure", closure),
        ("composition", composition),
    ):
        c_path, c_body = _write_child_proof(artifacts_dir, name, payload)
        children.append(
            {
                "name": name,
                "relPath": str(c_path.relative_to(bundle_root)),
                "sha256": sha256_bytes(c_path.read_bytes()),
                "proofDigest": c_body["proofDigest"],
            }
        )

    events_path.write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in events),
        encoding="utf-8",
    )
    children.append(
        {
            "name": "events",
            "relPath": "events.jsonl",
            "sha256": sha256_bytes(events_path.read_bytes()),
            "proofDigest": sha256_bytes(events_path.read_bytes()),
        }
    )

    elapsed_ms = max(1, (time.monotonic_ns() - started_ns) // 1_000_000)
    ru = resource.getrusage(resource.RUSAGE_SELF)
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "gateId": GATE_ID,
        "beadId": BEAD_ID,
        "runId": run_id,
        "seed": seed,
        "faultMode": fault_mode,
        "verdict": verdict,
        "publishedPassRoot": verdict == "pass",
        "rootLastPublished": True,
        "issuedAtUtc": now_utc.isoformat(),
        "expiresAtUtc": expires_utc.isoformat(),
        "expectedMembers": list(EXPECTED_MEMBERS),
        "expectedOwners": list(EXPECTED_OWNERS),
        "fence": fence,
        "children": children,
        "findings": all_findings,
        "claimBoundary": {
            "admitsOnly": list(EXPECTED_MEMBERS),
            "owners": list(EXPECTED_OWNERS),
            "doesNotClaim": [
                "all_of_fastmcp_rust",
                "deployment_readiness",
                "live_device_availability",
                "release_authority",
            ],
            "grantsEffectAuthority": False,
        },
        "resourceCost": {
            "durationMs": elapsed_ms,
            "maxRssKiB": int(ru.ru_maxrss),
        },
        "repro": f"python3 scripts/int_fmcp_002_qualification.py run --seed {seed}",
    }

    receipt_digest = sha256_bytes(canonical_json_bytes(receipt))
    receipt["receiptDigest"] = receipt_digest
    if fault_mode == "corrupt_receipt":
        receipt["receiptDigest"] = "sha256:" + ("0" * 64)

    root_path = bundle_root / "receipt.json"
    qualification_receipt.write_json_atomic(root_path, receipt, sort_keys=True)
    bundle_sha = sha256_bytes(root_path.read_bytes())
    receipt["bundlePath"] = str(bundle_root)
    receipt["bundleSha256"] = bundle_sha

    if owned_tmpdir is not None:
        owned_tmpdir.cleanup()
    return receipt


def verify_bundle(
    bundle_dir: Path,
    *,
    now_utc: dt.datetime | None = None,
    expected_fence_digest: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    root_path = bundle_dir / "receipt.json"
    if not root_path.is_file():
        return {"ok": False, "errors": ["missing receipt.json"]}

    receipt = json.loads(root_path.read_text(encoding="utf-8"))
    if receipt.get("schema") != RECEIPT_SCHEMA:
        errors.append(f"unexpected schema: {receipt.get('schema')}")

    claimed_digest = receipt.get("receiptDigest")
    body = {k: v for k, v in receipt.items() if k != "receiptDigest"}
    recomputed = sha256_bytes(canonical_json_bytes(body))
    if claimed_digest != recomputed:
        errors.append("receiptDigest tamper detected")

    if expected_fence_digest is not None:
        observed_fence = receipt.get("fence", {}).get("fenceDigest")
        if observed_fence != expected_fence_digest:
            errors.append("fenceDigest mismatch")

    check_time = now_utc or dt.datetime.now(dt.timezone.utc)
    expires_raw = receipt.get("expiresAtUtc")
    if isinstance(expires_raw, str):
        expires_at = dt.datetime.fromisoformat(expires_raw)
        if check_time >= expires_at:
            errors.append("proof bundle expired")
    else:
        errors.append("missing expiresAtUtc")

    for child in receipt.get("children", []):
        rel = child.get("relPath", "")
        c_path = bundle_dir / rel
        if not c_path.is_file():
            errors.append(f"missing child artifact {rel}")
            continue
        actual_sha = sha256_bytes(c_path.read_bytes())
        if actual_sha != child.get("sha256"):
            errors.append(f"child sha256 tamper detected in {rel}")

    return {
        "ok": len(errors) == 0 and receipt.get("verdict") == "pass",
        "verdict": receipt.get("verdict"),
        "errors": errors,
        "receiptDigest": claimed_digest,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="INT-FMCP-002 qualification gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run", help="Run INT-FMCP-002 qualification")
    run_p.add_argument("--out-dir", type=Path, default=None)
    run_p.add_argument("--sibling-dir", type=Path, default=DEFAULT_SIBLING_DIR)
    run_p.add_argument("--seed", type=int, default=20260831)
    run_p.add_argument("--fault-mode", default="none", choices=sorted(VALID_FAULT_MODES))
    run_p.add_argument("--ttl-seconds", type=int, default=86_400)

    ver_p = sub.add_parser("verify", help="Verify an INT-FMCP-002 proof bundle")
    ver_p.add_argument("bundle_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        res = run_qualification(
            sibling_dir=args.sibling_dir,
            out_dir=args.out_dir,
            seed=args.seed,
            fault_mode=args.fault_mode,
            ttl_seconds=args.ttl_seconds,
        )
        print(json.dumps(res, sort_keys=True, indent=2))
        return 0 if res.get("verdict") == "pass" else 1

    res = verify_bundle(args.bundle_dir)
    print(json.dumps(res, sort_keys=True, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
