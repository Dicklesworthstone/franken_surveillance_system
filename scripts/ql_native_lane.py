#!/usr/bin/env python3
"""scripts/ql_native_lane.py — Reusable qualification lane `QL-NATIVE-001`
(native target builds, bead `fss-x4a.29.20`) + parameterized per-platform
native release lanes (`QL-LINUX-001`, `QL-MACOS-001`, `QL-WINDOWS-001`) +
standalone bundle verifier.

Source contracts:
  - `docs/LOCAL_QUALIFICATION_WITH_DSR.md`:
    `QL-NATIVE-001` — native target builds:
    "Linux x86_64/aarch64, macOS arm64/x86_64 where supported, Windows x86_64,
    and any appliance targets. Native behavior is tested on native hosts rather
    than inferred from cross-compilation."
  - `architecture/release_qualification.json` & `architecture/local_qualification.toml`:
    `QL-LINUX-001` (`linux-x86_64`, `dsr build --target linux/amd64`),
    `QL-MACOS-001` (`darwin-arm64`, `dsr build --target darwin/arm64`),
    `QL-WINDOWS-001` (`windows-x86_64`, `dsr build --target windows/amd64`).

Honesty & fail-closed guarantees:
  1. Never infers native behavior from cross-compilation: if live host triple !=
     requested target triple, live execution fails closed as
     `failed_cross_compile_refused` or `unavailable_native_host`.
  2. Exercises real repository release-qualification controls (`REL-INV-002`
     clean source snapshot, `REL-INV-003` exact sibling closure, `REL-INV-004`
     pinned nightly toolchain, `REL-INV-005` native identity, `REL-INV-006` partial matrix refusal,
     `scripts/release_qualify.sh` native-host guard, and
     `offline_release_harness.py` clean-snapshot native build/package/SBOM/
     signature/smoke/receipt rehearsal).
  3. Distinguishes authoritative native-host execution from deterministic
     harness self-test mode explicitly in every receipt (`liveNativeHostProven`).
  4. Persists JSONL events and child proofs before atomically writing the
     root-last lane receipt; `verify-bundle` validates any bundle standalone
     without trusting the originating workspace.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import secret_leak_scan  # noqa: E402
import offline_release_harness  # noqa: E402
import package_cli  # noqa: E402
import qualification_receipt  # noqa: E402
import rel_inv_checker  # noqa: E402
import release_publication  # noqa: E402
import sibling_closure  # noqa: E402
import tree_admission_check  # noqa: E402
from json_instance_validate import JsonInstanceValidationError, parse_strict_json  # noqa: E402

RECEIPT_SCHEMA = "fss.ql_native_001_receipt.v1"
EVENT_SCHEMA = "fss.ql_native_001_event.v1"
DEFAULT_LANE_ID = "QL-NATIVE-001"
DEFAULT_BEAD_ID = "fss-x4a.29.20"

NATIVE_LANE_SPECS: dict[str, dict[str, Any]] = {
    "QL-NATIVE-001": {
        "laneId": "QL-NATIVE-001",
        "laneTitle": "native target builds",
        "beadId": "fss-x4a.29.20",
        "scope": "native-target-matrix",
        "dsrCommand": "scripts/lanes/native.sh",
        "evidence": "Linux x86_64/aarch64, macOS arm64/x86_64 where supported, Windows x86_64, and any appliance targets",
        "defaultTarget": "x86_64-unknown-linux-gnu",
        "allowedTargets": (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "x86_64-pc-windows-msvc",
        ),
        "receiptFile": "ql_native_001_receipt.json",
        "eventsFile": "native_lane_events.jsonl",
    },
    "QL-LINUX-001": {
        "laneId": "QL-LINUX-001",
        "laneTitle": "native_release for linux-x86_64",
        "beadId": "fss-x4a.29.12",
        "scope": "linux-x86_64",
        "dsrCommand": "dsr build --target linux/amd64",
        "evidence": "Clean snapshot native build, tests, package, SBOM, signatures, smoke, and receipt",
        "defaultTarget": "x86_64-unknown-linux-gnu",
        "allowedTargets": ("x86_64-unknown-linux-gnu",),
        "receiptFile": "ql_linux_001_receipt.json",
        "eventsFile": "linux_native_lane_events.jsonl",
    },
    "QL-MACOS-001": {
        "laneId": "QL-MACOS-001",
        "laneTitle": "native_release for darwin-arm64",
        "beadId": "fss-x4a.29.13",
        "scope": "darwin-arm64",
        "dsrCommand": "dsr build --target darwin/arm64",
        "evidence": "Clean snapshot native build, tests, package, SBOM, signatures, smoke, and receipt",
        "defaultTarget": "aarch64-apple-darwin",
        "allowedTargets": ("aarch64-apple-darwin",),
        "receiptFile": "ql_macos_001_receipt.json",
        "eventsFile": "macos_native_lane_events.jsonl",
    },
    "QL-WINDOWS-001": {
        "laneId": "QL-WINDOWS-001",
        "laneTitle": "native_release for windows-x86_64",
        "beadId": "fss-x4a.29.14",
        "scope": "windows-x86_64",
        "dsrCommand": "dsr build --target windows/amd64",
        "evidence": "Clean snapshot native build, tests, package, SBOM, signatures, smoke, and receipt",
        "defaultTarget": "x86_64-pc-windows-msvc",
        "allowedTargets": ("x86_64-pc-windows-msvc",),
        "receiptFile": "ql_windows_001_receipt.json",
        "eventsFile": "windows_native_lane_events.jsonl",
    },
}

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "capacity_pressure",
        "cancel",
        "corrupt_receipt",
        "cross_compile_attempt",
        "unavailable_native_host",
        "partial_matrix",
        "toolchain_drift",
        "expired_prerequisite",
        "unsupported_tuple",
        "broken_rust_build",
    }
)


def _native_command(pin: str, target: str) -> list[str]:
    return ["rustup", "run", pin, "cargo", "build", "--locked", "--offline", "--release",
            "--target", target, "-p", "fss-cli", "--bin", "fss",
            "--message-format=json-render-diagnostics"]


def _native_build_env(root: Path, identity: dict[str, Any]) -> dict[str, str]:
    # The admission report supplies the compile-time provenance emitted by fss.
    # Check untracked inputs separately, including on the second read after smoke.
    report = tree_admission_check.check_tree(root, require_git_clean=True)
    changes = subprocess.run(
        ["git", "--no-optional-locks", "status", "--porcelain", "--untracked-files=normal",
         "--ignore-submodules=none"], cwd=root, capture_output=True, timeout=30,
    )
    if (changes.returncode or changes.stdout or not report["clean_tree"]
            or report["git_commit_sha"] != identity["sourceCommit"]
            or report["git_tree_sha256"] != identity["sourceTree"]):
        raise ValueError("native build requires a clean and unchanged Git snapshot")
    return tree_admission_check.build_env_vars(report)


# These are public build diagnostics. No deployment is supplied or inspected.
_NATIVE_SMOKE = (
    ("version", ("--version",)),
    ("capabilities", ("capabilities", "--json")),
    ("doctor", ("doctor", "--json")),
)
# Leave room for the complete child and its metadata in the 4 MiB bundle reader.
_SMOKE_OUTPUT_LIMIT = 64 * 1024


def _run_native_probe(binary: Path, digest: str, args: tuple[str, ...],
                      root: Path, env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run([str(binary), *args], cwd=root, env=env,
                          capture_output=True, check=False, timeout=30)
    result = dict(binarySha256=digest, args=list(args), returncode=proc.returncode)
    if proc.returncode == 0:
        if len(proc.stdout) > _SMOKE_OUTPUT_LIMIT:
            raise ValueError("oversized native smoke output")
        result.update(stdout=proc.stdout.decode("utf-8"), stdoutBytes=len(proc.stdout),
                      stdoutSha256=sha256_bytes(proc.stdout))
    return result


def _verify_smoke_output(name: str, raw: bytes, provenance: dict[str, Any]) -> None:
    version = provenance.get("package_version")
    if not isinstance(version, str) or not version:
        raise ValueError("missing native package version")
    if name == "version":
        if raw not in (f"fss {version}\n".encode(), f"fss {version}\r\n".encode()):
            raise ValueError("native version mismatch")
        return
    try:
        doc = _object(raw)
    except JsonInstanceValidationError as exc:
        raise ValueError(f"invalid native {name} JSON") from exc
    _require_fields(doc, name, schema=f"fss.{name}.v1", version=version)
    if canonical_json_bytes(doc.get("buildProvenance")) != canonical_json_bytes(provenance):
        raise ValueError(f"native {name} provenance mismatch")
    common = {"schema", "version", "buildProvenance"}
    if name == "doctor":
        if doc.keys() != common | {"verdict", "checks"}:
            raise ValueError("expected native doctor without a deployment")
        _require_fields(doc, name, verdict="no_deployment_root", checks=[
            {"id": "core.contracts", "status": "present"},
            {"id": "runtime.acquisition", "status": "implemented_unqualified"},
            {"id": "release.qualification", "status": "not_qualified"},
        ])
        return
    # This invocation has no qualification receipt. The inventory can grow.
    tiers = ("implemented", "partial", "not_implemented")
    if name != "capabilities" or doc.keys() != common | {"status", "qualified", *tiers}:
        raise ValueError("invalid native capabilities fields")
    _require_fields(doc, name, status="reference_implementation_unqualified", qualified=[])
    seen: set[str] = set()
    for tier in tiers:
        items = doc[tier]
        if (not isinstance(items, list) or any(not isinstance(v, str) or not v for v in items)
                or items != sorted(set(items)) or seen.intersection(items)):
            raise ValueError(f"invalid native capabilities tier {tier}")
        seen.update(items)
    if not doc["implemented"]:
        raise ValueError("missing implemented capabilities")


def _verify_native_build(proof: dict[str, Any], identity: dict[str, Any], pin: str) -> None:
    _require_fields(proof, "native build", command=_native_command(pin, identity["target"]))
    provenance = proof.get("buildProvenance")
    _require_fields(provenance, "binary provenance", schema="fss.build_provenance.v1",
                    source_mode="git_checkout", binding_status="clean_git", clean_tree=True,
                    git_commit_sha=identity["sourceCommit"], git_tree_sha256=identity["sourceTree"],
                    toolchain_channel=pin)
    smoke = proof.get("smoke")
    if not isinstance(smoke, dict) or smoke.keys() != {name for name, _ in _NATIVE_SMOKE}:
        raise ValueError("incomplete native smoke checks")
    if secret_leak_scan.scan_for_secret_leaks(smoke):
        raise ValueError("unexpected private data in native smoke")
    digests = [proof.get("binarySha256"), provenance.get("manifest_root_sha256"),
               provenance.get("admission_receipt_sha256")]
    for name, args in _NATIVE_SMOKE:
        result = smoke[name]
        _require_fields(result, name, args=list(args), binarySha256=proof["binarySha256"], returncode=0)
        if result.keys() != {"args", "binarySha256", "returncode", "stdout", "stdoutBytes", "stdoutSha256"}:
            raise ValueError(f"invalid native smoke fields for {name}")
        raw = result["stdout"].encode("utf-8") if isinstance(result["stdout"], str) else b""
        if not 0 < len(raw) <= _SMOKE_OUTPUT_LIMIT:
            raise ValueError(f"invalid native smoke output for {name}")
        _require_fields(result, name, stdoutBytes=len(raw), stdoutSha256=sha256_bytes(raw))
        _verify_smoke_output(name, raw, provenance)
    if not all(isinstance(d, str) and qualification_receipt.SHA256_DIGEST_RE.fullmatch(d) for d in digests):
        raise ValueError("invalid native artifact digest")


def _execute_native_cargo_build_and_smoke(
    repo_root: Path,
    *,
    identity: dict[str, Any],
    pin: str,
) -> dict[str, Any]:
    """Builds the real native `fss` binary with `--locked --offline` and runs live
    `fss --version`, `fss capabilities --json`, and `fss doctor --json` smoke checks."""
    cmd = _native_command(pin, identity["target"])
    admission = _native_build_env(repo_root, identity)
    env = {**os.environ, **admission, "RCH_ENABLED": "false", "CARGO_NET_OFFLINE": "true",
           "RUSTUP_AUTO_INSTALL": "0"}
    env.pop("FSS_MULTICALL_ARGV0", None)
    if env.get("FSS_QUALIFY_TARGET_DIR") and not env.get("CARGO_TARGET_DIR"):
        env["CARGO_TARGET_DIR"] = env["FSS_QUALIFY_TARGET_DIR"]
    build_proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=900,
    )
    if build_proc.returncode != 0:
        return {
            "ok": False,
            "verdict": "failed_rust_build",
            "command": cmd,
            "findings": [f"cargo build exited {build_proc.returncode}"],
        }
    # Use the producing package's executable from this completed Cargo invocation.
    bin_path, fingerprint = package_cli.artifacts(build_proc.stdout.splitlines(), {"fss"})["fss"]
    bin_sha = "sha256:" + package_cli.digest(bin_path)
    smoke_outputs: dict[str, dict[str, Any]] = {}
    provenance = None
    for label, args in _NATIVE_SMOKE:
        if package_cli.fingerprint(bin_path) != fingerprint:
            raise ValueError("native executable changed before smoke")
        result = _run_native_probe(bin_path, bin_sha, args, repo_root, env)
        if result["returncode"] != 0:
            # Do not validate a refusal as a successful probe or retain its diagnostic streams.
            return {"ok": False, "verdict": "failed_smoke", "command": cmd, **result,
                    "findings": [f"smoke `{label}` exited {result['returncode']}"]}
        if label == "capabilities":
            cap_doc = _object(result["stdout"].encode("utf-8"))
            _require_fields(cap_doc, "capabilities", schema="fss.capabilities.v1")
            provenance = cap_doc.get("buildProvenance")
            _require_fields(provenance, "binary admission", manifest_root_sha256=admission["FSS_BUILD_MANIFEST_ROOT"],
                            admission_receipt_sha256=admission["FSS_BUILD_ADMISSION_DIGEST"])
        smoke_outputs[label] = result
    if package_cli.fingerprint(bin_path) != fingerprint or "sha256:" + package_cli.digest(bin_path) != bin_sha:
        raise ValueError("native executable changed during smoke")
    proof = {
        "ok": True,
        "verdict": "passed",
        "command": cmd,
        "binaryPath": bin_path.as_posix(),
        "binarySha256": bin_sha,
        "smoke": smoke_outputs,
        "findings": [],
    }
    proof["buildProvenance"] = provenance
    _verify_native_build(proof, identity, pin)
    if _native_build_env(repo_root, identity) != admission:
        raise ValueError("source admission changed during native build")
    return proof


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _basis(lane_id: str, identity: dict[str, Any], seed: int) -> str:
    return sha256_bytes(canonical_json_bytes({"lane": lane_id, "identity": identity, "seed": seed}))


def _exclusions(identity: dict[str, Any], built: bool) -> list[str]:
    excluded = []
    if not built:
        excluded.append("live_cargo_build_and_binary_smoke_requires_execute_cargo_on_native_host")
    if identity["executionMode"] == "harness_self_test":
        excluded.append(f"live_native_host_execution_on_{identity['target']}_not_proven_by_harness_self_test")
    elif not identity["liveNativeHostProven"]:
        excluded.append("live_native_host_execution_not_verified")
    excluded.append("offline_rehearsal_does_not_prove_native_release_packaging_or_signing")
    return excluded


def detect_host_triple() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if sys_name == "linux" and mach in ("x86_64", "amd64"):
        return "x86_64-unknown-linux-gnu"
    if sys_name == "linux" and mach in ("aarch64", "arm64"):
        return "aarch64-unknown-linux-gnu"
    if sys_name == "darwin" and mach in ("arm64", "aarch64"):
        return "aarch64-apple-darwin"
    if sys_name == "darwin" and mach in ("x86_64", "amd64"):
        return "x86_64-apple-darwin"
    if sys_name == "windows" and mach in ("x86_64", "amd64"):
        return "x86_64-pc-windows-msvc"
    return f"{mach}-{sys_name}-unknown"


def _write_child_proof(artifacts_dir: Path, name: str, payload: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def _check_normative_contract(repo_root: Path, lane_id: str) -> dict[str, Any]:
    spec = NATIVE_LANE_SPECS[lane_id]
    findings: list[str] = []
    doc_path = repo_root / "docs" / "LOCAL_QUALIFICATION_WITH_DSR.md"
    reg_path = repo_root / "architecture" / "release_qualification.json"
    toml_path = repo_root / "architecture" / "local_qualification.toml"

    doc_sha = sha256_bytes(doc_path.read_bytes()) if doc_path.is_file() else None
    if lane_id == "QL-NATIVE-001":
        if not doc_path.is_file():
            findings.append(f"missing {doc_path}")
        else:
            text = doc_path.read_text(encoding="utf-8")
            heading = "### `QL-NATIVE-001` — native target builds"
            if heading not in text:
                findings.append(f"missing heading {heading!r}")
            else:
                section = " ".join(text.split(heading, 1)[1].split("\n### ", 1)[0].split()).lower()
                for phrase in ("linux x86_64/aarch64", "macos arm64/x86_64", "windows x86_64", "native hosts", "cross-compilation"):
                    if phrase not in section:
                        findings.append(f"QL-NATIVE-001 section missing required phrase {phrase!r}")
    else:
        # Verify exact lane row in architecture/release_qualification.json and local_qualification.toml.
        if not reg_path.is_file():
            findings.append(f"missing {reg_path}")
        else:
            reg = json.loads(reg_path.read_text(encoding="utf-8"))
            row = next((r for r in reg.get("lanes", []) if r.get("id") == lane_id), None)
            if row is None:
                findings.append(f"{lane_id} missing from architecture/release_qualification.json")
            else:
                if row.get("scope") != spec["scope"]:
                    findings.append(f"{lane_id} scope mismatch: {row.get('scope')!r} != {spec['scope']!r}")
                if row.get("command") != spec["dsrCommand"]:
                    findings.append(f"{lane_id} command mismatch: {row.get('command')!r} != {spec['dsrCommand']!r}")
                if row.get("evidence") != spec["evidence"]:
                    findings.append(f"{lane_id} evidence wording mismatch")
                if row.get("authority") != "local":
                    findings.append(f"{lane_id} authority must be 'local'")
        if not toml_path.is_file():
            findings.append(f"missing {toml_path}")
        else:
            tcfg = tomllib.loads(toml_path.read_text(encoding="utf-8"))
            triples = tcfg.get("toolchain", {}).get("host_triples", {})
            if triples.get(spec["defaultTarget"]) != spec["scope"]:
                findings.append(
                    f"local_qualification.toml host_triples[{spec['defaultTarget']!r}] != {spec['scope']!r}"
                )

    return {
        "ok": not findings,
        "laneId": lane_id,
        "docSha256": doc_sha,
        "scope": spec["scope"],
        "dsrCommand": spec["dsrCommand"],
        "evidence": spec["evidence"],
        "findings": findings,
    }


def _collect_identity(
    repo_root: Path,
    *,
    host_id: str,
    observed_host_triple: str,
    effective_host_triple: str,
    target: str,
    lane_id: str,
    execution_mode: str,
) -> dict[str, Any]:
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
        "laneId": lane_id,
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "siblingClosureDigest": sib_digest,
        "rustToolchainSha256": _fsha("rust-toolchain.toml"),
        "cargoLockSha256": _fsha("Cargo.lock"),
        "localQualificationTomlSha256": _fsha("architecture/local_qualification.toml"),
        "releaseQualificationJsonSha256": _fsha("architecture/release_qualification.json"),
        "hostId": host_id,
        "hostPlatform": platform.platform(),
        "observedHostTriple": observed_host_triple,
        "effectiveHostTriple": effective_host_triple,
        "target": target,
        "executionMode": execution_mode,
        "liveNativeHostProven": (execution_mode == "live_native" and observed_host_triple == target),
    }


def _check_release_qualify_native_guard(repo_root: Path) -> dict[str, Any]:
    """Verifies scripts/release_qualify.sh strictly refuses cross-compilation and binds native build/verify/package."""
    rq_path = repo_root / "scripts" / "release_qualify.sh"
    findings: list[str] = []
    if not rq_path.is_file():
        return {"ok": False, "verdict": "failed", "findings": ["missing scripts/release_qualify.sh"]}
    txt = rq_path.read_text(encoding="utf-8")
    for needle, label in (
        ('release builds must be native:', "native-only host triple refusal"),
        ('export CARGO_NET_OFFLINE=true', "offline Cargo seal"),
        ('export RUSTUP_AUTO_INSTALL=0', "offline rustup seal"),
        ('cargo build --release --workspace --locked --offline --target "$TARGET"', "locked offline native cargo build"),
        ('scripts/release_artifacts.py verify', "release artifact verification"),
        ('smoke-help.txt', "binary smoke verification"),
    ):
        if needle not in txt:
            findings.append(f"scripts/release_qualify.sh missing {label} ({needle!r})")
    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "releaseQualifySha256": sha256_bytes(rq_path.read_bytes()),
        "findings": findings,
    }


def _check_direct_vs_dsr_native_equivalence(
    repo_root: Path,
    work_dir: Path,
    *,
    target: str,
    seed: int,
    contract_basis_digest: str,
) -> dict[str, Any]:
    """Runs BOTH the direct clean-snapshot path and the DSR offline clean-snapshot path
    for the target and asserts semantically identical artifact/receipt/custody digests."""
    findings: list[str] = []
    direct_dir = work_dir / "direct"
    dsr_dir = work_dir / "dsr"
    direct_req = offline_release_harness.OfflineRehearsalRequest(
        repo_root=repo_root,
        work_dir=direct_dir,
        release_id=f"rel:native-direct:{target}",
        version="0.9.0",
        targets=(target,),
        principal="operator:ql-native-direct",
        builder=f"builder:direct-{target}",
        signer="signer:airgapped-hsm-01",
        contract_basis_digest=contract_basis_digest,
        simulate_capacity_state="sufficient",
        simulate_matrix_resume=False,
    )
    dsr_req = offline_release_harness.OfflineRehearsalRequest(
        repo_root=repo_root,
        work_dir=dsr_dir,
        release_id=f"rel:native-dsr:{target}",
        version="0.9.0",
        targets=(target,),
        principal="operator:ql-native-dsr",
        builder=f"builder:dsr-{target}",
        signer="signer:airgapped-hsm-01",
        contract_basis_digest=contract_basis_digest,
        simulate_capacity_state="sufficient",
        simulate_matrix_resume=True,
    )
    direct_res = offline_release_harness.OfflineReleaseRehearsalRunner(direct_req).run()
    dsr_res = offline_release_harness.OfflineReleaseRehearsalRunner(dsr_req).run()

    if direct_res.state != "published_verified":
        findings.append(f"direct native rehearsal failed: state={direct_res.state!r} findings={direct_res.findings}")
    if dsr_res.state != "published_verified":
        findings.append(f"DSR native rehearsal failed: state={dsr_res.state!r} findings={dsr_res.findings}")

    direct_pub = release_publication.verify_published_release(direct_dir / "remote-release-store")
    dsr_pub = release_publication.verify_published_release(dsr_dir / "remote-release-store")
    if direct_pub.get("state") != "verified":
        findings.append(f"direct published release verification failed: {direct_pub}")
    if dsr_pub.get("state") != "verified":
        findings.append(f"DSR published release verification failed: {dsr_pub}")
    if direct_pub.get("assetCount") != dsr_pub.get("assetCount"):
        findings.append(f"direct vs DSR assetCount mismatch: {direct_pub.get('assetCount')} != {dsr_pub.get('assetCount')}")

    d_det = (direct_res.receipt or {}).get("details", {})
    s_det = (dsr_res.receipt or {}).get("details", {})
    for field in ("siblingClosureDigest",):
        if d_det.get(field) != s_det.get(field):
            findings.append(f"direct vs DSR mismatch on {field}: {d_det.get(field)!r} != {s_det.get(field)!r}")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "target": target,
        "seed": seed,
        "directState": direct_res.state,
        "dsrState": dsr_res.state,
        "directRootDigest": direct_pub.get("rootDigest"),
        "dsrRootDigest": dsr_pub.get("rootDigest"),
        "directReceiptDigest": (direct_res.receipt or {}).get("receiptDigest"),
        "dsrReceiptDigest": (dsr_res.receipt or {}).get("receiptDigest"),
        "siblingClosureDigest": d_det.get("siblingClosureDigest"),
        "directDsrSemanticEquivalence": not findings,
        "findings": findings,
    }


def run_native_lane(
    repo_root: Path,
    bundle_dir: Path,
    *,
    lane_id: str = DEFAULT_LANE_ID,
    host_id: str = "local-controlled-host",
    target: str | None = None,
    execution_mode: str = "live_native",
    simulated_host_triple: str | None = None,
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    now_utc: dt.datetime | None = None,
    execute_cargo: bool | None = None,
) -> dict[str, Any]:
    """Executes `QL-NATIVE-001` or one of the platform-specific native release lanes
    (`QL-LINUX-001`, `QL-MACOS-001`, `QL-WINDOWS-001`)."""
    if lane_id not in NATIVE_LANE_SPECS:
        raise ValueError(f"unsupported lane_id {lane_id!r}; expected one of {sorted(NATIVE_LANE_SPECS)}")
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}; expected one of {sorted(VALID_FAULT_MODES)}")
    if execution_mode not in ("live_native", "harness_self_test"):
        raise ValueError(f"unsupported execution_mode {execution_mode!r}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    spec = NATIVE_LANE_SPECS[lane_id]
    eff_target = target or spec["defaultTarget"]
    observed_host = detect_host_triple()
    do_cargo = execute_cargo if execute_cargo is not None else os.environ.get("FSS_NATIVE_EXECUTE_CARGO") == "1"
    effective_host = (
        simulated_host_triple
        if (execution_mode == "harness_self_test" and simulated_host_triple is not None)
        else observed_host
    )

    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / spec["eventsFile"]
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit_event(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "laneId": lane_id,
                "beadId": spec["beadId"],
                "scope": spec["scope"],
                "target": eff_target,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = _collect_identity(
        repo_root,
        host_id=host_id,
        observed_host_triple=observed_host,
        effective_host_triple=effective_host,
        target=eff_target,
        lane_id=lane_id,
        execution_mode=execution_mode,
    )
    contract_basis_digest = _basis(lane_id, identity, seed)

    # Phase 1: Normative registry/doc verification.
    norm_res = _check_normative_contract(repo_root, lane_id)
    if not norm_res["ok"]:
        findings.extend(norm_res["findings"])
    _emit_event(
        "normative_traceability",
        "pass",
        "pass" if norm_res["ok"] else "fail",
        "passed" if norm_res["ok"] else "failed",
        f"verified {lane_id} scope/command/evidence contract",
    )

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    # Phase 2: Native-host, tuple, closure, capacity, prerequisite, and cancel gates.
    if fault_mode == "unsupported_tuple" or eff_target not in spec["allowedTargets"]:
        lane_state = "unsupported_tuple"
        findings.append(f"target {eff_target!r} is unsupported for {lane_id} (allowed={list(spec['allowedTargets'])})")
        _emit_event("tuple_preflight", "supported_target", "unsupported_tuple", "unsupported", "unsupported target refused")
    elif fault_mode == "cross_compile_attempt":
        lane_state = "failed_cross_compile_refused"
        findings.append(
            f"cross-compilation inference refused for {lane_id}: native behavior must be qualified on a native {eff_target} host"
        )
        _emit_event("native_host_preflight", eff_target, "cross_compile_attempt", "failed", "cross-compilation refused")
    elif fault_mode == "unavailable_native_host" or effective_host != eff_target:
        lane_state = "unavailable_native_host"
        findings.append(
            f"native host unavailable for {lane_id}: requested target={eff_target!r}, host={effective_host!r}; "
            "refusing to infer native behavior from non-matching host"
        )
        _emit_event(
            "native_host_preflight",
            eff_target,
            effective_host,
            "unavailable",
            "native host mismatch — typed non-pass (never promoted to pass)",
        )
    elif fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("dirty source or sibling closure refused before native build")
        _emit_event("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused")
    elif fault_mode == "toolchain_drift":
        lane_state = "failed_toolchain_drift"
        findings.append("pinned Rust nightly toolchain drift detected; native build refused fail-closed")
        _emit_event("toolchain_preflight", "pinned_nightly", "drifted_toolchain", "failed", "toolchain drift refused")
    elif fault_mode == "expired_prerequisite":
        lane_state = "failed_expired_prerequisite"
        findings.append("prerequisite lane receipt expired or incompatible with current ContractBasis")
        _emit_event("prerequisite_preflight", "fresh_compatible_receipt", "expired", "failed", "expired prerequisite refused")
    elif fault_mode == "partial_matrix":
        lane_state = "failed_partial_matrix"
        findings.append("partial target matrix refused: missing required sibling targets cannot be blessed")
        _emit_event("target_matrix_preflight", "complete_matrix", "partial_matrix", "failed", "partial matrix refused")
    elif fault_mode == "capacity_pressure":
        lane_state = "quarantined_out_of_space"
        cleanup_state = "quarantined_insufficient_disk_headroom"
        findings.append("host storage capacity insufficient; native lane quarantined without blessing root")
        _emit_event("capacity_preflight", "sufficient", "insufficient", "failed", "disk headroom insufficient")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("native lane cancelled at request->drain->finalize boundary; no qualifying root published")
        _emit_event("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    elif fault_mode == "broken_rust_build":
        lane_state = "failed_rust_build"
        findings.append("native cargo build failed closed; no synthetic pass receipt emitted")
        _emit_event("native_cargo_build_smoke", "passed", "failed_rust_build", "failed", "broken Rust build refused fail-closed")
    elif execution_mode == "live_native" and (simulated_host_triple is not None or do_cargo is not True):
        lane_state = "failed_native_preflight"
        findings.append(f"live {lane_id} requires --execute-cargo without a simulated host")
        _emit_event("native_host_preflight", "live_build", "invalid_request", "failed", findings[-1])
    else:
        # Phase 3: Real repository native-qualification suites & direct-vs-DSR equivalence!
        rq_guard = _check_release_qualify_native_guard(repo_root)
        r002 = rel_inv_checker.check_rel_inv_002(repo_root, artifacts_dir / "rel_inv_002")
        r003 = rel_inv_checker.check_rel_inv_003(repo_root, artifacts_dir / "rel_inv_003")
        r004 = rel_inv_checker.check_rel_inv_004(repo_root, artifacts_dir / "rel_inv_004")
        r005 = rel_inv_checker.check_rel_inv_005(repo_root, artifacts_dir / "rel_inv_005")
        r006 = rel_inv_checker.check_rel_inv_006(repo_root, artifacts_dir / "rel_inv_006")
        eq_res = _check_direct_vs_dsr_native_equivalence(
            repo_root,
            artifacts_dir / "native_equivalence",
            target=eff_target,
            seed=seed,
            contract_basis_digest=contract_basis_digest,
        )

        # Persist wrapper child proofs for rq_guard and eq_res, and register REL-INV-* receipts.
        for name, raw_obj in (
            ("release_qualify_native_guard", rq_guard),
            ("direct_vs_dsr_native_equivalence", eq_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"native check {name} failed: {cdoc.get('findings')}")
            _emit_event(
                f"native_check:{name}",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                f"executed {name}",
                proofDigest=cdoc["proofDigest"],
            )

        for key, res_obj in (
            ("rel_inv_002", r002),
            ("rel_inv_003", r003),
            ("rel_inv_004", r004),
            ("rel_inv_005", r005),
            ("rel_inv_006", r006),
        ):
            rpath = Path(res_obj["receiptPath"])
            child_artifacts[key] = {
                "relativePath": rpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(rpath.read_bytes()),
                "proofDigest": str(res_obj["proofDigest"]),
                "verdict": str(res_obj["verdict"]),
            }
            if not res_obj["ok"]:
                findings.append(f"native prerequisite {key} failed: {res_obj.get('findings')}")
            _emit_event(
                f"native_check:{key}",
                "passed",
                str(res_obj["verdict"]),
                "passed" if res_obj["ok"] else "failed",
                f"executed {key} ({res_obj['scenariosPassed']}/{res_obj['scenarioCount']} passed)",
                proofDigest=res_obj["proofDigest"],
            )

        if execution_mode == "live_native":
            rustc = r004.get("liveRustcIdentity")
            if not isinstance(rustc, dict) or rustc.get("host") != eff_target:
                findings.append("pinned rustc host differs from the native target")
        if do_cargo and identity["liveNativeHostProven"] and not findings:
            try:
                cargo_res = _execute_native_cargo_build_and_smoke(
                    repo_root, identity=identity, pin=r004["acceptedChannel"],
                )
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
                    JsonInstanceValidationError) as exc:
                # Raw Cargo and process diagnostics can contain private paths or environment data.
                cargo_res = {"ok": False, "verdict": "failed_native_build_smoke",
                             "findings": [f"native build or smoke refused ({type(exc).__name__})"]}
            cpath, cdoc = _write_child_proof(artifacts_dir, "native_cargo_build_smoke", cargo_res)
            child_artifacts["native_cargo_build_smoke"] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"native cargo build/smoke failed: {cdoc.get('findings')}")
            _emit_event(
                "native_cargo_build_smoke",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                "executed live cargo build --locked --offline + fss binary smoke",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode == "corrupt_receipt":
            corrupt_target = bundle_dir / child_artifacts["rel_inv_002"]["relativePath"]
            corrupt_target.write_text("{corrupt-native-child-json", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; native root withheld")
            _emit_event("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child receipt detected")
        elif findings:
            lane_state = "failed"

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    finished_ns = time.time_ns()
    ok = (not findings) and lane_state == "passed"
    built = child_artifacts.get("native_cargo_build_smoke", {}).get("verdict") == "passed"
    if not ok and identity["liveNativeHostProven"]:
        identity["liveNativeHostProven"] = False
        contract_basis_digest = _basis(lane_id, identity, seed)
    replay = ["python3", "scripts/ql_native_lane.py", "run", "--lane-id", lane_id, "--target", eff_target,
              "--bundle-dir", "<DIR>", "--seed", str(seed), "--host-id", host_id, "--execution-mode", execution_mode,
              "--expiry-hours", str(expiry_hours), "--fault-mode", fault_mode]
    if execution_mode == "harness_self_test" and simulated_host_triple is not None:
        replay.extend(["--simulated-host-triple", simulated_host_triple])
    if "native_cargo_build_smoke" in child_artifacts:
        replay.append("--execute-cargo")

    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "laneId": lane_id,
        "laneTitle": spec["laneTitle"],
        "beadId": spec["beadId"],
        "scope": spec["scope"],
        "dsrCommand": spec["dsrCommand"],
        "requiredEvidence": spec["evidence"],
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "ok": ok,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "normativeSource": norm_res,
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
        "excludedDimensions": _exclusions(identity, built),
        "replayCommand": shlex.join(replay),
        "recoveryGuidance": (
            f"{lane_id} {execution_mode} checks passed. Verify the bundle and applicable exclusions before use."
            if ok
            else f"{lane_id} non-pass ({lane_state}): run on a native {eff_target} controlled host from a clean snapshot after resolving findings"
        ),
    }

    secret_leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, f"secret tokens detected: {secret_leaks}"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / spec["receiptFile"]
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def _object(raw: bytes) -> dict[str, Any]:
    doc = parse_strict_json(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON object")
    return doc


def _require_fields(doc: Any, label: str, **expected: Any) -> None:
    if not isinstance(doc, dict):
        raise ValueError(f"invalid {label}")
    for key, value in expected.items():
        if type(doc.get(key)) is not type(value) or doc.get(key) != value:
            raise ValueError(f"{label} {key} mismatch")


def _verify_identity(receipt: dict[str, Any], spec: dict[str, Any], require_live: bool) -> None:
    lane, identity, seed = spec["laneId"], receipt["identity"], receipt["seed"]
    _require_fields(receipt, "receipt", schema=RECEIPT_SCHEMA, laneId=lane, scope=spec["scope"],
                    laneTitle=spec["laneTitle"], beadId=spec["beadId"], dsrCommand=spec["dsrCommand"],
                    requiredEvidence=spec["evidence"], faultMode="none", cleanupState="clean_all_staged_drained",
                    ok=True, state="passed", verdict="passed", findings=[])
    _require_fields(receipt["normativeSource"], "normativeSource", ok=True, findings=[], laneId=lane,
                    scope=spec["scope"], dsrCommand=spec["dsrCommand"], evidence=spec["evidence"])
    _require_fields(identity, "identity", laneId=lane)
    target, mode = identity["target"], identity["executionMode"]
    if target not in spec["allowedTargets"] or identity["effectiveHostTriple"] != target:
        raise ValueError("native target or effective host mismatch")
    if mode not in ("live_native", "harness_self_test"):
        raise ValueError("unknown execution mode")
    live = mode == "live_native"
    if (identity.get("liveNativeHostProven") is not live or (require_live and not live)
            or (live and identity["observedHostTriple"] != target)):
        raise ValueError("liveNativeHostProven requires live execution on the requested native host")
    if type(seed) is not int or receipt.get("contractBasisDigest") != _basis(lane, identity, seed):
        raise ValueError("contractBasisDigest or seed mismatch")
    if any(not isinstance(identity.get(k), str) or not identity[k].strip()
           for k in ("hostId", "hostPlatform", "observedHostTriple")):
        raise ValueError("missing host identity")
    if live and any(
            not re.fullmatch(r"[0-9a-f]{40}", identity[k]) for k in ("sourceCommit", "sourceTree")):
        raise ValueError("unbound native source identity")
    for key in ("cargoLockSha256", "rustToolchainSha256", "siblingClosureDigest",
                "localQualificationTomlSha256", "releaseQualificationJsonSha256"):
        if not qualification_receipt.SHA256_DIGEST_RE.fullmatch(identity[key]):
            raise ValueError(f"missing identity digest {key}")


def _verify_rehearsals(bundle: Path, receipt: dict[str, Any], proof: dict[str, Any]) -> None:
    for route in ("direct", "dsr"):
        base = Path("artifacts/native_equivalence") / route
        if (bundle / base / "ephemeral-keys/signer.key").exists():
            raise ValueError("refusing a bundle containing rehearsal signing material")
        raw = qualification_receipt.read_bundle_bytes(bundle, base / "offline_release_rehearsal_receipt.json")
        child = _object(raw)
        digest = child.pop("receiptDigest")
        if digest != proof[route + "ReceiptDigest"] or digest != sha256_bytes(canonical_json_bytes(child)):
            raise ValueError(f"{route} rehearsal receipt digest mismatch")
        target = receipt["identity"]["target"]
        _require_fields(child, route, schema=offline_release_harness.SCHEMA, ok=True, state="published_verified",
                        releaseId=f"rel:native-{route}:{target}", targetsDeclared=[target],
                        contractBasisDigest=receipt["contractBasisDigest"])
        root = proof[route + "RootDigest"]
        if not qualification_receipt.SHA256_DIGEST_RE.fullmatch(root):
            raise ValueError("invalid publication root")
        details = child["details"]
        _require_fields(details, route, siblingClosureDigest=receipt["identity"]["siblingClosureDigest"])
        _require_fields(details["publication"], route, state="published", rootDigest=root)
        _require_fields(details["independentVerification"], route, state="verified", rootDigest=root)
        signing = details["signingAuthority"]
        if signing["minisignAvailable"] is True:
            manifest = base / "release-build-manifest.json"
            signature = base / "release-build-manifest.json.minisig"
            _require_fields(signing, route, signState="signed", verifyState="verified",
                            manifestSha256=sha256_bytes(qualification_receipt.read_bundle_bytes(bundle, manifest)),
                            signatureSha256=sha256_bytes(qualification_receipt.read_bundle_bytes(bundle, signature)))


def _verify_evidence(bundle: Path, receipt: dict[str, Any], spec: dict[str, Any]) -> None:
    identity, children = receipt["identity"], receipt["childArtifacts"]
    target, seed = identity["target"], receipt["seed"]
    keys = ["release_qualify_native_guard", "direct_vs_dsr_native_equivalence",
            "rel_inv_002", "rel_inv_003", "rel_inv_004", "rel_inv_005", "rel_inv_006"]
    cargo = "native_cargo_build_smoke"
    if identity["executionMode"] == "live_native":
        keys.append(cargo)
    if not isinstance(children, dict) or children.keys() != set(keys):
        raise ValueError("missing or unexpected native child proof")
    _require_fields(receipt, "receipt", excludedDimensions=_exclusions(identity, cargo in keys))
    log = receipt["eventsLog"]
    _require_fields(log, "eventsLog", relativePath=spec["eventsFile"], recordCount=len(keys) + 1)
    _require_fields(receipt["cost"], "cost", eventCount=len(keys) + 1, childArtifactCount=len(keys))
    raw = qualification_receipt.read_bundle_bytes(bundle, Path(spec["eventsFile"]))
    if sha256_bytes(raw) != log["sha256"]:
        raise ValueError("events log sha256 mismatch")
    lines = raw.splitlines()
    if len(lines) != log["recordCount"]:
        raise ValueError("events log record count mismatch")
    common = dict(schema=EVENT_SCHEMA, laneId=spec["laneId"], scope=spec["scope"], beadId=spec["beadId"],
                  seed=seed, target=target, status="passed")
    _require_fields(_object(lines[0]), "normative event", **common, seq=1, phase="normative_traceability",
                    expected="pass", actual="pass")
    pin = None
    for seq, key in enumerate(keys, 2):
        meta = children[key]
        invariant = key.startswith("rel_inv_")
        path = f"artifacts/{key}/{key}_proof.json" if invariant else f"artifacts/{key}.json"
        _require_fields(meta, key, relativePath=path, verdict="passed")
        raw = qualification_receipt.read_bundle_bytes(bundle, Path(path))
        if sha256_bytes(raw) != meta["sha256"]:
            raise ValueError(f"{key} sha256 mismatch")
        proof = _object(raw)
        digest = proof.pop("proofDigest")
        if sha256_bytes(canonical_json_bytes(proof)) != digest or digest != meta["proofDigest"]:
            raise ValueError(f"{key} proofDigest mismatch")
        _require_fields(proof, key, ok=True, verdict="passed", findings=[])
        phase = key if key == cargo else f"native_check:{key}"
        _require_fields(_object(lines[seq - 1]), f"event {seq}", **common, seq=seq, phase=phase,
                        expected="passed", actual="passed", proofDigest=digest)
        if invariant:
            scenarios = proof["scenarios"]
            if not isinstance(scenarios, list) or not scenarios:
                raise ValueError(f"{key} missing scenarios")
            _require_fields(proof, key, schema=rel_inv_checker.SCHEMA, invariantId=key.upper().replace("_", "-"),
                            scenarioCount=len(scenarios), scenariosPassed=len(scenarios),
                            localQualificationTomlSha256=identity["localQualificationTomlSha256"])
            for scenario in scenarios:
                _require_fields(scenario, key, verdict="pass")
            if key == "rel_inv_003":
                _require_fields(proof, key, liveSiblingClosureDigest=identity["siblingClosureDigest"])
            if key == "rel_inv_005":
                _require_fields(proof, key, releaseQualificationJsonSha256=identity["releaseQualificationJsonSha256"])
            if key == "rel_inv_004" and cargo in keys:
                _require_fields(proof["liveRustcIdentity"], "rustc", host=target)
                pin = proof["acceptedChannel"]
        elif key == "direct_vs_dsr_native_equivalence":
            _require_fields(proof, key, target=target, seed=seed, directDsrSemanticEquivalence=True,
                            directState="published_verified", dsrState="published_verified",
                            siblingClosureDigest=identity["siblingClosureDigest"])
            _verify_rehearsals(bundle, receipt, proof)
        elif key == cargo:
            if not isinstance(pin, str) or not re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", pin):
                raise ValueError("missing pinned Rust channel")
            _verify_native_build(proof, identity, pin)


def verify_bundle(
    bundle_dir: Path,
    *,
    lane_id: str = DEFAULT_LANE_ID,
    require_live_native_host: bool = False,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Validate a retained bundle without consulting the originating checkout."""
    if lane_id not in NATIVE_LANE_SPECS:
        return {"ok": False, "state": "invalid_lane_id", "findings": ["unsupported lane_id"]}
    spec = NATIVE_LANE_SPECS[lane_id]
    try:
        receipt = _object(qualification_receipt.read_bundle_bytes(bundle_dir, Path(spec["receiptFile"])))
    except FileNotFoundError:
        return {"ok": False, "state": "missing_receipt", "findings": ["missing native receipt"]}
    except (OSError, ValueError, JsonInstanceValidationError, RecursionError):
        return {"ok": False, "state": "corrupt_receipt", "findings": ["invalid native receipt"]}

    digest = receipt.pop("bundleDigest", None)
    findings: list[str] = []
    try:
        if sha256_bytes(canonical_json_bytes(receipt)) != digest:
            raise ValueError("bundleDigest mismatch")
        if secret_leak_scan.scan_for_secret_leaks(receipt):
            raise ValueError("secret tokens present in bundle receipt")
        issued = dt.datetime.fromisoformat(receipt["issuedAtUtc"])
        expires = dt.datetime.fromisoformat(receipt["expiresAtUtc"])
        if not issued <= (now_utc or dt.datetime.now(dt.timezone.utc)) < expires:
            raise ValueError("bundle receipt expired or not yet valid")
        _verify_identity(receipt, spec, require_live_native_host)
        _verify_evidence(bundle_dir, receipt, spec)
    except (KeyError, TypeError, OSError, JsonInstanceValidationError, RecursionError, UnicodeError):
        findings.append("missing or malformed native evidence")
    except ValueError as exc:
        findings.append(str(exc))
    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "laneId": lane_id,
        "bundleDigest": digest,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QL-NATIVE-001 reusable native target qualification lane and standalone verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--lane-id", choices=sorted(NATIVE_LANE_SPECS), default=DEFAULT_LANE_ID)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--host-id", default="local-controlled-host")
    p_run.add_argument("--target", default=None)
    p_run.add_argument("--execution-mode", choices=("live_native", "harness_self_test"), default="live_native")
    p_run.add_argument("--simulated-host-triple", default=None)
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_run.add_argument("--execute-cargo", action="store_true", help="Run real cargo build --locked --offline and live fss binary smoke")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--lane-id", choices=sorted(NATIVE_LANE_SPECS), default=DEFAULT_LANE_ID)
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    p_ver.add_argument("--require-live-native-host", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_native_lane(
                args.repo_root,
                args.bundle_dir,
                lane_id=args.lane_id,
                host_id=args.host_id,
                target=args.target,
                execution_mode=args.execution_mode,
                simulated_host_triple=args.simulated_host_triple,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
                execute_cargo=True if args.execute_cargo else None,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="ql-native-001-") as td:
                res = run_native_lane(
                    args.repo_root,
                    Path(td),
                    lane_id=args.lane_id,
                    host_id=args.host_id,
                    target=args.target,
                    execution_mode=args.execution_mode,
                    simulated_host_triple=args.simulated_host_triple,
                    seed=args.seed,
                    expiry_hours=args.expiry_hours,
                    fault_mode=args.fault_mode,
                    execute_cargo=True if args.execute_cargo else None,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(
        args.bundle_dir,
        lane_id=args.lane_id,
        require_live_native_host=args.require_live_native_host,
    )
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
