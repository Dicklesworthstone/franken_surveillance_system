#!/usr/bin/env python3
"""scripts/dsr_release_rehearsal.py — First full local DSR release rehearsal &
honest negative-evidence retention harness (FSS-200 / fss-x4a.26.20, WP-190).

Composes the verified WP-190 release components (offline_release_harness,
capacity_check, sibling_closure, qualification_receipt, target_matrix,
sbom_crosscheck, signing_authority, release_publication), live local `dsr`
status, clean `git archive HEAD` snapshot export (zero branches, zero
worktrees), and retained `FSS-199` one-version replay proof into a single
verifiable proof bundle.

Honesty invariants:
- Never weakens or bypasses `sbh` host capacity checks; records live host
  capacity telemetry verbatim and marks authoritative public release `false`
  when live host headroom or remote native hosts are missing.
- Never blesses a partial target matrix (`partial_target_matrix_may_publish=false`).
- Retains every negative/fault result with minimized reproducer commands.
- Scans all retained bundle outputs for secret patterns before sealing.
- Provides a standalone fail-closed `verify` subcommand.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import capacity_check  # noqa: E402
import offline_release_harness as orh  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

BUNDLE_FORMAT = "dsr_release_rehearsal_bundle.v1"
BUNDLE_VERSION = 1
BEAD_ID = "fss-x4a.26.20"
DEFAULT_NEED_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB release build headroom

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{24,}\b"),
)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def probe_local_dsr() -> dict[str, Any]:
    dsr_bin = shutil.which("dsr")
    if dsr_bin is None:
        return {
            "installed": False,
            "binary": None,
            "version": None,
            "statusOk": False,
            "configValid": False,
            "signingConfigured": False,
            "configuredHosts": [],
            "negativeNote": "dsr binary not installed on host PATH",
        }
    try:
        ver_proc = subprocess.run([dsr_bin, "--version"], capture_output=True, text=True, timeout=30)
        version = ver_proc.stdout.strip() or ver_proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        version = f"version-probe-error:{exc}"

    try:
        status_proc = subprocess.run(
            [dsr_bin, "status", "--json"], capture_output=True, text=True, timeout=45
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "installed": True,
            "binary": dsr_bin,
            "version": version,
            "exitCode": -1,
            "statusOk": False,
            "configValid": False,
            "signingConfigured": False,
            "configuredHosts": [],
            "negativeNote": f"dsr status probe failed/timed out ({exc}); remote native hosts remain unverified",
        }
    parsed: dict[str, Any] = {}
    for line in status_proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                parsed = json.loads(line)
                break
            except ValueError:
                continue
    if not parsed:
        # Handle multi-line pretty JSON output from dsr status --json.
        idx = status_proc.stdout.find("{")
        if idx >= 0:
            try:
                parsed = json.loads(status_proc.stdout[idx:])
            except ValueError:
                parsed = {}

    details = parsed.get("details") if isinstance(parsed.get("details"), dict) else {}
    hosts = details.get("hosts") if isinstance(details.get("hosts"), list) else []
    config = details.get("config") if isinstance(details.get("config"), dict) else {}
    signing = details.get("signing") if isinstance(details.get("signing"), dict) else {}
    return {
        "installed": True,
        "binary": dsr_bin,
        "version": version,
        "exitCode": status_proc.returncode,
        "statusOk": status_proc.returncode == 0 and parsed.get("status") == "success",
        "configValid": bool(config.get("valid", False)),
        "signingConfigured": bool(signing.get("configured", False)),
        "configuredHosts": [str(h) for h in hosts],
        "negativeNote": (
            None
            if hosts
            else "no remote native build hosts configured in dsr (macOS/Windows native targets remain unbuilt)"
        ),
    }


def read_toolchain_channel(repo_root: Path) -> str:
    data = tomllib.loads((repo_root / "rust-toolchain.toml").read_text(encoding="utf-8"))
    return str(data["toolchain"]["channel"])


def read_workspace_version(repo_root: Path) -> str:
    data = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    return str(data["workspace"]["package"]["version"])


def locate_latest_fss_199_summary(repo_root: Path) -> dict[str, Any]:
    art_dir = repo_root / "qualification-artifacts" / "fss-199"
    summaries = sorted(art_dir.glob("summary_*.json")) if art_dir.is_dir() else []
    if not summaries:
        return {"present": False, "path": None, "digest": None, "status": "missing"}
    latest = summaries[-1]
    payload = json.loads(latest.read_text(encoding="utf-8"))
    return {
        "present": True,
        "path": str(latest.relative_to(repo_root)),
        "digest": sha256_file(latest),
        "status": payload.get("status", "unknown"),
        "recordsValidated": payload.get("records_validated", 0),
    }


def export_clean_snapshot_and_verify(repo_root: Path, temp_root: Path) -> dict[str, Any]:
    """Exports the exact clean closure subset from `git archive HEAD` (never branches or
    worktrees) alongside the full `HEAD^{tree}` commitment and verifies exact sibling closure."""
    head_commit = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True, timeout=15
    ).strip()
    head_tree = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD^{tree}"], text=True, timeout=15
    ).strip()
    closure_paths = [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "MANIFEST.sha256",
        "architecture/franken_imports.json",
        "architecture/dependency_allowlist.toml",
        "architecture/local_qualification.toml",
    ]
    archive_path = temp_root / "clean_snapshot_closure.tar"
    extract_dir = temp_root / "clean_snapshot"
    extract_dir.mkdir(parents=True, exist_ok=True)
    with archive_path.open("wb") as fh:
        subprocess.run(
            ["git", "-C", str(repo_root), "archive", "--format=tar", "HEAD", "--", *closure_paths],
            stdout=fh,
            check=True,
            timeout=30,
        )
    with tarfile.open(archive_path, "r:") as tf:
        tf.extractall(path=extract_dir, filter="data")

    snapshot_sibling_digest = sibling_closure.compute_sibling_digest(extract_dir)
    working_sibling_digest = sibling_closure.compute_sibling_digest(repo_root)
    return {
        "headCommit": head_commit,
        "headTree": head_tree,
        "archiveSha256": sha256_file(archive_path),
        "cleanSnapshotSiblingClosureDigest": snapshot_sibling_digest,
        "workingTreeSiblingClosureDigest": working_sibling_digest,
        "siblingClosureMatchesCleanHead": snapshot_sibling_digest == working_sibling_digest,
        "cargoLockSha256": sha256_file(extract_dir / "Cargo.lock"),
        "manifestSha256": sha256_file(extract_dir / "MANIFEST.sha256"),
        "toolchainChannel": read_toolchain_channel(extract_dir),
        "workspaceVersion": read_workspace_version(extract_dir),
    }


def run_offline_harness_case(
    *,
    repo_root: Path,
    work_dir: Path,
    env: dict[str, str],
    release_id: str,
    version: str,
    targets: list[str],
    extra_args: list[str],
) -> tuple[int, dict[str, Any]]:
    script = repo_root / "scripts" / "offline_release_harness.py"
    argv = [
        sys.executable,
        str(script),
        "run",
        "--repo-root",
        str(repo_root),
        "--work-dir",
        str(work_dir),
        "--release-id",
        release_id,
        "--version",
        version,
        "--targets",
        *targets,
        *extra_args,
    ]
    proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=90)
    try:
        parsed = json.loads(proc.stdout)
    except ValueError:
        parsed = {"ok": False, "state": "failed", "stdout": proc.stdout, "stderr": proc.stderr}
    return proc.returncode, parsed


def scan_bundle_for_secrets(bundle_dir: Path) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    files_scanned = 0
    for path in sorted(bundle_dir.rglob("*")):
        if not path.is_file():
            continue
        files_scanned += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        for pat in SECRET_PATTERNS:
            if pat.search(text):
                findings.append({"file": str(path.relative_to(bundle_dir)), "pattern": pat.pattern})
    return {
        "clean": len(findings) == 0,
        "filesScanned": files_scanned,
        "findings": findings,
    }


def emit_jsonl_record(
    jsonl_path: Path,
    *,
    run_id: str,
    test_name: str,
    step_id: str,
    seed: int,
    latency_ms: int,
    obligations_open: int,
    input_digest: str,
    output_digest: str,
    outcome: str,
    error_code: str | None,
    detail: str,
) -> None:
    record = {
        "ts_ms": int(time.time() * 1000),
        "bead_id": BEAD_ID,
        "test_name": test_name,
        "step_id": step_id,
        "correlation_id": f"{run_id}:fss-200:{step_id}",
        "plane": "release",
        "seed": seed,
        "latency_ms": latency_ms,
        "obligations_open": obligations_open,
        "input_digest": input_digest,
        "output_digest": output_digest,
        "outcome": outcome,
        "error_code": error_code,
        "detail": detail,
    }
    with jsonl_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def run_rehearsal(
    *,
    repo_root: Path,
    bundle_dir: Path,
    run_id: str,
    version: str | None = None,
    need_bytes: int = DEFAULT_NEED_BYTES,
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = bundle_dir / "fss_200_dsr_rehearsal.jsonl"
    if jsonl_path.exists():
        jsonl_path.unlink()

    t_total = time.monotonic()

    # 1. Clean snapshot & exact sibling closure + live tool & capacity probes.
    with tempfile.TemporaryDirectory(prefix="fss200-rehearsal-") as td:
        temp_root = Path(td)
        t0 = time.monotonic()
        snapshot = export_clean_snapshot_and_verify(repo_root, temp_root)
        dsr_probe = probe_local_dsr()
        live_capacity = capacity_check.probe_sbh(need_bytes=need_bytes, check_path=str(repo_root))
        fss_199 = locate_latest_fss_199_summary(repo_root)
        rel_version = version or snapshot["workspaceVersion"]
        probe_ms = int((time.monotonic() - t0) * 1000)

        emit_jsonl_record(
            jsonl_path,
            run_id=run_id,
            test_name="fss_200_live_probes_and_clean_snapshot",
            step_id="clean_snapshot_and_probes",
            seed=20001,
            latency_ms=probe_ms,
            obligations_open=0,
            input_digest=snapshot["archiveSha256"],
            output_digest=snapshot["cleanSnapshotSiblingClosureDigest"],
            outcome="pass",
            error_code=None,
            detail=(
                f"head={snapshot['headCommit'][:12]} dsr_installed={dsr_probe['installed']} "
                f"dsr_hosts={len(dsr_probe['configuredHosts'])} "
                f"live_capacity={live_capacity.get('state')} fss199_present={fss_199['present']}"
            ),
        )

        # Install unavailable `gh` stub and strip GITHUB_* env vars for offline DSR proof.
        dead_bin = temp_root / "dead-gh"
        orh.install_unavailable_gh_stub(dead_bin)
        offline_env = orh.build_offline_env(dead_gh_bin_dir=dead_bin)

        # 2. Controlled positive local DSR rehearsal (2-target interrupted resume + SBOM + separated
        #    signing + upload + download-and-verify + root-last publication).
        t1 = time.monotonic()
        pos_work = temp_root / "positive"
        pos_rc, pos_res = run_offline_harness_case(
            repo_root=repo_root,
            work_dir=pos_work,
            env=offline_env,
            release_id=f"rel:fss-200:{run_id}:positive",
            version=rel_version,
            targets=["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            extra_args=["--simulate-capacity", "sufficient"],
        )
        pos_ver = orh.verify_rehearsal_receipt(pos_work / "offline_release_rehearsal_receipt.json")
        if pos_rc != 0 or pos_res.get("state") != "published_verified" or not pos_ver.get("ok"):
            raise RuntimeError(f"positive offline DSR rehearsal failed: rc={pos_rc} res={pos_res} ver={pos_ver}")
        pos_ms = int((time.monotonic() - t1) * 1000)

        emit_jsonl_record(
            jsonl_path,
            run_id=run_id,
            test_name="fss_200_positive_offline_dsr_rehearsal",
            step_id="controlled_root_last_publication",
            seed=20002,
            latency_ms=pos_ms,
            obligations_open=0,
            input_digest=snapshot["cleanSnapshotSiblingClosureDigest"],
            output_digest=str(pos_res["receiptDigest"]),
            outcome="pass",
            error_code=None,
            detail="offline 2-target resume + SBOM + separated signing + upload + download-verify + root-last verified",
        )

        # 3. Retained negative-evidence & fault-injection matrix (7 fail-closed negative scenarios!).
        negative_cases: list[dict[str, Any]] = []
        reproducers: list[dict[str, str]] = []

        # 3a. Real live host negative evidence (capacity + missing native hosts).
        live_capacity_state = str(live_capacity.get("state", "unknown"))
        if live_capacity_state != "sufficient":
            negative_cases.append(
                {
                    "id": "NEG-CAPACITY-LIVE-HOST",
                    "kind": "live_host_disk_pressure",
                    "expectedFailure": True,
                    "observedState": f"live_capacity_{live_capacity_state}",
                    "telemetry": live_capacity,
                    "authoritativePromotionBlocked": True,
                    "detail": "Live host capacity probe reported non-sufficient headroom; authoritative release blocked honestly without bypassing sbh.",
                }
            )
            reproducers.append(
                {
                    "id": "NEG-CAPACITY-LIVE-HOST",
                    "command": f"python3 scripts/capacity_check.py --need {need_bytes}",
                }
            )

        if not dsr_probe["configuredHosts"]:
            negative_cases.append(
                {
                    "id": "NEG-NATIVE-HOSTS-UNCONFIGURED",
                    "kind": "missing_remote_native_hosts",
                    "expectedFailure": True,
                    "observedState": "non_linux_native_targets_unbuilt",
                    "missingTargets": ["aarch64-apple-darwin", "x86_64-pc-windows-msvc"],
                    "dsrVersion": dsr_probe["version"],
                    "authoritativePromotionBlocked": True,
                    "detail": "dsr status reports hosts=[]; macOS/Windows native binaries are unbuilt and must never be cross-compiled or partially blessed.",
                }
            )
            reproducers.append(
                {
                    "id": "NEG-NATIVE-HOSTS-UNCONFIGURED",
                    "command": "dsr status --json",
                }
            )

        # 3b. Exercised fail-closed fault cases against offline_release_harness.py.
        fault_specs = [
            (
                "NEG-PARTIAL-MATRIX",
                "blocked_partial_matrix",
                ["--simulate-capacity", "sufficient", "--no-matrix-resume"],
                "partial target matrix without resume refused fail-closed",
            ),
            (
                "NEG-CAPACITY-INSUFFICIENT",
                "blocked_capacity",
                ["--simulate-capacity", "insufficient"],
                "insufficient disk capacity refused before build",
            ),
            (
                "NEG-DIRTY-SNAPSHOT",
                "blocked_dirty_snapshot",
                ["--simulate-capacity", "sufficient", "--simulate-dirty-snapshot"],
                "dirty working tree refused fail-closed",
            ),
            (
                "NEG-SBOM-TAMPER",
                "blocked_sbom",
                ["--simulate-capacity", "sufficient", "--simulate-sbom-tamper"],
                "SBOM/Cargo.lock unadmitted package drift refused fail-closed",
            ),
            (
                "NEG-CORRUPT-DOWNLOAD",
                "blocked_publication",
                ["--simulate-capacity", "sufficient", "--simulate-pub-fault", "corrupt_download"],
                "post-upload byte corruption caught by download-and-verify",
            ),
            (
                "NEG-LOST-ACK-INDETERMINATE",
                "indeterminate",
                ["--simulate-capacity", "sufficient", "--simulate-pub-fault", "lost_ack_published"],
                "lost publication ACK preserved explicitly as indeterminate awaiting reconciliation",
            ),
            (
                "NEG-CANCELLED-BOUNDARY",
                "cancelled",
                ["--simulate-capacity", "sufficient", "--cancel-at-stage", "signing_authority"],
                "cancellation at signing_authority boundary leaves zero partial published root",
            ),
        ]

        for idx, (neg_id, expected_state, extra_args, desc) in enumerate(fault_specs, start=1):
            tf = time.monotonic()
            case_dir = temp_root / f"neg_{idx}"
            rc, res = run_offline_harness_case(
                repo_root=repo_root,
                work_dir=case_dir,
                env=offline_env,
                release_id=f"rel:fss-200:{run_id}:{neg_id.lower()}",
                version=rel_version,
                targets=["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                extra_args=extra_args,
            )
            observed_state = str(res.get("state", "unknown"))
            ver = orh.verify_rehearsal_receipt(case_dir / "offline_release_rehearsal_receipt.json")
            if rc == 0 or observed_state != expected_state or not ver.get("ok"):
                raise RuntimeError(
                    f"negative fault {neg_id} failed expectation: rc={rc} expected={expected_state} observed={observed_state} ver={ver}"
                )
            ms = int((time.monotonic() - tf) * 1000)
            negative_cases.append(
                {
                    "id": neg_id,
                    "kind": "exercised_fault_injection",
                    "expectedState": expected_state,
                    "observedState": observed_state,
                    "exitCode": rc,
                    "receiptDigest": res.get("receiptDigest"),
                    "recoveryGuidance": res.get("recoveryGuidance"),
                    "detail": desc,
                }
            )
            reproducers.append(
                {
                    "id": neg_id,
                    "command": (
                        f"python3 scripts/offline_release_harness.py run --work-dir /tmp/repro-{neg_id.lower()} "
                        f"--release-id rel:repro:{neg_id.lower()} --version {rel_version} "
                        f"--targets x86_64-unknown-linux-gnu aarch64-apple-darwin {' '.join(extra_args)}"
                    ),
                }
            )
            emit_jsonl_record(
                jsonl_path,
                run_id=run_id,
                test_name=f"fss_200_negative_{neg_id.lower().replace('-', '_')}",
                step_id=neg_id.lower(),
                seed=20010 + idx,
                latency_ms=ms,
                obligations_open=1 if expected_state == "indeterminate" else 0,
                input_digest=snapshot["cleanSnapshotSiblingClosureDigest"],
                output_digest=str(res.get("receiptDigest", sha256_bytes(neg_id.encode()))),
                outcome="pass",
                error_code=observed_state,
                detail=desc,
            )

        # 3c. Tampered receipt self-verification check (must detect digest mismatch!).
        tamper_path = pos_work / "tampered_receipt.json"
        tampered_doc = json.loads((pos_work / "offline_release_rehearsal_receipt.json").read_text(encoding="utf-8"))
        tampered_doc["version"] = "9.9.9-forged"
        tamper_path.write_text(json.dumps(tampered_doc), encoding="utf-8")
        tamper_ver = orh.verify_rehearsal_receipt(tamper_path)
        if tamper_ver.get("ok") is not False or tamper_ver.get("state") != "tampered":
            raise RuntimeError(f"tampered receipt verification failed to catch forgery: {tamper_ver}")
        negative_cases.append(
            {
                "id": "NEG-RECEIPT-TAMPER",
                "kind": "cryptographic_tamper_detection",
                "expectedState": "tampered",
                "observedState": tamper_ver.get("state"),
                "detail": "modifying a single version field in a sealed receipt fails verify_rehearsal_receipt fail-closed",
            }
        )

    # 4. Write negative_evidence.json & reproducers.json atomically.
    negative_doc = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "beadId": BEAD_ID,
        "runId": run_id,
        "negativeEvidenceCount": len(negative_cases),
        "cases": negative_cases,
    }
    reproducers_doc = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "beadId": BEAD_ID,
        "runId": run_id,
        "reproducers": reproducers,
    }
    neg_path = bundle_dir / "negative_evidence.json"
    rep_path = bundle_dir / "reproducers.json"
    qualification_receipt.write_json_atomic(neg_path, negative_doc, sort_keys=True)
    qualification_receipt.write_json_atomic(rep_path, reproducers_doc, sort_keys=True)

    # Secret scan over retained files before sealing the final receipt.
    secret_scan = scan_bundle_for_secrets(bundle_dir)
    if not secret_scan["clean"]:
        raise RuntimeError(f"secret scan detected forbidden patterns: {secret_scan['findings']}")

    # Honest exclusions & claim scope.
    exclusions: list[str] = []
    if live_capacity.get("state") != "sufficient":
        exclusions.append(f"live_host_capacity_gate:{live_capacity.get('state')}")
    if not dsr_probe["configuredHosts"]:
        exclusions.append("remote_native_build_hosts_unconfigured:macos_arm64,windows_x86_64")
    exclusions.append("owner_gated_ml_eval_corpus:fss-yslqz")

    artifact_digests = {
        "negative_evidence.json": sha256_file(neg_path),
        "reproducers.json": sha256_file(rep_path),
        "fss_200_dsr_rehearsal.jsonl": sha256_file(jsonl_path),
    }

    receipt_body: dict[str, Any] = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "beadId": BEAD_ID,
        "beadRef": "FSS-200",
        "runId": run_id,
        "status": "rehearsal_passed_with_retained_negative_evidence",
        "authoritativePublicReleaseGranted": False,
        "grantsEffectAuthority": False,
        "durationMs": int((time.monotonic() - t_total) * 1000),
        "cleanSnapshot": snapshot,
        "dsrProbe": dsr_probe,
        "liveHostCapacity": live_capacity,
        "fss199OneVersionProof": fss_199,
        "positiveRehearsal": {
            "state": pos_res["state"],
            "receiptDigest": pos_res["receiptDigest"],
            "targets": ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "githubHostedUsed": False,
            "ghUnavailableProbeExit": pos_res["details"]["ghUnavailableProbe"]["exitCode"],
        },
        "negativeEvidenceCount": len(negative_cases),
        "exclusions": exclusions,
        "secretScan": secret_scan,
        "artifactDigests": artifact_digests,
        "reproCommand": "bash scripts/e2e/fss_200_local_dsr_release_rehearsal.sh --working-tree",
    }
    receipt_body["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt_body))
    receipt_path = bundle_dir / "rehearsal_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt_body, sort_keys=True)
    return receipt_body


def verify_bundle(bundle_dir: Path) -> dict[str, Any]:
    receipt_path = bundle_dir / "rehearsal_receipt.json"
    if not receipt_path.is_file():
        return {"ok": False, "state": "missing_receipt", "detail": str(receipt_path)}
    try:
        doc = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "state": "corrupt_json", "detail": str(exc)}
    if not isinstance(doc, dict):
        return {"ok": False, "state": "corrupt_structure", "detail": "receipt root must be object"}
    if doc.get("format") != BUNDLE_FORMAT:
        return {"ok": False, "state": "unknown_format", "detail": str(doc.get("format"))}
    if doc.get("version") != BUNDLE_VERSION:
        return {"ok": False, "state": "unsupported_version", "detail": str(doc.get("version"))}
    if doc.get("grantsEffectAuthority") is not False:
        return {"ok": False, "state": "authority_violation", "detail": "grantsEffectAuthority must be false"}

    recorded_digest = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    expected_digest = sha256_bytes(canonical_json_bytes(body))
    if recorded_digest != expected_digest:
        return {
            "ok": False,
            "state": "bundle_digest_mismatch",
            "recorded": recorded_digest,
            "expected": expected_digest,
        }

    artifact_digests = doc.get("artifactDigests")
    if not isinstance(artifact_digests, dict) or not artifact_digests:
        return {"ok": False, "state": "missing_artifact_digests"}
    for name, expected_sha in artifact_digests.items():
        if "/" in name or "\\" in name or ".." in name:
            return {"ok": False, "state": "invalid_artifact_name", "name": name}
        target = bundle_dir / name
        if not target.is_file():
            return {"ok": False, "state": "missing_artifact", "name": name}
        actual_sha = sha256_file(target)
        if actual_sha != expected_sha:
            return {
                "ok": False,
                "state": "artifact_digest_mismatch",
                "name": name,
                "recorded": expected_sha,
                "actual": actual_sha,
            }

    secret_scan = scan_bundle_for_secrets(bundle_dir)
    if not secret_scan["clean"]:
        return {"ok": False, "state": "secret_leak_detected", "findings": secret_scan["findings"]}

    return {
        "ok": True,
        "state": "verified",
        "bundleDigest": recorded_digest,
        "status": doc.get("status"),
        "authoritativePublicReleaseGranted": doc.get("authoritativePublicReleaseGranted"),
        "negativeEvidenceCount": doc.get("negativeEvidenceCount"),
        "exclusions": doc.get("exclusions"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FSS-200 local DSR release rehearsal & negative-evidence bundle")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, required=True)
    p_run.add_argument("--run-id", default=time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    p_run.add_argument("--version", default=None)
    p_run.add_argument("--need-bytes", type=int, default=DEFAULT_NEED_BYTES)

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        receipt = run_rehearsal(
            repo_root=args.repo_root.resolve(),
            bundle_dir=args.bundle_dir.resolve(),
            run_id=args.run_id,
            version=args.version,
            need_bytes=args.need_bytes,
        )
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return 0
    ver = verify_bundle(args.bundle_dir.resolve())
    print(json.dumps(ver, indent=2, sort_keys=True))
    return 0 if ver.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
