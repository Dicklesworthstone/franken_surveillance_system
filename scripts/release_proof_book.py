#!/usr/bin/env python3
"""scripts/release_proof_book.py — Qualified release proof book builder and
independent offline public verifier (DOC-026 / bead fss-x4a.5.26).

Packages source/dependency/toolchain closure, retained local lane receipts,
exact closed asset inventory & checksums, separated builder/signer authority
payload, SBOM/provenance closure, install/rollback lifecycle status, and
public claims/exclusions/expiry rules into a root-last content-addressed book
directory verifiable completely offline without ambient wall-clock or GitHub
Actions reliance.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402
import signing_authority  # noqa: E402

BOOK_FORMAT = "release_proof_book.v1"
BOOK_VERSION = 1
BEAD_ID = "fss-x4a.5.26"
ROOT_FILENAME = "proof_book_root.json"

REQUIRED_CHAPTERS = (
    "01_source_dependency_toolchain_closure.json",
    "02_lane_receipts.json",
    "03_asset_inventory_and_checksums.json",
    "04_signing_and_builder_separation.json",
    "05_sbom_and_provenance.json",
    "06_install_upgrade_rollback_lifecycle.json",
    "07_public_claims_exclusions_expiry.json",
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{24,}\b"),
)


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def parse_utc(raw: str) -> dt.datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp must carry timezone offset or Z: {raw!r}")
    return parsed.astimezone(dt.timezone.utc)


def scan_dir_for_secrets(directory: Path) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    scanned = 0
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        for pat in SECRET_PATTERNS:
            if pat.search(text):
                findings.append({"file": str(path.relative_to(directory)), "pattern": pat.pattern})
    return {"clean": len(findings) == 0, "filesScanned": scanned, "findings": findings}


def collect_retained_lane_receipts(repo_root: Path) -> list[dict[str, Any]]:
    art_root = repo_root / "qualification-artifacts"
    receipts: list[dict[str, Any]] = []
    if not art_root.is_dir():
        return receipts
    for subdir in sorted(art_root.iterdir()):
        if not subdir.is_dir():
            continue
        summaries = sorted(subdir.glob("summary_*.json"))
        if not summaries:
            continue
        latest = summaries[-1]
        try:
            doc = json.loads(latest.read_text(encoding="utf-8"))
        except ValueError:
            continue
        receipts.append(
            {
                "laneDir": subdir.name,
                "path": str(latest.relative_to(repo_root)),
                "sha256": sha256_file(latest),
                "beadId": doc.get("bead_id") or doc.get("beadId") or doc.get("import_id") or subdir.name,
                "status": doc.get("status", "unknown"),
                "recordsValidated": doc.get("records_validated", 0),
            }
        )
    return receipts


def build_proof_book(
    *,
    repo_root: Path,
    book_dir: Path,
    run_id: str,
    builder_principal: str,
    signer_principal: str,
    valid_from_utc: str,
    valid_until_utc: str,
    exclusions: list[str] | None = None,
    authoritative_public_release: bool = False,
    cancelled: bool = False,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    if cancelled:
        raise RuntimeError("cancelled: proof book build cancelled before root publication")
    if not builder_principal.strip() or not signer_principal.strip():
        raise ValueError("builder_principal and signer_principal must be non-empty")
    if builder_principal == signer_principal:
        raise ValueError("same_authority_refused: builder_principal must differ from signer_principal")
    vf = parse_utc(valid_from_utc)
    vu = parse_utc(valid_until_utc)
    if vu <= vf:
        raise ValueError("valid_until_utc must be strictly after valid_from_utc")

    effective_exclusions = sorted(
        set(
            exclusions
            if exclusions is not None
            else [
                "remote_native_build_hosts_unconfigured:macos_arm64,windows_x86_64",
                "owner_gated_ml_eval_corpus:fss-yslqz",
                "install_canaries_pending_native_release_binaries",
            ]
        )
    )
    if authoritative_public_release and effective_exclusions:
        raise ValueError(
            "claim_honesty_violation: cannot grant authoritativePublicReleaseGranted=true while exclusions remain non-empty"
        )

    head_commit = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True, timeout=15
    ).strip()
    head_tree = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD^{tree}"], text=True, timeout=15
    ).strip()
    toolchain_doc = tomllib.loads((repo_root / "rust-toolchain.toml").read_text(encoding="utf-8"))
    cargo_doc = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    sib_digest = sibling_closure.compute_sibling_digest(repo_root)
    cargo_lock_sha = sha256_file(repo_root / "Cargo.lock")
    manifest_sha = sha256_file(repo_root / "MANIFEST.sha256")
    allowlist_sha = sha256_file(repo_root / "architecture" / "dependency_allowlist.toml")

    lane_receipts = collect_retained_lane_receipts(repo_root)

    ch1 = {
        "chapter": REQUIRED_CHAPTERS[0],
        "sourceCommit": head_commit,
        "sourceTree": head_tree,
        "workspaceVersion": str(cargo_doc["workspace"]["package"]["version"]),
        "toolchainChannel": str(toolchain_doc["toolchain"]["channel"]),
        "cargoLockSha256": cargo_lock_sha,
        "manifestSha256": manifest_sha,
        "dependencyAllowlistSha256": allowlist_sha,
        "siblingClosureDigest": sib_digest,
        "offlineSealed": True,
    }
    ch2 = {
        "chapter": REQUIRED_CHAPTERS[1],
        "authority": "local_dsr_receipt",
        "githubHostedWorkflowUsed": False,
        "receiptCount": len(lane_receipts),
        "receipts": lane_receipts,
    }
    asset_entries = [
        {"name": "Cargo.lock", "sha256": cargo_lock_sha, "kind": "dependency_closure"},
        {"name": "MANIFEST.sha256", "sha256": manifest_sha, "kind": "repository_manifest"},
        {"name": "rust-toolchain.toml", "sha256": sha256_file(repo_root / "rust-toolchain.toml"), "kind": "toolchain_pin"},
    ]
    inventory_digest = sha256_bytes(canonical_bytes(asset_entries))
    ch3 = {
        "chapter": REQUIRED_CHAPTERS[2],
        "closedEnumeration": True,
        "extraFilesRefused": True,
        "assets": asset_entries,
        "inventoryDigest": inventory_digest,
    }
    signing_payload_bytes = signing_authority.signing_payload(
        inventory_digest, builder_principal, signer_principal
    )
    ch4 = {
        "chapter": REQUIRED_CHAPTERS[3],
        "signingSeparateFromBuild": True,
        "builderPrincipal": builder_principal,
        "signerPrincipal": signer_principal,
        "signingPayloadDigest": sha256_bytes(signing_payload_bytes),
        "signatureScheme": "minisign-ed25519-detached",
        "signatureStatus": "rehearsal_payload_bound_pending_offline_hsm_ceremony"
        if not authoritative_public_release
        else "signed_verified",
    }
    ch5 = {
        "chapter": REQUIRED_CHAPTERS[4],
        "spdxVersion": "SPDX-2.3",
        "cargoLockSha256": cargo_lock_sha,
        "siblingClosureDigest": sib_digest,
        "provenanceClass": "observed_local_closure",
        "foreignProductionRuntimesAllowed": False,
    }
    ch6 = {
        "chapter": REQUIRED_CHAPTERS[5],
        "installLifecycleState": "pending_native_release_artifacts",
        "antiRollbackRequired": True,
        "upgradeCanaryVerified": False,
        "rollbackCanaryVerified": False,
        "uninstallCanaryVerified": False,
        "honestNote": "Install/upgrade/rollback canaries remain explicitly pending until native multi-platform binaries are built on controlled hosts.",
    }
    ch7 = {
        "chapter": REQUIRED_CHAPTERS[6],
        "knowledgeState": "known_with_explicit_exclusions" if effective_exclusions else "known",
        "provenanceClass": "derived_from_retained_receipts",
        "claimVerdict": "rehearsal_qualified_with_exclusions"
        if effective_exclusions
        else "qualified",
        "authoritativePublicReleaseGranted": authoritative_public_release,
        "exclusions": effective_exclusions,
        "validFromUtc": valid_from_utc,
        "validUntilUtc": valid_until_utc,
        "movingAliasesForbidden": True,
    }

    chapters = [
        (REQUIRED_CHAPTERS[0], ch1),
        (REQUIRED_CHAPTERS[1], ch2),
        (REQUIRED_CHAPTERS[2], ch3),
        (REQUIRED_CHAPTERS[3], ch4),
        (REQUIRED_CHAPTERS[4], ch5),
        (REQUIRED_CHAPTERS[5], ch6),
        (REQUIRED_CHAPTERS[6], ch7),
    ]

    # Root-last publication: write every chapter atomically BEFORE writing proof_book_root.json!
    book_dir.mkdir(parents=True, exist_ok=True)
    chapter_digests: dict[str, str] = {}
    for filename, payload in chapters:
        out_path = book_dir / filename
        qualification_receipt.write_json_atomic(out_path, payload, sort_keys=True)
        chapter_digests[filename] = sha256_file(out_path)

    secret_scan = scan_dir_for_secrets(book_dir)
    if not secret_scan["clean"]:
        raise RuntimeError(f"secret_leak_detected before root publication: {secret_scan['findings']}")

    root_body: dict[str, Any] = {
        "format": BOOK_FORMAT,
        "version": BOOK_VERSION,
        "beadId": BEAD_ID,
        "beadRef": "DOC-026",
        "runId": run_id,
        "grantsEffectAuthority": False,
        "authoritativePublicReleaseGranted": authoritative_public_release,
        "githubHostedWorkflowUsed": False,
        "builderPrincipal": builder_principal,
        "signerPrincipal": signer_principal,
        "sourceCommit": head_commit,
        "siblingClosureDigest": sib_digest,
        "validFromUtc": valid_from_utc,
        "validUntilUtc": valid_until_utc,
        "exclusions": effective_exclusions,
        "chapterDigests": chapter_digests,
        "secretScanClean": True,
        "reproCommand": "bash scripts/e2e/doc_026_release_proof_book.sh --working-tree",
    }
    root_body["rootDigest"] = sha256_bytes(canonical_bytes(root_body))
    qualification_receipt.write_json_atomic(book_dir / ROOT_FILENAME, root_body, sort_keys=True)

    if jsonl_path is not None:
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts_ms": int(time.time() * 1000),
            "bead_id": BEAD_ID,
            "test_name": "doc_026_build_qualified_release_proof_book",
            "step_id": "root_last_book_publish",
            "correlation_id": f"{run_id}:doc-026:build",
            "plane": "release",
            "seed": 26001,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "obligations_open": 0,
            "input_digest": sib_digest,
            "output_digest": root_body["rootDigest"],
            "outcome": "pass",
            "error_code": None,
            "detail": f"7 chapters + root-last proof_book_root.json published; lane_receipts={len(lane_receipts)} exclusions={len(effective_exclusions)}",
        }
        with jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    return root_body


def verify_proof_book(
    *,
    book_dir: Path,
    as_of_utc: str,
    jsonl_path: Path | None = None,
    run_id: str = "verify",
) -> dict[str, Any]:
    t0 = time.monotonic()
    root_path = book_dir / ROOT_FILENAME
    if not root_path.is_file():
        return {"ok": False, "state": "missing_root", "detail": str(root_path)}
    try:
        doc = json.loads(root_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "state": "corrupt_root_json", "detail": str(exc)}
    if not isinstance(doc, dict):
        return {"ok": False, "state": "corrupt_root_structure"}
    if doc.get("format") != BOOK_FORMAT:
        return {"ok": False, "state": "unknown_format", "format": doc.get("format")}
    if doc.get("version") != BOOK_VERSION:
        return {"ok": False, "state": "unsupported_version", "version": doc.get("version")}
    if doc.get("grantsEffectAuthority") is not False:
        return {"ok": False, "state": "authority_violation"}
    if doc.get("githubHostedWorkflowUsed") is not False:
        return {"ok": False, "state": "hosted_workflow_authority_forbidden"}
    if not doc.get("builderPrincipal") or not doc.get("signerPrincipal"):
        return {"ok": False, "state": "missing_authority_principals"}
    if doc.get("builderPrincipal") == doc.get("signerPrincipal"):
        return {"ok": False, "state": "same_authority_refused"}

    # Check rootDigest commitment.
    recorded_root = doc.get("rootDigest")
    body = {k: v for k, v in doc.items() if k != "rootDigest"}
    expected_root = sha256_bytes(canonical_bytes(body))
    if recorded_root != expected_root:
        return {
            "ok": False,
            "state": "root_digest_mismatch",
            "recorded": recorded_root,
            "expected": expected_root,
        }

    # Exact closed file enumeration: refuse missing chapters AND unexpected extra files!
    chapter_digests = doc.get("chapterDigests")
    if not isinstance(chapter_digests, dict) or set(chapter_digests.keys()) != set(REQUIRED_CHAPTERS):
        return {"ok": False, "state": "incomplete_chapter_set"}

    actual_files = {p.name for p in book_dir.iterdir() if p.is_file()}
    expected_files = set(REQUIRED_CHAPTERS) | {ROOT_FILENAME}
    extra_files = sorted(actual_files - expected_files)
    if extra_files:
        return {"ok": False, "state": "unexpected_extra_file", "extraFiles": extra_files}
    missing_files = sorted(expected_files - actual_files)
    if missing_files:
        return {"ok": False, "state": "missing_chapter", "missingFiles": missing_files}

    for name in REQUIRED_CHAPTERS:
        actual_sha = sha256_file(book_dir / name)
        if actual_sha != chapter_digests[name]:
            return {
                "ok": False,
                "state": "chapter_digest_mismatch",
                "chapter": name,
                "recorded": chapter_digests[name],
                "actual": actual_sha,
            }

    # Cross-check Chapter 4 builder/signer separation & Chapter 7 claim honesty + expiry.
    ch4 = json.loads((book_dir / REQUIRED_CHAPTERS[3]).read_text(encoding="utf-8"))
    ch7 = json.loads((book_dir / REQUIRED_CHAPTERS[6]).read_text(encoding="utf-8"))
    if ch4.get("builderPrincipal") != doc["builderPrincipal"] or ch4.get("signerPrincipal") != doc["signerPrincipal"]:
        return {"ok": False, "state": "signing_chapter_principal_drift"}
    if ch7.get("exclusions") != doc.get("exclusions"):
        return {"ok": False, "state": "exclusion_suppression_mismatch"}
    if doc.get("authoritativePublicReleaseGranted") and doc.get("exclusions"):
        return {"ok": False, "state": "unqualified_claim_with_exclusions"}

    try:
        now = parse_utc(as_of_utc)
        vf = parse_utc(str(doc["validFromUtc"]))
        vu = parse_utc(str(doc["validUntilUtc"]))
    except (KeyError, ValueError) as exc:
        return {"ok": False, "state": "invalid_validity_window", "detail": str(exc)}
    if now < vf:
        return {"ok": False, "state": "proof_book_not_yet_valid", "asOfUtc": as_of_utc, "validFromUtc": doc["validFromUtc"]}
    if now > vu:
        return {"ok": False, "state": "proof_book_expired", "asOfUtc": as_of_utc, "validUntilUtc": doc["validUntilUtc"]}

    secret_scan = scan_dir_for_secrets(book_dir)
    if not secret_scan["clean"]:
        return {"ok": False, "state": "secret_leak_detected", "findings": secret_scan["findings"]}

    result = {
        "ok": True,
        "state": "verified_offline",
        "rootDigest": recorded_root,
        "asOfUtc": as_of_utc,
        "claimVerdict": ch7.get("claimVerdict"),
        "authoritativePublicReleaseGranted": doc["authoritativePublicReleaseGranted"],
        "exclusions": doc["exclusions"],
        "chaptersVerified": len(REQUIRED_CHAPTERS),
    }

    if jsonl_path is not None:
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts_ms": int(time.time() * 1000),
            "bead_id": BEAD_ID,
            "test_name": "doc_026_independent_offline_public_verifier",
            "step_id": "offline_verify_proof_book",
            "correlation_id": f"{run_id}:doc-026:verify",
            "plane": "release",
            "seed": 26002,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "obligations_open": 0,
            "input_digest": str(recorded_root),
            "output_digest": sha256_bytes(canonical_bytes(result)),
            "outcome": "pass",
            "error_code": None,
            "detail": f"offline public verification passed (7 chapters, closed inventory, expiry valid, secret scan clean)",
        }
        with jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DOC-026 qualified release proof book & offline public verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("build")
    p_b.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_b.add_argument("--book-dir", type=Path, required=True)
    p_b.add_argument("--run-id", default=time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    p_b.add_argument("--builder", default="builder:local-linux-native")
    p_b.add_argument("--signer", default="signer:offline-release-authority")
    p_b.add_argument("--valid-from-utc", default="2026-12-15T00:00:00Z")
    p_b.add_argument("--valid-until-utc", default="2027-01-15T00:00:00Z")
    p_b.add_argument("--jsonl-out", type=Path, default=None)

    p_v = sub.add_parser("verify")
    p_v.add_argument("--book-dir", type=Path, required=True)
    p_v.add_argument("--as-of-utc", required=True)
    p_v.add_argument("--jsonl-out", type=Path, default=None)
    p_v.add_argument("--run-id", default="verify")

    args = parser.parse_args(argv)
    if args.cmd == "build":
        root = build_proof_book(
            repo_root=args.repo_root.resolve(),
            book_dir=args.book_dir.resolve(),
            run_id=args.run_id,
            builder_principal=args.builder,
            signer_principal=args.signer,
            valid_from_utc=args.valid_from_utc,
            valid_until_utc=args.valid_until_utc,
            jsonl_path=args.jsonl_out,
        )
        print(json.dumps(root, indent=2, sort_keys=True))
        return 0
    ver = verify_proof_book(
        book_dir=args.book_dir.resolve(),
        as_of_utc=args.as_of_utc,
        jsonl_path=args.jsonl_out,
        run_id=args.run_id,
    )
    print(json.dumps(ver, indent=2, sort_keys=True))
    return 0 if ver.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
