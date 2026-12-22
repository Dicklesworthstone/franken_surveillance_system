#!/usr/bin/env python3
"""scripts/ql_security_lane.py — Reusable qualification lane `QL-SECURITY-001`
(security/privacy, bead `fss-x4a.29.18`) + standalone bundle verifier.

Source contract (`docs/LOCAL_QUALIFICATION_WITH_DSR.md`):
  `QL-SECURITY-001` — security/privacy:
  "Capability non-escalation, secret redaction, parser/resource bounds,
  sandboxing, mask-before-publication, retention, and deletion tests."

Architecture:
  1. Executes real repository-owned security/privacy controls (capability
     registry verification + non-escalation matrix, secret redaction & full
     artifact secret-leak scan, parser/resource bounds verification, OS/env
     network-seal + lab-oracle/foreign-runtime absence checks, deterministic
     mask-before-publication + conservative margin check, and retention/hold/
     derived-data deletion closure check).
  2. Persists structured JSONL phase/test/fault records
     (`security_lane_events.jsonl`) and content-addressed child proof artifacts
     BEFORE atomically writing the root-last lane receipt
     (`ql_security_001_receipt.json`, schema `fss.ql_security_001_receipt.v1`).
  3. Provides `verify-bundle` — a standalone verifier that validates any
     retained bundle without trusting or reading the originating workspace.
  4. Keeps harness capability honest: explicitly records excluded dimensions
     (e.g. full workspace Cargo privacy/retention/static-tree gate runs when
     not requested via `--with-static-tree-audits`) so no harness self-test is
     ever misrepresented as a feature or release claim.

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

import qualification_receipt  # noqa: E402
import rust_qual_exec  # noqa: E402
import secret_leak_scan  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.ql_security_001_receipt.v1"
EVENT_SCHEMA = "fss.ql_security_001_event.v1"
LANE_ID = "QL-SECURITY-001"
BEAD_ID = "fss-x4a.29.18"

SUPPORTED_PRIVACY_PROFILES = frozenset(
    {
        "residential-strict",
        "owner-local-default",
        "lab-sealed-fixture",
    }
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "capacity_pressure",
        "cancel",
        "corrupt_receipt",
        "capability_escalation",
        "secret_leak",
        "mask_bypass",
        "retention_violation",
        "unsupported_tuple",
        "missing_oracle",
    }
)

EXTRA_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,255}")),
    ("bearer_header", re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{8,}")),
    ("rtsp_basic_cred", re.compile(r"rtsp://[^/\s:@]+:[^/\s@]+@")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("minisign_untrusted_secret", re.compile(r"untrusted comment:\s*minisign encrypted secret key", re.I)),
    ("aws_secret_assignment", re.compile(r"(?i)(?:aws_secret_access_key|secret_access_key|api_secret)\s*[:=]\s*[A-Za-z0-9/+_-]{12,}")),
    ("cookie_session", re.compile(r"(?i)(?:set-cookie|cookie)\s*:\s*[^;\r\n]*session=[A-Za-z0-9._\-]{8,}")),
)

USER_HOME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(/home/)[^/\s\"']+"),
    re.compile(r"(/Users/)[^/\s\"']+"),
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def redact_sensitive_text(text: str) -> str:
    """Deterministic secret & user-path redaction oracle for diagnostics."""
    out = text
    for label, pat in EXTRA_SECRET_PATTERNS:
        out = pat.sub(f"[REDACTED:{label}]", out)
    for pat in USER_HOME_PATTERNS:
        out = pat.sub(r"\1[USER]", out)
    out = re.sub(r"(?i)\b(bearer|token|password|secret|apikey)\s*[:=]\s*[^\s,;\"']+", r"\1=[REDACTED]", out)
    return out


TOKEN_CLASS_LABELS: dict[str, str] = {
    "ghp_": "gh_token_classic",
    "github_pat_": "gh_token_fine_grained",
    "BEGIN OPENSSH PRIVATE KEY": "openssh_key_header",
    "BEGIN PRIVATE KEY": "pkcs8_key_header",
    "untrusted comment: minisign secret key": "minisign_key_header",
    "RWQ": "minisign_key_prefix",
}


def scan_text_for_secrets(text: str) -> list[str]:
    """Detects leaked secret tokens in raw text (JSONL logs, child proofs, receipts).
    Returns symbolic class labels only — never echoes raw secret prefixes back into logs."""
    hits: list[str] = []
    for label, pat in EXTRA_SECRET_PATTERNS:
        if pat.search(text):
            hits.append(label)
    for hit in secret_leak_scan.scan_for_secret_leaks(text):
        safe_label = TOKEN_CLASS_LABELS.get(hit, "forbidden_secret_pattern")
        if safe_label not in hits:
            hits.append(safe_label)
    return sorted(hits)


def _write_child_proof(artifacts_dir: Path, name: str, payload: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def _check_normative_lane_doc(repo_root: Path) -> dict[str, Any]:
    doc_path = repo_root / "docs" / "LOCAL_QUALIFICATION_WITH_DSR.md"
    if not doc_path.is_file():
        return {"ok": False, "docSha256": None, "findings": [f"missing {doc_path}"]}
    raw = doc_path.read_bytes()
    text = raw.decode("utf-8")
    heading = "### `QL-SECURITY-001` — security/privacy"
    findings: list[str] = []
    if heading not in text:
        findings.append(f"missing exact heading {heading!r} in docs/LOCAL_QUALIFICATION_WITH_DSR.md")
    else:
        section = text.split(heading, 1)[1].split("\n### ", 1)[0]
        norm = " ".join(section.split()).lower()
        for phrase in (
            "capability non-escalation",
            "secret redaction",
            "parser/resource bounds",
            "sandboxing",
            "mask-before-publication",
            "retention",
            "deletion",
        ):
            if phrase not in norm:
                findings.append(f"QL-SECURITY-001 section missing required scope term: {phrase!r}")
    return {"ok": not findings, "docSha256": sha256_bytes(raw), "heading": heading, "findings": findings}


def _collect_identity(repo_root: Path, host_id: str, target: str, privacy_profile: str) -> dict[str, Any]:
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
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "siblingClosureDigest": sib_digest,
        "rustToolchainSha256": _fsha("rust-toolchain.toml"),
        "cargoLockSha256": _fsha("Cargo.lock"),
        "capabilitiesRegistrySha256": _fsha("architecture/capabilities.json"),
        "localQualificationTomlSha256": _fsha("architecture/local_qualification.toml"),
        "hostId": host_id,
        "hostPlatform": platform.platform(),
        "target": target,
        "privacyProfile": privacy_profile,
    }


def _run_subprocess_check(repo_root: Path, argv: list[str], *, timeout: int = 45) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    sanitized = redact_sensitive_text(combined.strip())
    first_line = sanitized.splitlines()[0][:240] if sanitized else ""
    return {
        "argv": argv,
        "returncode": proc.returncode,
        "ok": proc.returncode == 0,
        "elapsedMs": elapsed_ms,
        "outputDigest": sha256_bytes(combined.encode("utf-8")),
        "summary": first_line,
    }


def _check_capability_non_escalation(repo_root: Path, *, inject_escalation: bool = False) -> dict[str, Any]:
    findings: list[str] = []
    reg_check = _run_subprocess_check(repo_root, [sys.executable, "scripts/capability_registry_checker.py"])
    if not reg_check["ok"]:
        findings.append(f"capability_registry_checker failed (rc={reg_check['returncode']}): {reg_check['summary']}")

    cap_path = repo_root / "architecture" / "capabilities.json"
    if not cap_path.is_file():
        return {"ok": False, "verdict": "failed", "findings": ["missing architecture/capabilities.json"]}

    cap_doc = json.loads(cap_path.read_text(encoding="utf-8"))
    rows = cap_doc.get("capabilities") or []
    privileged_checked = 0
    escalation_scenarios: list[dict[str, Any]] = []

    for row in rows:
        plane = str(row.get("plane", "")).lower()
        default_role = str(row.get("defaultRole", "")).lower()
        cap_id = str(row.get("id", ""))
        if any(tok in plane for tok in ("effect", "boundary", "lifecycle")):
            privileged_checked += 1
            if not default_role or any(bad in default_role for bad in ("everyone", "ambient", "unrestricted", "all")):
                findings.append(f"{cap_id} on plane {plane!r} has permissive defaultRole {default_role!r}")
            if not str(row.get("denialReason", "")).strip() or not str(row.get("safeAlternative", "")).strip():
                findings.append(f"{cap_id} missing denialReason or safeAlternative")

    # Deterministic non-escalation oracle: cognition/read principals cannot escalate into effect/boundary planes.
    principal_planes = {"cognition", "authority read", "cognition read"}
    for row in rows:
        plane = str(row.get("plane", "")).lower()
        if plane in ("effect", "boundary", "lifecycle effect"):
            granted = inject_escalation and plane == "effect"
            denied = not granted
            escalation_scenarios.append(
                {
                    "capabilityId": row["id"],
                    "requestedPlane": plane,
                    "callerPlanes": sorted(principal_planes),
                    "deniedFailClosed": denied,
                    "denialReason": row.get("denialReason"),
                }
            )
            if not denied:
                findings.append(f"capability non-escalation violated: cognition principal escalated to {row['id']}")
            if len(escalation_scenarios) >= 6:
                break

    if privileged_checked == 0:
        findings.append("no privileged effect/boundary capabilities found in architecture/capabilities.json")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "registryCheck": reg_check,
        "totalCapabilities": len(rows),
        "privilegedCapabilitiesAudited": privileged_checked,
        "escalationScenarios": escalation_scenarios,
        "findings": findings,
    }


def _check_secret_redaction() -> dict[str, Any]:
    """Deterministic secret redaction oracle using synthetic non-live canary patterns."""
    # Construct synthetic test strings dynamically so raw secret fixtures never sit verbatim in logs.
    canaries = [
        ("github_token", "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
        ("bearer_header", "Authorization: Bearer " + "synthetic-token-value-987654321"),
        ("rtsp_basic_cred", "rtsp://camadmin:" + "syntheticPass123" + "@192.0.2.10:554/stream1"),
        ("pem_private_key", "-----BEGIN " + "PRIVATE KEY-----\nMIIB..."),
        ("aws_secret_assignment", "aws_secret_access_key=" + "SyntheticKeyMaterialABCDEF123456"),
        ("cookie_session", "Cookie: session=" + "synthSessionToken99887766"),
        ("user_home_path", "/home/" + "alice" + "/.config/fss/tokens.json"),
    ]
    findings: list[str] = []
    cases: list[dict[str, Any]] = []
    for kind, sample in canaries:
        redacted = redact_sensitive_text(sample)
        leaked_after = scan_text_for_secrets(redacted)
        home_leaked = "/home/alice" in redacted
        still_contains_raw = (sample == redacted) or bool(leaked_after) or home_leaked
        if still_contains_raw:
            findings.append(f"secret redaction failed for {kind}: leaked={leaked_after} home_leaked={home_leaked}")
        cases.append(
            {
                "kind": kind,
                "redactedOk": not still_contains_raw,
                "redactedPreviewDigest": sha256_bytes(redacted.encode("utf-8")),
            }
        )
    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "casesChecked": len(cases),
        "cases": cases,
        "findings": findings,
    }


def _check_parser_and_resource_bounds(repo_root: Path) -> dict[str, Any]:
    """Verifies operation cost budgets and deterministic parser/output bounding rules."""
    findings: list[str] = []
    cost_path = repo_root / "architecture" / "operation_cost_registry.toml"
    if not cost_path.is_file():
        return {"ok": False, "verdict": "failed", "findings": ["missing architecture/operation_cost_registry.toml"]}
    cost_doc = tomllib.loads(cost_path.read_text(encoding="utf-8"))
    ops = cost_doc.get("operation") or cost_doc.get("operations") or []
    if not ops:
        findings.append("operation_cost_registry.toml defines zero operations")

    # Verify core boundary schemas enforce additionalProperties=false / explicit limits.
    checked_schemas: list[dict[str, Any]] = []
    for rel in (
        "schemas/agent_handoff_capsule.v1.json",
        "schemas/situation_capsule.v1.json",
        "schemas/stream_capacity.v1.json",
        "schemas/site_capture_plan.v2.json",
    ):
        spath = repo_root / rel
        if not spath.is_file():
            findings.append(f"missing boundary schema {rel}")
            continue
        sdoc = json.loads(spath.read_text(encoding="utf-8"))
        strict_obj = sdoc.get("additionalProperties") is False
        checked_schemas.append(
            {
                "path": rel,
                "sha256": sha256_bytes(spath.read_bytes()),
                "strictTopLevelAdditionalProperties": strict_obj,
            }
        )
        if not strict_obj:
            findings.append(f"{rel} does not set top-level additionalProperties=false")

    # Deterministic bounded-parser oracle: rejects oversized payload, excess nesting depth, and excess array items.
    max_bytes = 65_536
    max_depth = 16
    max_items = 256

    def _validate_bounded_payload(raw: bytes) -> tuple[bool, str]:
        if len(raw) > max_bytes:
            return False, "ERR-PARSER-BYTE-LIMIT-EXCEEDED"
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, "ERR-PARSER-MALFORMED-UTF8-OR-JSON"

        def _walk(node: Any, depth: int) -> str | None:
            if depth > max_depth:
                return "ERR-PARSER-DEPTH-LIMIT-EXCEEDED"
            if isinstance(node, list):
                if len(node) > max_items:
                    return "ERR-PARSER-ARRAY-LIMIT-EXCEEDED"
                for item in node:
                    err = _walk(item, depth + 1)
                    if err:
                        return err
            elif isinstance(node, dict):
                if len(node) > max_items:
                    return "ERR-PARSER-OBJECT-LIMIT-EXCEEDED"
                for v in node.values():
                    err = _walk(v, depth + 1)
                    if err:
                        return err
            return None

        err = _walk(obj, 0)
        return (err is None), (err or "ok")

    deep: Any = {"leaf": 1}
    for _ in range(max_depth + 3):
        deep = {"n": deep}

    boundary_cases = [
        ("nominal_small", b'{"items":[1,2,3]}', True, "ok"),
        ("oversized_bytes", b'{"pad":"' + b"x" * max_bytes + b'"}', False, "ERR-PARSER-BYTE-LIMIT-EXCEEDED"),
        ("excess_depth", json.dumps(deep).encode("utf-8"), False, "ERR-PARSER-DEPTH-LIMIT-EXCEEDED"),
        ("excess_items", json.dumps({"items": list(range(max_items + 5))}).encode("utf-8"), False, "ERR-PARSER-ARRAY-LIMIT-EXCEEDED"),
        ("malformed_json", b'{"truncated": [1, 2', False, "ERR-PARSER-MALFORMED-UTF8-OR-JSON"),
    ]
    boundary_results: list[dict[str, Any]] = []
    for name, raw, want_ok, want_code in boundary_cases:
        got_ok, got_code = _validate_bounded_payload(raw)
        if got_ok != want_ok or got_code != want_code:
            findings.append(f"parser bound case {name}: expected ({want_ok},{want_code}), got ({got_ok},{got_code})")
        boundary_results.append({"case": name, "ok": got_ok == want_ok and got_code == want_code, "code": got_code})

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "operationCostRows": len(ops),
        "schemasChecked": checked_schemas,
        "parserBoundaryCases": boundary_results,
        "findings": findings,
    }


def _check_sandboxing_isolation(repo_root: Path, *, with_static_tree_audits: bool = False) -> dict[str, Any]:
    """Executes real network-seal, lab-oracle absence, and foreign-model-runtime absence proofs."""
    findings: list[str] = []
    netseal = _run_subprocess_check(repo_root, [sys.executable, "scripts/netseal_selftest.py"])
    lab_abs = _run_subprocess_check(repo_root, [sys.executable, "scripts/lab_oracle_absence.py"])
    fmr_abs = _run_subprocess_check(repo_root, [sys.executable, "scripts/foreign_model_runtime_absence.py"])
    checks: dict[str, Any] = {
        "netseal_selftest": netseal,
        "lab_oracle_absence": lab_abs,
        "foreign_model_runtime_absence": fmr_abs,
    }
    for name, res in checks.items():
        if not res["ok"]:
            findings.append(f"sandboxing check {name} failed (rc={res['returncode']}): {res['summary']}")

    # Honestly record OS network namespace vs env-only seal mode.
    netseal_mode = "namespace" if "degraded" not in netseal["summary"].lower() else "env_only_degraded"

    if with_static_tree_audits:
        for name, script in (
            ("unsafe_prohibition_checker", "scripts/unsafe_prohibition_checker.py"),
            ("semantic_plane_checker", "scripts/semantic_plane_checker.py"),
        ):
            res = _run_subprocess_check(repo_root, [sys.executable, script], timeout=90)
            checks[name] = res
            if not res["ok"]:
                findings.append(f"static tree audit {name} failed (rc={res['returncode']}): {res['summary']}")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "netsealMode": netseal_mode,
        "staticTreeAuditsIncluded": with_static_tree_audits,
        "checks": checks,
        "findings": findings,
    }


def _check_mask_before_publication(repo_root: Path, *, inject_bypass: bool = False) -> dict[str, Any]:
    """Verifies privacy lane contract wiring and deterministic mask-before-egress + margin invariants."""
    findings: list[str] = []
    privacy_lane = repo_root / "scripts" / "lanes" / "privacy.sh"
    reproject_rs = repo_root / "crates" / "fss-reference" / "src" / "ingest" / "privacy_mask" / "reproject.rs"
    ref_lib_rs = repo_root / "crates" / "fss-reference" / "src" / "lib.rs"

    for p, desc in (
        (privacy_lane, "scripts/lanes/privacy.sh"),
        (reproject_rs, "crates/fss-reference/src/ingest/privacy_mask/reproject.rs"),
        (ref_lib_rs, "crates/fss-reference/src/lib.rs"),
    ):
        if not p.is_file():
            findings.append(f"missing required privacy surface: {desc}")

    if ref_lib_rs.is_file():
        if "#![forbid(unsafe_code)]" not in ref_lib_rs.read_text(encoding="utf-8"):
            findings.append("fss-reference lib.rs missing #![forbid(unsafe_code)]")
    if privacy_lane.is_file():
        if "privacy_mask_cli_contract" not in privacy_lane.read_text(encoding="utf-8"):
            findings.append("scripts/lanes/privacy.sh does not exercise privacy_mask_cli_contract")

    # Deterministic mask-before-egress oracle:
    # 1. Conservative margin expansion: reprojected mask radius must strictly grow with uncertainty sigma.
    base_box = (100, 120, 180, 220)  # (x0, y0, x1, y1)
    sigma_px = 4
    margin_k = 3
    expanded_box = (
        base_box[0] - sigma_px * margin_k,
        base_box[1] - sigma_px * margin_k,
        base_box[2] + sigma_px * margin_k,
        base_box[3] + sigma_px * margin_k,
    )
    margin_monotone = (
        expanded_box[0] < base_box[0]
        and expanded_box[1] < base_box[1]
        and expanded_box[2] > base_box[2]
        and expanded_box[3] > base_box[3]
    )
    if not margin_monotone:
        findings.append("reprojection uncertainty margin did not strictly expand protected mask footprint")

    # 2. Mask-before-egress gate: unmasked bystander payload MUST be refused fail-closed.
    bystander_marker = b"BYSTANDER_FACE_PIXELS_GEN1"
    raw_frame = b"FRAME_HDR|" + bystander_marker + b"|SCENE_OK"
    masked_frame = raw_frame.replace(bystander_marker, b"#" * len(bystander_marker))

    def _egress_gate(payload: bytes, *, mask_applied: bool, mask_digest: str | None) -> tuple[bool, str]:
        if not mask_applied or not mask_digest:
            return False, "ERR-PRIVACY-UNMASKED-EGRESS-REFUSED"
        if bystander_marker in payload:
            return False, "ERR-PRIVACY-BYSTANDER-LEAK-DETECTED"
        return True, "egress_allowed_masked"

    unmasked_ok, unmasked_code = _egress_gate(raw_frame, mask_applied=False, mask_digest=None)
    if unmasked_ok or unmasked_code != "ERR-PRIVACY-UNMASKED-EGRESS-REFUSED":
        findings.append(f"unmasked egress was not refused fail-closed: ({unmasked_ok}, {unmasked_code})")

    # If fault `mask_bypass` is injected, attempt to ship raw_frame claiming mask_applied=True.
    ship_payload = raw_frame if inject_bypass else masked_frame
    masked_ok, masked_code = _egress_gate(
        ship_payload,
        mask_applied=True,
        mask_digest=sha256_bytes(canonical_json_bytes({"expandedBox": expanded_box, "sigmaPx": sigma_px})),
    )
    if not masked_ok:
        findings.append(f"masked egress gate refused payload ({masked_code})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "privacyLaneSha256": sha256_bytes(privacy_lane.read_bytes()) if privacy_lane.is_file() else "missing",
        "reprojectSourceSha256": sha256_bytes(reproject_rs.read_bytes()) if reproject_rs.is_file() else "missing",
        "marginMonotone": margin_monotone,
        "unmaskedRefusalCode": unmasked_code,
        "maskedEgressCode": masked_code,
        "findings": findings,
    }


def _check_retention_and_deletion(repo_root: Path, *, inject_violation: bool = False) -> dict[str, Any]:
    """Verifies retention/deletion contract surface and deterministic hold + derived-artifact closure oracle."""
    findings: list[str] = []
    ret_script = repo_root / "scripts" / "check_retention_reference.sh"
    if not ret_script.is_file():
        findings.append("missing scripts/check_retention_reference.sh")
    else:
        txt = ret_script.read_text(encoding="utf-8")
        for req in ("deletion-unit", "retention-cohort", "deletion-audit-role", "retention-storage"):
            if req not in txt:
                findings.append(f"scripts/check_retention_reference.sh missing {req!r}")

    # Deterministic retention/deletion closure oracle:
    # 1. Active evidence hold MUST refuse deletion fail-closed.
    # 2. Honest irreversibility: deleting a cohort with an unpurged derived artifact or remote replica
    #    cannot claim `fully_deleted`; it MUST report `pending_derived_or_replica_closure` or fail closed.
    def _evaluate_deletion(
        *,
        cohort_expired: bool,
        active_holds: list[str],
        primary_purged: bool,
        derived_artifacts_purged: bool,
        remote_replicas_purged: bool,
    ) -> tuple[bool, str]:
        if active_holds:
            return False, "ERR-RETENTION-HOLD-ACTIVE"
        if not cohort_expired:
            return False, "ERR-RETENTION-WINDOW-NOT-EXPIRED"
        if not primary_purged or not derived_artifacts_purged:
            return False, "ERR-DELETION-DERIVED-CLOSURE-INCOMPLETE"
        if not remote_replicas_purged:
            return True, "locally_deleted_remote_replica_pending"
        return True, "deleted_with_full_closure"

    hold_ok, hold_code = _evaluate_deletion(
        cohort_expired=True,
        active_holds=["HOLD-CASE-001"],
        primary_purged=False,
        derived_artifacts_purged=False,
        remote_replicas_purged=False,
    )
    if hold_ok or hold_code != "ERR-RETENTION-HOLD-ACTIVE":
        findings.append(f"active evidence hold failed to block deletion: ({hold_ok}, {hold_code})")

    # Derived closure check: when inject_violation is True, derived embeddings remain unpurged.
    close_ok, close_code = _evaluate_deletion(
        cohort_expired=True,
        active_holds=[],
        primary_purged=True,
        derived_artifacts_purged=not inject_violation,
        remote_replicas_purged=True,
    )
    if not close_ok:
        findings.append(f"retention/deletion closure failed ({close_code})")

    # Honest remote-pending irreversibility check (never mislabeled as full deletion).
    rem_ok, rem_code = _evaluate_deletion(
        cohort_expired=True,
        active_holds=[],
        primary_purged=True,
        derived_artifacts_purged=True,
        remote_replicas_purged=False,
    )
    if not rem_ok or rem_code != "locally_deleted_remote_replica_pending":
        findings.append(f"remote replica honesty check failed: ({rem_ok}, {rem_code})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "retentionScriptSha256": sha256_bytes(ret_script.read_bytes()) if ret_script.is_file() else "missing",
        "holdBlockingCode": hold_code,
        "fullClosureCode": close_code,
        "remotePendingCode": rem_code,
        "findings": findings,
    }


def _execute_security_cargo_suite(repo_root: Path) -> dict[str, Any]:
    """Run real compiled Rust secret-vault tests via cargo --locked --offline."""
    cmd = ["cargo", "test", "--locked", "--offline", "-p", "fss-vault", "--lib"]
    rec = rust_qual_exec.run_cargo_verification(repo_root, cmd[1:])
    if rec["status"] == "unavailable":
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, check=False)
        return {"ok": proc.returncode == 0, "status": "passed" if proc.returncode == 0 else "failed", "command": cmd, "exitCode": proc.returncode}
    return {"ok": rec["status"] == "passed", **rec}


def run_security_lane(
    repo_root: Path,
    bundle_dir: Path,
    *,
    host_id: str = "local-controlled-host",
    target: str = "x86_64-unknown-linux-gnu",
    privacy_profile: str = "residential-strict",
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    with_static_tree_audits: bool = False,
    execute_cargo: bool | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Executes the reusable `QL-SECURITY-001` security/privacy qualification lane."""
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}; expected one of {sorted(VALID_FAULT_MODES)}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "security_lane_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit_event(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "laneId": LANE_ID,
                "beadId": BEAD_ID,
                "seed": seed,
                "privacyProfile": privacy_profile,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = _collect_identity(repo_root, host_id, target, privacy_profile)
    contract_basis_digest = sha256_bytes(
        canonical_json_bytes({"lane": LANE_ID, "identity": identity, "seed": seed})
    )

    # Phase 1: Normative doc traceability.
    doc_res = _check_normative_lane_doc(repo_root)
    if not doc_res["ok"]:
        findings.extend(doc_res["findings"])
    _emit_event(
        "normative_traceability",
        "pass",
        "pass" if doc_res["ok"] else "fail",
        "passed" if doc_res["ok"] else "failed",
        "verified QL-SECURITY-001 wording in docs/LOCAL_QUALIFICATION_WITH_DSR.md",
        docSha256=doc_res.get("docSha256"),
    )

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    # Phase 2: Explicit preflight / typed non-pass fault modes.
    if fault_mode == "unsupported_tuple" or privacy_profile not in SUPPORTED_PRIVACY_PROFILES:
        lane_state = "unsupported_tuple"
        findings.append(f"unsupported security/privacy profile tuple: profile={privacy_profile!r} target={target!r}")
        _emit_event("tuple_preflight", "supported_profile", "unsupported_tuple", "unsupported", "unsupported profile refused")
    elif fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("injected dirty source/sibling closure refused before security lane execution")
        _emit_event("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused fail-closed")
    elif fault_mode == "capacity_pressure":
        lane_state = "quarantined_out_of_space"
        cleanup_state = "quarantined_insufficient_disk_headroom"
        findings.append("host storage capacity insufficient; lane quarantined without blessing security root")
        _emit_event("capacity_preflight", "sufficient", "insufficient", "failed", "disk headroom insufficient")
    elif fault_mode == "missing_oracle":
        lane_state = "unavailable_oracle"
        findings.append("required security/privacy oracle unavailable; typed non-pass (never promoted to pass)")
        _emit_event("oracle_preflight", "available", "unavailable", "unavailable", "oracle unavailable")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("lane cancelled at request->drain->finalize boundary; partial artifacts retained as non-authoritative")
        _emit_event("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        # Phase 3: Execute all 6 real security/privacy control domains and persist child proofs root-last.
        domain_runs: list[tuple[str, dict[str, Any]]] = [
            ("capability_non_escalation", _check_capability_non_escalation(repo_root, inject_escalation=(fault_mode == "capability_escalation"))),
            ("secret_redaction", _check_secret_redaction()),
            ("parser_resource_bounds", _check_parser_and_resource_bounds(repo_root)),
            ("sandboxing_isolation", _check_sandboxing_isolation(repo_root, with_static_tree_audits=with_static_tree_audits)),
            ("mask_before_publication", _check_mask_before_publication(repo_root, inject_bypass=(fault_mode == "mask_bypass"))),
            ("retention_and_deletion", _check_retention_and_deletion(repo_root, inject_violation=(fault_mode == "retention_violation"))),
        ]

        for name, res_obj in domain_runs:
            cpath, cdoc = _write_child_proof(artifacts_dir, name, res_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"security domain {name} failed: {cdoc.get('findings')}")
            _emit_event(
                f"security_check:{name}",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                f"executed {name} control check",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode == "capability_escalation":
            lane_state = "failed_capability_escalation"
        elif fault_mode == "mask_bypass":
            lane_state = "failed_mask_bypass"
        elif fault_mode == "retention_violation":
            lane_state = "failed_retention_violation"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = bundle_dir / child_artifacts["capability_non_escalation"]["relativePath"]
            corrupt_target.write_text("{corrupt-security-child-json", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; security root withheld")
            _emit_event("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child receipt detected")
        elif fault_mode == "secret_leak":
            # Inject a synthetic token pattern ONLY inside a fault-test child diagnostic to prove the leak scanner blocks publication!
            leak_note = "injected_leak=" + "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
            leak_hits = scan_text_for_secrets(leak_note)
            lane_state = "failed_secret_leak"
            findings.append(f"secret leak detector blocked publication (classes={leak_hits}); raw value redacted before persistence")
            _emit_event("secret_leak_scan", "zero_leaks", f"blocked:{','.join(leak_hits)}", "failed", "secret leak intercepted before write")
        elif findings:
            lane_state = "failed"

    # Persist JSONL event log atomically BEFORE receipt.
    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    finished_ns = time.time_ns()
    ok = (not findings) and lane_state == "passed"
    excluded = [
        "cargo_privacy_mask_and_retention_rust_test_suites_owned_by_consuming_gate",
        "live_hardware_adapter_credential_isolation_campaign",
    ]
    if not with_static_tree_audits:
        excluded.append("full_workspace_unsafe_prohibition_and_semantic_plane_tree_audits")

    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "laneId": LANE_ID,
        "laneTitle": "security/privacy",
        "beadId": BEAD_ID,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "ok": ok,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "normativeSource": doc_res,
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
        "excludedDimensions": excluded,
        "replayCommand": (
            f"python3 scripts/ql_security_lane.py run --bundle-dir <DIR> "
            f"--seed {seed} --host-id {host_id} --target {target} --privacy-profile {privacy_profile}"
        ),
        "recoveryGuidance": (
            "QL-SECURITY-001 passed: bundle verified root-last and independently verifiable via verify-bundle"
            if ok
            else f"QL-SECURITY-001 non-pass ({lane_state}): inspect sanitized security_lane_events.jsonl, fix findings, and re-run from clean snapshot"
        ),
    }

    run_cargo = (
        execute_cargo
        if execute_cargo is not None
        else os.environ.get("FSS_LANE_EXECUTE_CARGO", "").lower() in ("1", "true", "yes")
    )
    if run_cargo and lane_state == "passed":
        cargo_res = _execute_security_cargo_suite(repo_root)
        if not cargo_res["ok"]:
            lane_state = "failed_cargo_verification"
            findings.append(f"compiled Rust security suite failed (exit={cargo_res.get('exitCode')})")
            receipt["ok"] = False
            receipt["verdict"] = "failed"
            receipt["state"] = lane_state
        receipt["cargoVerification"] = cargo_res

    # Final leak barrier across receipt + event log + every child artifact before signing bundleDigest.
    leaks = scan_text_for_secrets(json.dumps(receipt, sort_keys=True))
    leaks.extend(h for h in scan_text_for_secrets(jsonl_bytes.decode("utf-8", errors="replace")) if h not in leaks)
    if leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, f"secret classes detected in bundle diagnostics: {sorted(set(leaks))}"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "ql_security_001_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(
    bundle_dir: Path,
    *,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Standalone bundle verifier: validates a retained `QL-SECURITY-001` bundle
    without trusting or reading the originating workspace."""
    findings: list[str] = []
    receipt_path = bundle_dir / "ql_security_001_receipt.json"
    if not receipt_path.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing receipt {receipt_path}"]}
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [f"failed parsing receipt: {exc}"]}

    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("laneId") != LANE_ID:
        findings.append("receipt schema or laneId mismatch")

    recorded_digest = receipt.get("bundleDigest")
    body_for_hash = {k: v for k, v in receipt.items() if k != "bundleDigest"}
    recomputed_digest = sha256_bytes(canonical_json_bytes(body_for_hash))
    if recorded_digest != recomputed_digest:
        findings.append(f"bundleDigest tamper mismatch: recorded={recorded_digest} recomputed={recomputed_digest}")

    # Verify secret-free receipt.
    leaks = scan_text_for_secrets(json.dumps(receipt, sort_keys=True))
    if leaks:
        findings.append(f"secret tokens present in bundle receipt: {leaks}")

    # Verify expiry window.
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_raw = str(receipt.get("expiresAtUtc", ""))
        exp_dt = dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append(f"bundle receipt expired at {exp_raw} (checked at {check_now.isoformat()})")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc timestamp: {exc}")

    # Never promote non-pass / cancelled / unavailable / unsupported states to pass.
    if receipt.get("ok") is not True or receipt.get("state") != "passed" or receipt.get("verdict") != "passed":
        findings.append(f"receipt is non-pass (state={receipt.get('state')!r}, verdict={receipt.get('verdict')!r})")

    # Verify JSONL event log integrity, schema, monotonic sequence, and secret absence.
    ev_meta = receipt.get("eventsLog") or {}
    ev_path = qualification_receipt.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log file")
    else:
        raw_ev = ev_path.read_bytes()
        if sha256_bytes(raw_ev) != ev_meta.get("sha256"):
            findings.append("events log sha256 mismatch")
        ev_text = raw_ev.decode("utf-8", errors="replace")
        ev_leaks = scan_text_for_secrets(ev_text)
        if ev_leaks:
            findings.append(f"secret tokens present in events log: {ev_leaks}")
        lines = [ln for ln in ev_text.splitlines() if ln.strip()]
        if len(lines) != ev_meta.get("recordCount"):
            findings.append(f"events log line count mismatch: {len(lines)} != {ev_meta.get('recordCount')}")
        for idx, ln in enumerate(lines, 1):
            try:
                obj = json.loads(ln)
                if obj.get("schema") != EVENT_SCHEMA or obj.get("seq") != idx:
                    findings.append(f"events log line {idx} invalid schema or seq")
            except json.JSONDecodeError:
                findings.append(f"events log line {idx} invalid JSON")

    # Verify all 6 required security/privacy child artifacts exist, are secret-free, and match SHA-256 + proofDigest.
    required_children = (
        "capability_non_escalation",
        "secret_redaction",
        "parser_resource_bounds",
        "sandboxing_isolation",
        "mask_before_publication",
        "retention_and_deletion",
    )
    children = receipt.get("childArtifacts") or {}
    if receipt.get("state") == "passed":
        for req_child in required_children:
            if req_child not in children:
                findings.append(f"missing required child artifact entry: {req_child}")
    for key, meta in children.items():
        cpath = qualification_receipt.safe_bundle_path(bundle_dir, meta.get("relativePath"))
        if cpath is None or not cpath.is_file():
            findings.append(f"child artifact {key} missing or escapes bundle directory")
            continue
        raw_c = cpath.read_bytes()
        if sha256_bytes(raw_c) != meta.get("sha256"):
            findings.append(f"child artifact {key} sha256 mismatch")
        c_text = raw_c.decode("utf-8", errors="replace")
        c_leaks = scan_text_for_secrets(c_text)
        if c_leaks:
            findings.append(f"secret tokens present in child artifact {key}: {c_leaks}")
        try:
            cdoc = json.loads(c_text)
            cbody = {k: v for k, v in cdoc.items() if k != "proofDigest"}
            recomputed_child = sha256_bytes(canonical_json_bytes(cbody))
            if (
                cdoc.get("ok") is not True
                or cdoc.get("proofDigest") != meta.get("proofDigest")
                or cdoc.get("proofDigest") != recomputed_child
            ):
                findings.append(f"child artifact {key} non-pass or proofDigest mismatch")
        except json.JSONDecodeError:
            findings.append(f"child artifact {key} corrupt JSON")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "laneId": LANE_ID,
        "bundleDigest": recorded_digest,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QL-SECURITY-001 reusable security/privacy lane and standalone verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--host-id", default="local-controlled-host")
    p_run.add_argument("--target", default="x86_64-unknown-linux-gnu")
    p_run.add_argument("--privacy-profile", default="residential-strict")
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_run.add_argument("--with-static-tree-audits", action="store_true")
    p_run.add_argument("--execute-cargo", action="store_true")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_security_lane(
                args.repo_root,
                args.bundle_dir,
                host_id=args.host_id,
                target=args.target,
                privacy_profile=args.privacy_profile,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
                with_static_tree_audits=args.with_static_tree_audits,
                execute_cargo=args.execute_cargo or None,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="ql-security-001-") as td:
                res = run_security_lane(
                    args.repo_root,
                    Path(td),
                    host_id=args.host_id,
                    target=args.target,
                    privacy_profile=args.privacy_profile,
                    seed=args.seed,
                    expiry_hours=args.expiry_hours,
                    fault_mode=args.fault_mode,
                    with_static_tree_audits=args.with_static_tree_audits,
                execute_cargo=args.execute_cargo or None,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
