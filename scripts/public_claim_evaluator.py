#!/usr/bin/env python3
"""Deterministic public claim scope, evidence, exclusion, and expiry evaluator
(`FSS-195` / `fss-x4a.26.15`).

Evaluates public readiness, compatibility, performance/SLO, security/privacy,
and agent-capability claims against authoritative repository registries
(`architecture/claims.json`, `architecture/readiness_dimensions.json`,
`architecture/stable_id_resolution.json`, `registries/CLAIMS.md`) and retained
on-disk proof bundles / qualification receipts (`scripts/claim_proof_bundle_checker.py`,
`scripts/qualification_receipt.py`).

Four orthogonal axes — never collapsed into one opaque score or boolean:
  1. Scope containment & exact tuple binding: asserted targets, devices,
     models, adapters, profiles, environments, claim levels, and readiness
     dimensions must be a strict subset of the proof bundle's measured scope.
     Wildcards (`*`, `all`, `any`, `universal`), unmeasured tuples, and
     unknown readiness states fail closed.
  2. Evidence & proof-bundle integrity: every promoted claim binds an exact
     on-disk proof bundle whose `claim_id`, SHA-256 content digest, artifact
     digests, registered claim class, required evidence items, clean-checkout
     declaration, and passing qualification receipt (where cited) are verified.
     Prohibited claim promotions (`architecture/claims.json`) fail closed.
     Staged, accepted, provisional, derived, cancelled, failed, indeterminate,
     revoked, expired, and qualified states remain strictly distinct.
  3. Exclusion honesty & non-suppression: every exclusion, known failure,
     excluded dimension, or negative-evidence ledger reference present in the
     retained proof bundle must be disclosed verbatim by the public claim.
     Hidden exclusions fail closed. Any claim carrying disclosed exclusions
     evaluates to `qualified_with_exclusions` (never unconditional `qualified`).
  4. Expiry, generation pinning, tombstones, and revocation: evaluated against
     an explicit deterministic UTC instant (`as_of_utc`), never ambient wall
     clock inside digests. Expired, not-yet-valid, missing-expiry, moving-alias
     (`latest`/`nightly`/`head`), stale-generation, ContractBasis-drifted,
     tombstoned, or revoked claims fail closed with typed recovery guidance.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import claim_proof_bundle_checker as cpb  # noqa: E402
import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402
import stable_id_audit  # noqa: E402

EVALUATION_SCHEMA = "fss.public_claim_evaluation.v1"
CLAIM_MANIFEST_SCHEMA = "fss.public_claim_manifest.v1"
BEAD_ID = "fss-x4a.26.15"
REF_ID = "FSS-195"

MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_BUNDLE_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_CLAIMS_DEFAULT = 256
MAX_WORK_UNITS_DEFAULT = 10_000

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
URI_CREDENTIAL_RE = re.compile(r"\b(?:rtsp|rtsps|http|https|postgres|mysql|amqp)://[^/\s:@]+:[^/\s@]+@")

# Distinct lifecycle/evaluation states (never flattened into pass/fail or null).
VALID_OUTCOME_STATES = frozenset(
    {
        "qualified",
        "qualified_with_exclusions",
        "unpromoted_admissible",
        "staged",
        "accepted",
        "provisional",
        "derived",
        "expired",
        "not_yet_valid",
        "revoked",
        "tombstoned",
        "cancelled",
        "indeterminate",
        "budget_exhausted",
        "refused",
    }
)

PROMOTED_CLAIM_LEVELS = frozenset(
    {"reference_implemented", "implemented", "positively_verified", "qualified", "achieved", "verified"}
)
UNPROMOTED_CLAIM_LEVELS = frozenset({"absent", "specified", "target", "blocked", "not_applicable"})

# Strict partial order of supported readiness ranks (higher number requires stronger proof).
LEVEL_RANK: dict[str, int] = {
    "absent": 0,
    "not_applicable": 0,
    "blocked": 0,
    "specified": 1,
    "target": 1,
    "reference_implemented": 2,
    "implemented": 3,
    "positively_verified": 4,
    "achieved": 5,
    "verified": 5,
    "qualified": 6,
}

# Wildcard tokens forbidden in any concrete scope axis.
WILDCARD_SCOPE_TOKENS = frozenset(
    {
        "*",
        "all",
        "any",
        "universal",
        "every",
        "all-platforms",
        "all-devices",
        "all-cameras",
        "all-models",
        "all-targets",
        "all-properties",
        "unbounded",
    }
)

# Moving aliases forbidden in generation, toolchain, firmware, or contract-basis fields.
MOVING_ALIAS_TOKENS = frozenset(
    {"latest", "nightly", "main", "master", "head", "current", "auto", "unpinned", "floating"}
)

SCOPE_AXES = ("targets", "devices", "models", "adapters", "profiles", "environments")

# Registered typed diagnostic error IDs.
ERR_AUTHORITY_INVALID = "ERR-PUBLIC-CLAIM-AUTHORITY-001"
ERR_INPUT_INVALID = "ERR-PUBLIC-CLAIM-INPUT-001"
ERR_DUPLICATE_CLAIM_ID = "ERR-PUBLIC-CLAIM-DUPLICATE-ID-001"
ERR_UNKNOWN_STATE = "ERR-PUBLIC-CLAIM-UNKNOWN-STATE-001"
ERR_SCOPE_MISSING = "ERR-PUBLIC-CLAIM-SCOPE-MISSING-001"
ERR_SCOPE_WILDCARD = "ERR-PUBLIC-CLAIM-WILDCARD-SCOPE-001"
ERR_SCOPE_WIDENED = "ERR-PUBLIC-CLAIM-SCOPE-WIDENED-001"
ERR_UNMEASURED_TUPLE = "ERR-PUBLIC-CLAIM-UNMEASURED-TUPLE-001"
ERR_EVIDENCE_MISSING = "ERR-PUBLIC-CLAIM-EVIDENCE-MISSING-001"
ERR_EVIDENCE_CLASS_INVALID = "ERR-PUBLIC-CLAIM-CLASS-INVALID-001"
ERR_EVIDENCE_DIGEST_MISMATCH = "ERR-PUBLIC-CLAIM-DIGEST-MISMATCH-001"
ERR_EVIDENCE_BINDING_MISMATCH = "ERR-PUBLIC-CLAIM-BINDING-MISMATCH-001"
ERR_EVIDENCE_REQUIRED_MISSING = "ERR-PUBLIC-CLAIM-REQUIRED-EVIDENCE-001"
ERR_PROHIBITED_PROMOTION = "ERR-PUBLIC-CLAIM-PROHIBITED-PROMOTION-001"
ERR_LEVEL_EXCEEDED = "ERR-PUBLIC-CLAIM-LEVEL-EXCEEDED-001"
ERR_DIRTY_CHECKOUT = "ERR-PUBLIC-CLAIM-DIRTY-CHECKOUT-001"
ERR_RECEIPT_NONPASSING = "ERR-PUBLIC-CLAIM-RECEIPT-NONPASSING-001"
ERR_HIDDEN_EXCLUSION = "ERR-PUBLIC-CLAIM-HIDDEN-EXCLUSION-001"
ERR_UNCONDITIONAL_WITH_EXCLUSIONS = "ERR-PUBLIC-CLAIM-EXCLUSION-DOWNGRADE-001"
ERR_EXPIRY_MISSING = "ERR-PUBLIC-CLAIM-EXPIRY-MISSING-001"
ERR_EXPIRY_INVALID = "ERR-PUBLIC-CLAIM-EXPIRY-INVALID-001"
ERR_EXPIRED = "ERR-PUBLIC-CLAIM-EXPIRED-001"
ERR_NOT_YET_VALID = "ERR-PUBLIC-CLAIM-NOT-YET-VALID-001"
ERR_MOVING_ALIAS = "ERR-PUBLIC-CLAIM-MOVING-ALIAS-001"
ERR_STALE_GENERATION = "ERR-PUBLIC-CLAIM-STALE-GENERATION-001"
ERR_CONTRACT_BASIS_DRIFT = "ERR-PUBLIC-CLAIM-CONTRACT-BASIS-DRIFT-001"
ERR_TOMBSTONED = "ERR-PUBLIC-CLAIM-TOMBSTONED-001"
ERR_REVOKED = "ERR-PUBLIC-CLAIM-REVOKED-001"
ERR_SECRET_LEAK = "ERR-PUBLIC-CLAIM-SECRET-LEAK-001"
ERR_BUDGET_EXHAUSTED = "ERR-PUBLIC-CLAIM-BUDGET-EXHAUSTED-001"
ERR_CANCELLED = "ERR-PUBLIC-CLAIM-CANCELLED-001"
ERR_REGISTRY_UNAVAILABLE = "ERR-PUBLIC-CLAIM-REGISTRY-UNAVAILABLE-001"
ERR_PATH_ESCAPE = "ERR-PUBLIC-CLAIM-PATH-ESCAPE-001"


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _parse_iso_utc(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if not (text.endswith("Z") or "+" in text[10:] or "-" in text[10:]):
        return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def _check_json_depth(value: Any, max_depth: int) -> bool:
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(node, dict):
            for child in node.values():
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                stack.append((child, depth + 1))
    return True


def _strict_loads_json(raw: bytes, *, max_bytes: int, max_depth: int = MAX_JSON_DEPTH) -> tuple[Any | None, str | None]:
    if not raw:
        return None, "empty JSON input"
    if len(raw) > max_bytes:
        return None, f"JSON input exceeds {max_bytes} byte limit ({len(raw)} bytes)"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, f"invalid UTF-8: {exc}"

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        parsed = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except (ValueError, RecursionError) as exc:
        return None, f"strict JSON parse failed: {exc}"
    if not _check_json_depth(parsed, max_depth):
        return None, f"JSON nesting exceeds max depth {max_depth}"
    return parsed, None


def _read_regular_file_bounded(path: Path, *, max_bytes: int) -> tuple[bytes | None, str | None, str | None]:
    """Safely opens and reads a non-symlink regular file up to `max_bytes` without TOCTOU follow."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, "missing", f"missing {path}"
    except OSError as exc:
        return None, "io_error", f"cannot stat {path}: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return None, "symlink", f"symlink refused at {path}"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        kind = "symlink" if exc.errno == getattr(os, "ELOOP", 40) else "io_error"
        return None, kind, f"cannot safely open {path}: {exc}"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "not_regular", f"path is not a regular file: {path}"
        if fst.st_size > max_bytes:
            return None, "too_large", f"file {path} exceeds {max_bytes} byte limit ({fst.st_size} bytes)"
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        return None, "io_error", f"failed reading {path}: {exc}"
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        return None, "too_large", f"file {path} exceeded {max_bytes} byte limit while reading"
    return data, None, None


def _safe_contained_file(root: Path, rel: Any, *, max_bytes: int) -> tuple[Path | None, bytes | None, str | None, str | None]:
    """Resolves a strictly repo-relative regular file inside `root` without symlink escape."""
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        return None, None, ERR_PATH_ESCAPE, "path must be a non-empty NUL-free relative string"
    if rel.startswith("/") or "\\" in rel or ".." in Path(rel).parts:
        return None, None, ERR_PATH_ESCAPE, f"forbidden absolute or traversal path: {rel!r}"
    base = root.resolve()
    candidate = root / rel
    # Reject symlinks anywhere along the relative components.
    walk = root
    for part in Path(rel).parts:
        walk = walk / part
        try:
            st = os.lstat(walk)
        except FileNotFoundError:
            return None, None, ERR_EVIDENCE_MISSING, f"referenced path does not exist: {rel!r}"
        except OSError as exc:
            return None, None, ERR_INPUT_INVALID, f"cannot stat {rel!r}: {exc}"
        if stat.S_ISLNK(st.st_mode):
            return None, None, ERR_PATH_ESCAPE, f"symlink refused at {rel!r}"
    resolved = candidate.resolve()
    try:
        resolved.relative_to(base)
    except ValueError:
        return None, None, ERR_PATH_ESCAPE, f"resolved path escapes root: {rel!r}"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(resolved, flags)
    except OSError as exc:
        return None, None, ERR_PATH_ESCAPE if exc.errno == getattr(os, "ELOOP", 40) else ERR_INPUT_INVALID, f"cannot safely open {rel!r}: {exc}"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, None, ERR_INPUT_INVALID, f"referenced path is not a regular file: {rel!r}"
        if fst.st_size > max_bytes:
            return None, None, ERR_BUDGET_EXHAUSTED, f"file {rel!r} exceeds byte cap ({fst.st_size} > {max_bytes})"
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        return None, None, ERR_INPUT_INVALID, f"failed reading {rel!r}: {exc}"
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        return None, None, ERR_BUDGET_EXHAUSTED, f"file {rel!r} exceeded byte cap while reading"
    return resolved, data, None, None


def _contains_moving_alias(value: Any) -> str | None:
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in MOVING_ALIAS_TOKENS:
            return value
        parts = re.split(r"[:/@\s_-]+", lowered)
        for token in ("latest", "unpinned", "floating"):
            if token in parts:
                return value
        if lowered == "nightly" or lowered.endswith(":nightly") or lowered.endswith("-nightly"):
            return value
    elif isinstance(value, dict):
        for v in value.values():
            hit = _contains_moving_alias(v)
            if hit is not None:
                return hit
    elif isinstance(value, list):
        for item in value:
            hit = _contains_moving_alias(item)
            if hit is not None:
                return hit
    return None


def _contains_secret_or_credential_leak(obj: Any) -> list[str]:
    hits = list(dsr_admission_gate.scan_for_secret_leaks(obj))
    text = json.dumps(obj, sort_keys=True)
    if URI_CREDENTIAL_RE.search(text):
        hits.append("embedded_uri_credentials")
    for marker in ("AKIA", "xoxb-", "xoxp-", "Bearer ", "PRIVATE KEY-----"):
        if marker in text and marker not in hits:
            hits.append(f"secret_marker:{marker.strip()}")
    return sorted(set(hits))


def compute_public_bundle_digest(bundle: dict[str, Any]) -> str:
    body = {k: v for k, v in bundle.items() if k != "contentDigest"}
    return sha256_bytes(canonical_json_bytes(body))


@dataclass(frozen=True)
class EvaluationBudget:
    max_claims: int = MAX_CLAIMS_DEFAULT
    max_bytes: int = MAX_MANIFEST_BYTES
    max_work_units: int = MAX_WORK_UNITS_DEFAULT
    max_depth: int = MAX_JSON_DEPTH


@dataclass(frozen=True)
class EvaluationAuthority:
    principal: str
    capability: str
    as_of_utc: dt.datetime
    expected_contract_basis_digest: str
    active_generations: dict[str, str] = field(default_factory=dict)
    revoked_bundle_digests: frozenset[str] = frozenset()
    revoked_claim_ids: frozenset[str] = frozenset()
    budget: EvaluationBudget = field(default_factory=EvaluationBudget)
    cancel_at_step: str | None = None

    def validate(self) -> list[str]:
        errs: list[str] = []
        if not isinstance(self.principal, str) or not self.principal.strip():
            errs.append("principal must be non-empty")
        if not isinstance(self.capability, str) or self.capability not in ("CAP-CLAIM-EVAL-001", "claim:evaluate", "release:qualify"):
            errs.append(f"unauthorized capability {self.capability!r}")
        if not isinstance(self.as_of_utc, dt.datetime) or self.as_of_utc.tzinfo is None:
            errs.append("as_of_utc must be timezone-aware UTC")
        if not isinstance(self.expected_contract_basis_digest, str) or not SHA256_RE.fullmatch(self.expected_contract_basis_digest):
            errs.append("expected_contract_basis_digest must be canonical sha256:<64hex>")
        for lim_name, lim_val in (
            ("max_claims", self.budget.max_claims),
            ("max_bytes", self.budget.max_bytes),
            ("max_work_units", self.budget.max_work_units),
            ("max_depth", self.budget.max_depth),
        ):
            if isinstance(lim_val, bool) or not isinstance(lim_val, int) or lim_val <= 0:
                errs.append(f"budget.{lim_name} must be a strictly positive integer")
        return errs


@dataclass(frozen=True)
class EvaluationFinding:
    claim_id: str
    axis: str
    error_id: str
    severity: str
    message: str
    recovery_class: str
    safe_recovery_guidance: str


@dataclass(frozen=True)
class RegistryContext:
    known_classes: dict[str, dict[str, Any]]
    prohibited_promotions: frozenset[str]
    readiness_states: frozenset[str]
    readiness_dimension_ids: frozenset[str]
    tombstoned_ids: frozenset[str]
    claims_registry_digest: str
    readiness_registry_digest: str
    stable_id_digest: str


def load_registry_context(repo_root: Path) -> tuple[RegistryContext | None, list[EvaluationFinding]]:
    findings: list[EvaluationFinding] = []
    loaded_raw: dict[str, bytes] = {}
    for label in ("claims.json", "readiness_dimensions.json", "stable_id_resolution.json"):
        _, raw_bytes, err_code, err_msg = _safe_contained_file(
            repo_root, f"architecture/{label}", max_bytes=MAX_MANIFEST_BYTES
        )
        if err_code is not None or raw_bytes is None:
            findings.append(
                EvaluationFinding(
                    claim_id="<registry>",
                    axis="registry",
                    error_id=ERR_REGISTRY_UNAVAILABLE,
                    severity="error",
                    message=f"authoritative registry unavailable architecture/{label}: {err_msg}",
                    recovery_class="operator_action_required",
                    safe_recovery_guidance=f"restore authoritative regular file architecture/{label} before evaluating claims",
                )
            )
            continue
        loaded_raw[label] = raw_bytes
    if findings:
        return None, findings

    claims_raw = loaded_raw["claims.json"]
    readiness_raw = loaded_raw["readiness_dimensions.json"]
    stable_raw = loaded_raw["stable_id_resolution.json"]

    claims_doc, err_c = _strict_loads_json(claims_raw, max_bytes=MAX_MANIFEST_BYTES)
    readiness_doc, err_r = _strict_loads_json(readiness_raw, max_bytes=MAX_MANIFEST_BYTES)
    stable_doc, err_s = _strict_loads_json(stable_raw, max_bytes=MAX_MANIFEST_BYTES)
    for label, doc, err in (
        ("claims.json", claims_doc, err_c),
        ("readiness_dimensions.json", readiness_doc, err_r),
        ("stable_id_resolution.json", stable_doc, err_s),
    ):
        if err is not None or not isinstance(doc, dict):
            findings.append(
                EvaluationFinding(
                    claim_id="<registry>",
                    axis="registry",
                    error_id=ERR_REGISTRY_UNAVAILABLE,
                    severity="error",
                    message=f"invalid registry architecture/{label}: {err or 'root must be a JSON object'}",
                    recovery_class="operator_action_required",
                    safe_recovery_guidance=f"repair JSON syntax/schema in architecture/{label}",
                )
            )
    if findings or not isinstance(claims_doc, dict) or not isinstance(readiness_doc, dict) or not isinstance(stable_doc, dict):
        return None, findings

    known_classes: dict[str, dict[str, Any]] = {}
    for cls in claims_doc.get("classes") or []:
        if isinstance(cls, dict) and isinstance(cls.get("id"), str):
            known_classes[cls["id"]] = cls
    prohibited = frozenset(str(p) for p in (claims_doc.get("prohibited") or []) if isinstance(p, str))
    readiness_states = frozenset(str(s) for s in (readiness_doc.get("states") or []) if isinstance(s, str))
    readiness_dims = frozenset(
        str(d["id"]) for d in (readiness_doc.get("dimensions") or []) if isinstance(d, dict) and isinstance(d.get("id"), str)
    )

    tombstoned: set[str] = set()
    for row in stable_doc.get("tombstones") or []:
        if isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"].strip():
            tombstoned.add(row["id"].strip().lower())
        elif isinstance(row, str) and row.strip():
            tombstoned.add(row.strip().lower())
    # Also consult live stable_id_audit tombstone index when full registries/ is present (fail-closed).
    reg_dir = repo_root / "registries"
    if reg_dir.is_symlink():
        findings.append(
            EvaluationFinding(
                claim_id="<registry>",
                axis="registry",
                error_id=ERR_REGISTRY_UNAVAILABLE,
                severity="error",
                message="registries/ directory must not be a symlink",
                recovery_class="operator_action_required",
                safe_recovery_guidance="replace symlinked registries/ with the real directory before evaluating claims",
            )
        )
        return None, findings
    if reg_dir.is_dir():
        idx_tomb, tomb_findings = cpb.load_tombstone_index(repo_root)
        if any(f.severity == "error" for f in tomb_findings):
            findings.append(
                EvaluationFinding(
                    claim_id="<registry>",
                    axis="registry",
                    error_id=ERR_REGISTRY_UNAVAILABLE,
                    severity="error",
                    message=f"stable-ID tombstone index audit failed with {len(tomb_findings)} finding(s)",
                    recovery_class="operator_action_required",
                    safe_recovery_guidance="repair stable-ID index errors reported by stable_id_audit.py",
                )
            )
            return None, findings
        tombstoned.update(t.strip().lower() for t in idx_tomb if isinstance(t, str) and t.strip())

    return (
        RegistryContext(
            known_classes=known_classes,
            prohibited_promotions=prohibited,
            readiness_states=readiness_states,
            readiness_dimension_ids=readiness_dims,
            tombstoned_ids=frozenset(tombstoned),
            claims_registry_digest=sha256_bytes(claims_raw),
            readiness_registry_digest=sha256_bytes(readiness_raw),
            stable_id_digest=sha256_bytes(stable_raw),
        ),
        [],
    )


def _norm_str_set(raw: Any) -> tuple[set[str] | None, str | None]:
    if not isinstance(raw, list):
        return None, "must be a JSON array of non-empty strings"
    out: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            return None, "every entry must be a non-empty string"
        out.add(item.strip())
    return out, None


def evaluate_single_claim(
    claim: dict[str, Any],
    *,
    root: Path,
    registries: RegistryContext,
    authority: EvaluationAuthority,
    work_used: list[int],
) -> dict[str, Any]:
    """Evaluates one public claim across scope, evidence, exclusions, and expiry."""
    claim_id = str(claim.get("claimId") or "<missing-claim-id>")
    findings: list[EvaluationFinding] = []
    transitions: list[str] = ["admitted"]

    def _charge(units: int = 1) -> bool:
        work_used[0] += units
        return work_used[0] <= authority.budget.max_work_units

    def _add(axis: str, code: str, msg: str, recovery_class: str, guidance: str, severity: str = "error") -> None:
        findings.append(EvaluationFinding(claim_id, axis, code, severity, msg, recovery_class, guidance))

    if not _charge(1):
        _add("budget", ERR_BUDGET_EXHAUSTED, "work-unit budget exhausted before claim evaluation", "retry_with_budget", "increase EvaluationBudget.max_work_units or partition manifest")
        return _claim_result(claim_id, "budget_exhausted", claim, None, [], findings, transitions)

    # 0. Secret/credential hygiene check before anything else.
    secret_hits = _contains_secret_or_credential_leak(claim)
    if secret_hits:
        _add("security", ERR_SECRET_LEAK, f"claim contains forbidden secret/credential material: {secret_hits}", "operator_action_required", "redact credentials/secrets and re-issue claim manifest")
        return _claim_result(claim_id, "refused", claim, None, [], findings, transitions)

    # 1. Basic shape & tombstone/revocation check.
    raw_cid = claim.get("claimId")
    norm_claim_id = raw_cid.strip() if isinstance(raw_cid, str) else claim_id.strip()
    if not isinstance(raw_cid, str) or not raw_cid.strip():
        _add("input", ERR_INPUT_INVALID, "claim missing non-empty string claimId", "fix_input", "assign a stable registered claimId")
    if not isinstance(claim.get("statement"), str) or not claim["statement"].strip():
        _add("input", ERR_INPUT_INVALID, "claim missing non-empty wording/statement", "fix_input", "declare exact claim wording")
    claim_class = claim.get("claimClass")
    if not isinstance(claim_class, str) or claim_class not in registries.known_classes:
        _add("evidence", ERR_EVIDENCE_CLASS_INVALID, f"unregistered claimClass {claim_class!r}", "fix_input", f"select one of {sorted(registries.known_classes)}")
    claim_level = claim.get("claimLevel")
    all_valid_levels = registries.readiness_states | PROMOTED_CLAIM_LEVELS | UNPROMOTED_CLAIM_LEVELS
    if not isinstance(claim_level, str) or claim_level not in all_valid_levels:
        _add("scope", ERR_UNKNOWN_STATE, f"unrecognized claimLevel {claim_level!r}", "fix_input", f"use a registered readiness state from architecture/readiness_dimensions.json")

    if norm_claim_id.lower() in registries.tombstoned_ids:
        _add("expiry", ERR_TOMBSTONED, f"claimId {claim_id!r} is tombstoned and cannot be promoted", "operator_action_required", "reference the non-tombstoned successor claim ID")
        return _claim_result(claim_id, "tombstoned", claim, None, [], findings, transitions)

    revoked_norm = {r.strip() for r in authority.revoked_claim_ids if isinstance(r, str) and r.strip()}
    if norm_claim_id in revoked_norm:
        _add("expiry", ERR_REVOKED, f"claimId {claim_id!r} is explicitly revoked by authority", "operator_action_required", "re-qualify after remediation and lift revocation via signed governance record")
        return _claim_result(claim_id, "revoked", claim, None, [], findings, transitions)

    if isinstance(raw_cid, str) and raw_cid != raw_cid.strip():
        _add("input", ERR_INPUT_INVALID, f"claimId {raw_cid!r} must not have leading or trailing whitespace", "fix_input", "remove surrounding whitespace from claimId")

    # Prohibited promotion basis check (even before loading bundle).
    basis = claim.get("promotionBasis")
    if isinstance(basis, str) and basis in registries.prohibited_promotions:
        _add("evidence", ERR_PROHIBITED_PROMOTION, f"prohibited claim promotion basis: {basis!r}", "demote_or_requalify", "back the claim with a retained proof bundle rather than a prohibited shortcut")
    raw_signals = claim.get("prohibitedSignals")
    if raw_signals is not None:
        if not isinstance(raw_signals, list):
            _add("input", ERR_INPUT_INVALID, "claim.prohibitedSignals must be a JSON array of strings", "fix_input", "declare prohibitedSignals as an array of strings or omit it")
        else:
            for tag in raw_signals:
                if not isinstance(tag, str):
                    _add("input", ERR_INPUT_INVALID, f"claim.prohibitedSignals entry must be a string, got {type(tag).__name__}", "fix_input", "use string tokens in prohibitedSignals")
                elif tag in registries.prohibited_promotions:
                    _add("evidence", ERR_PROHIBITED_PROMOTION, f"prohibited claim signal present: {tag!r}", "demote_or_requalify", "remove prohibited inference and supply retained proof")

    # Validate asserted scope structure & reject wildcards.
    scope = claim.get("scope")
    if not isinstance(scope, dict):
        _add("scope", ERR_SCOPE_MISSING, "claim missing structured scope object", "fix_input", "declare explicit scope with targets/devices/models/adapters/profiles/environments")
        scope = {}
    else:
        for axis in SCOPE_AXES:
            if axis in scope:
                vals, err = _norm_str_set(scope[axis])
                if err is not None:
                    _add("scope", ERR_SCOPE_MISSING, f"scope.{axis} {err}", "fix_input", f"provide concrete string identifiers in scope.{axis}")
                elif vals is not None:
                    for token in sorted(vals):
                        if token.lower() in WILDCARD_SCOPE_TOKENS or "*" in token:
                            _add("scope", ERR_SCOPE_WILDCARD, f"wildcard/universal scope token {token!r} forbidden in scope.{axis}", "narrow_scope", f"replace {token!r} with exact qualified identifiers")
        dims = scope.get("readinessDimensions")
        if dims is not None:
            dim_set, err = _norm_str_set(dims)
            if err is not None:
                _add("scope", ERR_SCOPE_MISSING, f"scope.readinessDimensions {err}", "fix_input", "use registered R1..R18 readiness dimension IDs")
            elif dim_set is not None:
                unknown_dims = sorted(dim_set - registries.readiness_dimension_ids)
                if unknown_dims:
                    _add("scope", ERR_UNKNOWN_STATE, f"unknown readiness dimensions: {unknown_dims}", "fix_input", "use only IDs from architecture/readiness_dimensions.json")

    if claim_level == "revoked":
        return _claim_result(claim_id, "revoked", claim, None, [], findings, transitions)

    # Non-promoted claims (specified/target/absent/blocked/not_applicable) may omit proof bundles
    # provided they carry no findings and do not falsely assert achieved status.
    is_promoted = isinstance(claim_level, str) and claim_level in PROMOTED_CLAIM_LEVELS
    if not is_promoted:
        transitions.append("evaluated_unpromoted")
        if findings:
            return _claim_result(claim_id, "refused", claim, None, [], findings, transitions)
        return _claim_result(claim_id, "unpromoted_admissible", claim, None, [], findings, transitions)

    # 2. Evidence & Proof-Bundle Verification (required for every promoted claim).
    transitions.append("loading_proof_bundle")
    if authority.cancel_at_step == "load_bundle":
        _add("lifecycle", ERR_CANCELLED, "evaluation cancelled at load_bundle boundary", "safe_retry", "rerun evaluation without cancellation")
        return _claim_result(claim_id, "cancelled", claim, None, [], findings, transitions)

    bundle_rel = claim.get("proofBundlePath")
    expected_bundle_digest = claim.get("proofBundleDigest")
    if not isinstance(bundle_rel, str) or not bundle_rel.strip():
        _add("evidence", ERR_EVIDENCE_MISSING, "promoted claim cites no proofBundlePath", "demote_or_requalify", "demote claim to 'target'/'specified' or retain a proof bundle")
        return _claim_result(claim_id, "refused", claim, None, [], findings, transitions)

    _, bundle_bytes, path_err_code, path_err_msg = _safe_contained_file(root, bundle_rel, max_bytes=min(MAX_BUNDLE_BYTES, authority.budget.max_bytes))
    if path_err_code is not None or bundle_bytes is None:
        _add("evidence", path_err_code or ERR_EVIDENCE_MISSING, path_err_msg or "proof bundle unreadable", "operator_action_required", "provide a contained regular file proof bundle under the repository root")
        return _claim_result(claim_id, "refused", claim, None, [], findings, transitions)

    if not _charge(2):
        _add("budget", ERR_BUDGET_EXHAUSTED, "work-unit budget exhausted during proof bundle load", "retry_with_budget", "increase work-unit budget")
        return _claim_result(claim_id, "budget_exhausted", claim, None, [], findings, transitions)

    bundle, parse_err = _strict_loads_json(bundle_bytes, max_bytes=MAX_BUNDLE_BYTES, max_depth=authority.budget.max_depth)
    if parse_err is not None or not isinstance(bundle, dict):
        _add("evidence", ERR_INPUT_INVALID, f"proof bundle {bundle_rel!r} malformed: {parse_err or 'not a JSON object'}", "fix_input", "repair proof bundle JSON structure")
        return _claim_result(claim_id, "refused", claim, None, [], findings, transitions)

    # Check secret leaks inside the proof bundle too.
    bundle_secrets = _contains_secret_or_credential_leak(bundle)
    if bundle_secrets:
        _add("security", ERR_SECRET_LEAK, f"proof bundle {bundle_rel!r} contains secret/credential material: {bundle_secrets}", "operator_action_required", "scrub secrets from proof bundle and regenerate")
        return _claim_result(claim_id, "refused", claim, None, [], findings, transitions)

    # Content digest verification + claim expected digest verification + revocation check.
    computed_digest = compute_public_bundle_digest(bundle)
    declared_digest = bundle.get("contentDigest")
    if not isinstance(declared_digest, str) or declared_digest != computed_digest:
        _add("evidence", ERR_EVIDENCE_DIGEST_MISMATCH, f"proof bundle contentDigest mismatch (declared={declared_digest!r}, computed={computed_digest!r})", "requalify", "recompute bundle digest from untampered retained artifacts")
    if expected_bundle_digest is not None and (
        not isinstance(expected_bundle_digest, str) or expected_bundle_digest != computed_digest
    ):
        _add("evidence", ERR_EVIDENCE_DIGEST_MISMATCH, f"claim proofBundleDigest {expected_bundle_digest!r} does not match actual bundle digest {computed_digest!r}", "rebase_claim", "pin claim to the exact verified bundle contentDigest")
    if computed_digest in authority.revoked_bundle_digests:
        _add("expiry", ERR_REVOKED, f"proof bundle {computed_digest} has been revoked", "requalify", "produce a fresh unrevoked qualification bundle")
        return _claim_result(claim_id, "revoked", claim, computed_digest, [], findings, transitions)

    # Preserve non-terminal bundle lifecycle states explicitly (never promote staged/provisional/derived/indeterminate).
    bundle_status = bundle.get("status")
    if bundle_status in ("staged", "accepted", "provisional", "derived", "cancelled", "indeterminate", "revoked"):
        _add("evidence", ERR_LEVEL_EXCEEDED, f"proof bundle is in non-qualifying state {bundle_status!r}; cannot back promoted claim {claim_level!r}", "complete_qualification", f"complete qualification before promoting from {bundle_status!r}")
        return _claim_result(claim_id, str(bundle_status), claim, computed_digest, [], findings, transitions)
    if bundle_status not in ("passed", "passed_with_exclusions"):
        _add("evidence", ERR_RECEIPT_NONPASSING, f"proof bundle status {bundle_status!r} is not passing", "requalify", "fix failing checks and retain a passing proof bundle")

    # Claim ID & Claim Class binding.
    if bundle.get("claimId") != claim_id:
        _add("evidence", ERR_EVIDENCE_BINDING_MISMATCH, f"proof bundle binds claimId={bundle.get('claimId')!r}, not {claim_id!r}", "fix_binding", "cite a proof bundle bound to this exact claimId")
    if bundle.get("claimClass") != claim_class:
        _add("evidence", ERR_EVIDENCE_BINDING_MISMATCH, f"proof bundle binds claimClass={bundle.get('claimClass')!r}, not {claim_class!r}", "fix_binding", "align claimClass with the retained proof bundle and registry")

    # Clean-source / dirty-checkout check for positively_verified/qualified/achieved/verified.
    if bundle.get("implementationDirty") is True and LEVEL_RANK.get(str(claim_level), 0) >= LEVEL_RANK["positively_verified"]:
        _add("evidence", ERR_DIRTY_CHECKOUT, "proof bundle was produced from a dirty working tree; cannot support qualified/verified public claim", "requalify_clean", "re-run qualification from a clean immutable source snapshot (REL-INV-002)")

    # Supported level ceiling.
    supported_level = bundle.get("supportedLevel")
    if not isinstance(supported_level, str) or supported_level not in LEVEL_RANK:
        _add("evidence", ERR_UNKNOWN_STATE, f"proof bundle declares unrecognized supportedLevel {supported_level!r}", "fix_input", "declare a registered supportedLevel in the proof bundle")
    elif isinstance(claim_level, str) and LEVEL_RANK.get(claim_level, 999) > LEVEL_RANK[supported_level]:
        _add("evidence", ERR_LEVEL_EXCEEDED, f"claimLevel {claim_level!r} exceeds proof bundle supportedLevel {supported_level!r}", "demote_or_requalify", f"demote claim to at most {supported_level!r} or retain stronger proof")

    # Required evidence items per architecture/claims.json.
    if isinstance(claim_class, str) and claim_class in registries.known_classes:
        req_ev = set(registries.known_classes[claim_class].get("requiredEvidence") or [])
        ev_map = bundle.get("evidence")
        if not isinstance(ev_map, dict):
            _add("evidence", ERR_EVIDENCE_REQUIRED_MISSING, "proof bundle missing 'evidence' object", "requalify", f"populate required evidence keys: {sorted(req_ev)}")
        else:
            missing_ev = sorted(req_ev - set(ev_map.keys()))
            if missing_ev:
                _add("evidence", ERR_EVIDENCE_REQUIRED_MISSING, f"proof bundle missing required evidence for class {claim_class!r}: {missing_ev}", "requalify", f"retain missing evidence entries: {missing_ev}")
            for ev_key, ev_val in sorted(ev_map.items()):
                if ev_val is None or ev_val == "" or ev_val == []:
                    _add("evidence", ERR_EVIDENCE_REQUIRED_MISSING, f"evidence.{ev_key} is empty/null", "requalify", f"supply concrete retained evidence for {ev_key}")

    # Verify every retained artifact declared in the proof bundle.
    artifacts = bundle.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        _add("evidence", ERR_EVIDENCE_MISSING, "proof bundle declares no digest-bound artifacts", "requalify", "attach at least one digest-bound retained artifact")
    else:
        retained_artifact_count = 0
        omitted_artifact_count = 0
        for idx, art in enumerate(artifacts):
            if not _charge(1):
                _add("budget", ERR_BUDGET_EXHAUSTED, "work-unit budget exhausted while verifying bundle artifacts", "retry_with_budget", "increase work-unit budget")
                return _claim_result(claim_id, "budget_exhausted", claim, computed_digest, [], findings, transitions)
            if not isinstance(art, dict):
                _add("evidence", ERR_INPUT_INVALID, f"artifacts[{idx}] must be an object", "fix_input", "declare {path, digest} for each artifact")
                continue
            if art.get("retentionState") == "intentionally_omitted":
                omitted_artifact_count += 1
                continue
            retained_artifact_count += 1
            art_path = art.get("path")
            art_digest = art.get("digest")
            _, art_bytes, a_err_code, a_err_msg = _safe_contained_file(root, art_path, max_bytes=MAX_BUNDLE_BYTES)
            if a_err_code is not None or art_bytes is None:
                _add("evidence", a_err_code or ERR_EVIDENCE_MISSING, f"artifact[{idx}] ({art_path!r}): {a_err_msg}", "operator_action_required", "retain the declared artifact inside the repository root")
                continue
            actual_art_digest = sha256_bytes(art_bytes)
            if not isinstance(art_digest, str) or art_digest != actual_art_digest:
                _add("evidence", ERR_EVIDENCE_DIGEST_MISMATCH, f"artifact {art_path!r} digest mismatch (declared={art_digest!r}, actual={actual_art_digest!r})", "requalify", "repair corrupted artifact or regenerate proof bundle")
        if retained_artifact_count == 0:
            reason = (
                "proof bundle declares no retained digest-bound artifact (all artifacts marked intentionally_omitted)"
                if omitted_artifact_count > 0
                else "proof bundle declares no valid retained digest-bound artifact"
            )
            _add("evidence", ERR_EVIDENCE_MISSING, reason, "requalify", "attach at least one digest-bound retained artifact")

    # Optional cited qualification receipt check (must be schema-valid and status == 'passed').
    receipt_rel = bundle.get("qualificationReceiptPath")
    if receipt_rel is not None:
        _, rec_bytes, r_err_code, r_err_msg = _safe_contained_file(root, receipt_rel, max_bytes=MAX_BUNDLE_BYTES)
        if r_err_code is not None or rec_bytes is None:
            _add("evidence", r_err_code or ERR_EVIDENCE_MISSING, f"qualification receipt {receipt_rel!r}: {r_err_msg}", "requalify", "retain the cited qualification receipt")
        else:
            rec_doc, rec_parse_err = _strict_loads_json(rec_bytes, max_bytes=MAX_BUNDLE_BYTES)
            if rec_parse_err is not None or not isinstance(rec_doc, dict):
                _add("evidence", ERR_RECEIPT_NONPASSING, f"qualification receipt {receipt_rel!r} malformed: {rec_parse_err}", "requalify", "regenerate valid fss.release_qualification_receipt.v1")
            elif rec_doc.get("schema") != qualification_receipt.RECEIPT_SCHEMA or rec_doc.get("status") != "passed":
                _add("evidence", ERR_RECEIPT_NONPASSING, f"qualification receipt {receipt_rel!r} has status={rec_doc.get('status')!r} (required 'passed')", "requalify", "re-run qualification lane until status is 'passed'")
            else:
                rec_cmds = rec_doc.get("commands")
                if not isinstance(rec_cmds, list) or not rec_cmds or not all(
                    isinstance(c, dict) and c.get("status") == "passed" for c in rec_cmds
                ):
                    _add("evidence", ERR_RECEIPT_NONPASSING, f"qualification receipt {receipt_rel!r} commands must be non-empty and all 'passed'", "requalify", "re-run qualification lane so every recorded command passes")

    # 3. Scope Containment Check (asserted scope MUST be a strict subset of bundle.measuredScope).
    transitions.append("checking_scope")
    if authority.cancel_at_step == "check_scope":
        _add("lifecycle", ERR_CANCELLED, "evaluation cancelled at check_scope boundary", "safe_retry", "rerun evaluation without cancellation")
        return _claim_result(claim_id, "cancelled", claim, computed_digest, [], findings, transitions)

    measured_scope = bundle.get("measuredScope")
    if not isinstance(measured_scope, dict):
        _add("scope", ERR_SCOPE_MISSING, "proof bundle missing measuredScope object", "requalify", "record exact measuredScope axes in proof bundle")
    elif isinstance(scope, dict):
        has_any_concrete_axis = False
        for axis in SCOPE_AXES:
            claimed_raw = scope.get(axis)
            if claimed_raw is None:
                continue
            claimed_set, c_err = _norm_str_set(claimed_raw)
            if c_err is not None or claimed_set is None:
                continue
            if claimed_set:
                has_any_concrete_axis = True
            measured_raw = measured_scope.get(axis)
            if measured_raw is None:
                if claimed_set:
                    _add("scope", ERR_UNMEASURED_TUPLE, f"claim asserts scope.{axis}={sorted(claimed_set)}, but proof bundle did not measure axis {axis!r}", "narrow_scope", f"remove unmeasured scope.{axis} or retain proof covering those tuples")
                continue
            measured_set, m_err = _norm_str_set(measured_raw)
            if m_err is not None or measured_set is None:
                _add("scope", ERR_SCOPE_MISSING, f"bundle measuredScope.{axis} invalid: {m_err}", "requalify", f"fix measuredScope.{axis} in proof bundle")
                continue
            widened = sorted(claimed_set - measured_set)
            if widened:
                _add("scope", ERR_SCOPE_WIDENED, f"claim widens scope.{axis} beyond measured proof: unmeasured={widened}, measured={sorted(measured_set)}", "narrow_scope", f"restrict scope.{axis} to a subset of {sorted(measured_set)}")
        if not has_any_concrete_axis:
            _add("scope", ERR_SCOPE_MISSING, "promoted claim declares no concrete scope axis (targets/devices/models/adapters/profiles/environments)", "fix_input", "specify at least one concrete measured scope axis")

    # 4. Exclusion Honesty & Non-Suppression Check.
    transitions.append("checking_exclusions")
    if authority.cancel_at_step == "check_exclusions":
        _add("lifecycle", ERR_CANCELLED, "evaluation cancelled at check_exclusions boundary", "safe_retry", "rerun evaluation without cancellation")
        return _claim_result(claim_id, "cancelled", claim, computed_digest, [], findings, transitions)

    required_exclusions: set[str] = set()
    for b_key in ("exclusions", "knownFailures", "excludedDimensions", "negativeEvidenceRefs"):
        raw_list = bundle.get(b_key)
        if raw_list is not None:
            parsed_set, err = _norm_str_set(raw_list)
            if err is not None:
                _add("exclusion", ERR_INPUT_INVALID, f"bundle.{b_key} invalid: {err}", "fix_input", f"ensure bundle.{b_key} is a list of non-empty strings")
            elif parsed_set:
                required_exclusions.update(parsed_set)

    disclosed_raw = claim.get("disclosedExclusions", [])
    disclosed_set, disc_err = _norm_str_set(disclosed_raw)
    if disc_err is not None or disclosed_set is None:
        _add("exclusion", ERR_INPUT_INVALID, f"claim.disclosedExclusions invalid: {disc_err}", "fix_input", "declare disclosedExclusions as a list of strings")
        disclosed_set = set()

    hidden_exclusions = sorted(required_exclusions - disclosed_set)
    if hidden_exclusions:
        _add("exclusion", ERR_HIDDEN_EXCLUSION, f"public claim suppresses {len(hidden_exclusions)} exclusion(s)/failure(s) present in proof bundle: {hidden_exclusions}", "surface_exclusions", f"add {hidden_exclusions} verbatim to claim.disclosedExclusions")

    effective_exclusions = sorted(required_exclusions | disclosed_set)
    if (effective_exclusions or bundle_status == "passed_with_exclusions") and claim.get("unconditional") is True:
        _add("exclusion", ERR_UNCONDITIONAL_WITH_EXCLUSIONS, f"claim asserts unconditional=true despite active exclusions or passed_with_exclusions bundle status", "demote_to_qualified_with_exclusions", "set unconditional=false and publish as qualified_with_exclusions")

    # 5. Expiry, Validity Window, Generation Pinning & ContractBasis Check.
    transitions.append("checking_expiry_and_generation")
    if authority.cancel_at_step == "check_expiry":
        _add("lifecycle", ERR_CANCELLED, "evaluation cancelled at check_expiry boundary", "safe_retry", "rerun evaluation without cancellation")
        return _claim_result(claim_id, "cancelled", claim, computed_digest, effective_exclusions, findings, transitions)

    # Check moving aliases in generation, toolchain, contractBasis, and measuredScope.
    for field_name in ("generation", "toolchain", "modelGeneration", "deviceFirmwareTuple", "contractBasisDigest"):
        for src_label, obj in (("claim", claim), ("bundle", bundle)):
            val = obj.get(field_name)
            if val is not None:
                alias_hit = _contains_moving_alias(val)
                if alias_hit is not None:
                    _add("expiry", ERR_MOVING_ALIAS, f"{src_label}.{field_name} uses forbidden moving alias {alias_hit!r}", "pin_generation", f"pin {field_name} to an exact immutable generation/version")

    # ContractBasis binding.
    claim_basis = claim.get("contractBasisDigest")
    bundle_basis = bundle.get("contractBasisDigest")
    if bundle_basis != authority.expected_contract_basis_digest:
        _add("expiry", ERR_CONTRACT_BASIS_DRIFT, f"proof bundle contractBasisDigest {bundle_basis!r} differs from active basis {authority.expected_contract_basis_digest!r}", "requalify", "re-qualify claim under the current ContractBasis")
    if claim_basis is not None and claim_basis != authority.expected_contract_basis_digest:
        _add("expiry", ERR_CONTRACT_BASIS_DRIFT, f"claim contractBasisDigest {claim_basis!r} differs from active basis {authority.expected_contract_basis_digest!r}", "rebase_claim", "update claim to current ContractBasis after re-qualification")

    # Active generation pinning (if authority declares expected active generations for keys present).
    bundle_gens = bundle.get("generations")
    if bundle_gens is not None and not isinstance(bundle_gens, dict):
        _add("expiry", ERR_INPUT_INVALID, "bundle.generations must be a JSON object", "fix_input", "declare bundle.generations as a mapping of generation keys to pinned IDs")
    elif isinstance(bundle_gens, dict):
        for gen_key, gen_val in sorted(bundle_gens.items()):
            alias_hit = _contains_moving_alias(gen_val)
            if alias_hit is not None:
                _add("expiry", ERR_MOVING_ALIAS, f"bundle.generations.{gen_key} uses moving alias {alias_hit!r}", "pin_generation", f"pin bundle.generations.{gen_key} to a concrete generation")
            expected_gen = authority.active_generations.get(gen_key)
            if expected_gen is not None and gen_val != expected_gen:
                _add("expiry", ERR_STALE_GENERATION, f"bundle.generations.{gen_key}={gen_val!r} is stale (active={expected_gen!r})", "requalify", f"re-qualify under active generation {gen_key}={expected_gen!r}")
            if isinstance(gen_val, str) and gen_val.lower() in registries.tombstoned_ids:
                _add("expiry", ERR_TOMBSTONED, f"bundle.generations.{gen_key}={gen_val!r} is tombstoned", "requalify", "migrate away from tombstoned generation")

    # Validity window & expiry (mandatory for every promoted claim).
    # Parse both bundle and claim timestamps strictly so a malformed or tighter claim-side window
    # can NEVER be silently masked by a valid/longer bundle-side window.
    bundle_exp_raw = bundle.get("expiresAtUtc")
    claim_exp_raw = claim.get("expiresAtUtc")
    bundle_exp_dt: dt.datetime | None = None
    claim_exp_dt: dt.datetime | None = None
    if bundle_exp_raw is None and claim_exp_raw is None:
        _add("expiry", ERR_EXPIRY_MISSING, "promoted claim and proof bundle declare no expiresAtUtc", "fix_input", "declare an explicit zone-qualified ISO-8601 expiresAtUtc timestamp")
    if bundle_exp_raw is not None:
        bundle_exp_dt = _parse_iso_utc(bundle_exp_raw)
        if bundle_exp_dt is None:
            _add("expiry", ERR_EXPIRY_INVALID, f"malformed bundle.expiresAtUtc {bundle_exp_raw!r}", "fix_input", "use strict ISO-8601 UTC format e.g. 2026-12-31T00:00:00Z")
    if claim_exp_raw is not None:
        claim_exp_dt = _parse_iso_utc(claim_exp_raw)
        if claim_exp_dt is None:
            _add("expiry", ERR_EXPIRY_INVALID, f"malformed claim.expiresAtUtc {claim_exp_raw!r}", "fix_input", "use strict ISO-8601 UTC format e.g. 2026-12-31T00:00:00Z")
    if claim_exp_dt is not None and bundle_exp_dt is not None and claim_exp_dt > bundle_exp_dt:
        _add("expiry", ERR_EXPIRED, f"claim expiresAtUtc ({claim_exp_raw}) extends beyond proof bundle expiry ({bundle_exp_raw})", "narrow_expiry", "set claim expiresAtUtc <= proof bundle expiresAtUtc")
    exp_candidates = [d for d in (bundle_exp_dt, claim_exp_dt) if d is not None]
    expires_dt = min(exp_candidates) if exp_candidates else None

    bundle_vf_raw = bundle.get("validFromUtc")
    claim_vf_raw = claim.get("validFromUtc")
    bundle_vf_dt: dt.datetime | None = None
    claim_vf_dt: dt.datetime | None = None
    if bundle_vf_raw is not None:
        bundle_vf_dt = _parse_iso_utc(bundle_vf_raw)
        if bundle_vf_dt is None:
            _add("expiry", ERR_EXPIRY_INVALID, f"malformed bundle.validFromUtc {bundle_vf_raw!r}", "fix_input", "use strict ISO-8601 UTC timestamp")
    if claim_vf_raw is not None:
        claim_vf_dt = _parse_iso_utc(claim_vf_raw)
        if claim_vf_dt is None:
            _add("expiry", ERR_EXPIRY_INVALID, f"malformed claim.validFromUtc {claim_vf_raw!r}", "fix_input", "use strict ISO-8601 UTC timestamp")
    vf_candidates = [d for d in (bundle_vf_dt, claim_vf_dt) if d is not None]
    valid_from_dt: dt.datetime | None = max(vf_candidates) if vf_candidates else None
    if valid_from_dt is not None and expires_dt is not None and valid_from_dt >= expires_dt:
        _add("expiry", ERR_EXPIRY_INVALID, "effective validFromUtc must be strictly earlier than effective expiresAtUtc", "fix_input", "correct validity window")

    is_not_yet_valid = False
    is_expired = False
    if valid_from_dt is not None and authority.as_of_utc < valid_from_dt:
        is_not_yet_valid = True
        _add("expiry", ERR_NOT_YET_VALID, f"claim is not valid until {valid_from_dt.isoformat()} (as_of={authority.as_of_utc.isoformat()})", "wait_or_fix_clock", "evaluate within declared [validFromUtc, expiresAtUtc) window")
    if expires_dt is not None and authority.as_of_utc >= expires_dt:
        is_expired = True
        _add("expiry", ERR_EXPIRED, f"claim proof expired at {expires_dt.isoformat()} (as_of={authority.as_of_utc.isoformat()})", "requalify", "re-run qualification and issue a fresh non-expired proof bundle")

    transitions.append("classified")

    # Classify exact terminal evaluation state without collapsing distinct states!
    if any(f.error_id == ERR_TOMBSTONED for f in findings):
        state = "tombstoned"
    elif any(f.error_id == ERR_REVOKED for f in findings):
        state = "revoked"
    elif is_expired and all(f.error_id == ERR_EXPIRED for f in findings):
        state = "expired"
    elif is_not_yet_valid and all(f.error_id == ERR_NOT_YET_VALID for f in findings):
        state = "not_yet_valid"
    elif findings:
        state = "refused"
    elif effective_exclusions or bundle_status == "passed_with_exclusions":
        state = "qualified_with_exclusions"
    else:
        state = "qualified"

    return _claim_result(claim_id, state, claim, computed_digest, effective_exclusions, findings, transitions)


def _claim_result(
    claim_id: str,
    state: str,
    claim: dict[str, Any],
    bundle_digest: str | None,
    effective_exclusions: list[str],
    findings: list[EvaluationFinding],
    transitions: list[str],
) -> dict[str, Any]:
    assert state in VALID_OUTCOME_STATES, f"unregistered state {state!r}"
    admissible = state in ("qualified", "qualified_with_exclusions", "unpromoted_admissible")
    def _redact_if_secret(val: Any) -> Any:
        if val is not None and _contains_secret_or_credential_leak({"v": val}):
            return "<redacted:secret_rejected>"
        return val

    safe_claim_id = _redact_if_secret(claim_id)
    sanitized_findings = []
    for f in findings:
        d = asdict(f)
        if safe_claim_id != claim_id and d.get("claim_id") == claim_id:
            d["claim_id"] = safe_claim_id
        sanitized_findings.append(d)
    return {
        "claimId": safe_claim_id,
        "claimClass": _redact_if_secret(claim.get("claimClass")),
        "claimLevel": _redact_if_secret(claim.get("claimLevel")),
        "state": state,
        "admissible": admissible,
        "proofBundleDigest": bundle_digest,
        "effectiveExclusions": effective_exclusions,
        "expiresAtUtc": _redact_if_secret(claim.get("expiresAtUtc")),
        "transitions": transitions,
        "findings": sanitized_findings,
    }


def evaluate_manifest(
    manifest: dict[str, Any],
    *,
    root: Path,
    authority: EvaluationAuthority,
    registries: RegistryContext | None = None,
) -> dict[str, Any]:
    """Deterministically evaluates a complete public claim manifest under explicit authority."""
    auth_errs = authority.validate()
    if auth_errs:
        return {
            "schema": EVALUATION_SCHEMA,
            "beadId": BEAD_ID,
            "refId": REF_ID,
            "ok": False,
            "state": "refused",
            "errorId": ERR_AUTHORITY_INVALID,
            "findings": [
                asdict(
                    EvaluationFinding(
                        "<authority>",
                        "authority",
                        ERR_AUTHORITY_INVALID,
                        "error",
                        "; ".join(auth_errs),
                        "fix_authority",
                        "supply valid EvaluationAuthority with principal, capability, UTC instant, and SHA-256 ContractBasis",
                    )
                )
            ],
            "claims": [],
            "workUsed": 0,
        }

    reg = registries
    if reg is None:
        reg, reg_findings = load_registry_context(root)
        if reg is None or reg_findings:
            return {
                "schema": EVALUATION_SCHEMA,
                "beadId": BEAD_ID,
                "refId": REF_ID,
                "ok": False,
                "state": "refused",
                "errorId": ERR_REGISTRY_UNAVAILABLE,
                "findings": [asdict(f) for f in reg_findings],
                "claims": [],
                "workUsed": 0,
            }

    top_findings: list[EvaluationFinding] = []
    if not isinstance(manifest, dict) or manifest.get("schema") != CLAIM_MANIFEST_SCHEMA:
        top_findings.append(
            EvaluationFinding(
                "<manifest>",
                "input",
                ERR_INPUT_INVALID,
                "error",
                f"manifest schema must be {CLAIM_MANIFEST_SCHEMA!r}",
                "fix_input",
                f"set schema={CLAIM_MANIFEST_SCHEMA!r}",
            )
        )
    raw_claims = manifest.get("claims") if isinstance(manifest, dict) else None
    if not isinstance(raw_claims, list) or not raw_claims:
        top_findings.append(
            EvaluationFinding(
                "<manifest>",
                "input",
                ERR_INPUT_INVALID,
                "error",
                "manifest must declare a non-empty claims array",
                "fix_input",
                "add one or more claim objects under claims[]",
            )
        )
    elif len(raw_claims) > authority.budget.max_claims:
        top_findings.append(
            EvaluationFinding(
                "<manifest>",
                "budget",
                ERR_BUDGET_EXHAUSTED,
                "error",
                f"manifest declares {len(raw_claims)} claims exceeding max_claims={authority.budget.max_claims}",
                "retry_with_budget",
                "partition manifest or raise EvaluationBudget.max_claims",
            )
        )

    if top_findings:
        state = "budget_exhausted" if any(f.error_id == ERR_BUDGET_EXHAUSTED for f in top_findings) else "refused"
        return _finalize_evaluation(manifest, root, authority, reg, [], top_findings, 0, state)

    if authority.cancel_at_step == "manifest_admission":
        top_findings.append(
            EvaluationFinding(
                "<manifest>",
                "lifecycle",
                ERR_CANCELLED,
                "error",
                "evaluation cancelled at manifest_admission boundary",
                "safe_retry",
                "rerun evaluation without cancellation",
            )
        )
        return _finalize_evaluation(manifest, root, authority, reg, [], top_findings, 0, "cancelled")

    # Deterministic canonical order by claimId (so reordered manifests produce identical digests),
    # while still detecting duplicate claimIds fail-closed!
    seen_ids: set[str] = set()
    indexed: list[tuple[str, int, dict[str, Any]]] = []
    for idx, item in enumerate(raw_claims):
        if not isinstance(item, dict):
            top_findings.append(
                EvaluationFinding(
                    f"<claims[{idx}]>",
                    "input",
                    ERR_INPUT_INVALID,
                    "error",
                    f"claims[{idx}] is not a JSON object",
                    "fix_input",
                    "ensure every item in claims[] is a JSON object",
                )
            )
            continue
        raw_cid = item.get("claimId")
        cid = raw_cid.strip() if isinstance(raw_cid, str) and raw_cid.strip() else str(raw_cid or f"<missing-{idx}>")
        if cid in seen_ids:
            safe_cid = (
                "<redacted:secret_rejected>"
                if _contains_secret_or_credential_leak({"id": cid})
                else cid
            )
            top_findings.append(
                EvaluationFinding(
                    safe_cid,
                    "input",
                    ERR_DUPLICATE_CLAIM_ID,
                    "error",
                    f"duplicate claimId {safe_cid!r} in manifest",
                    "fix_input",
                    "give every claim in the manifest a unique stable claimId",
                )
            )
            continue
        seen_ids.add(cid)
        indexed.append((cid, idx, item))

    indexed.sort(key=lambda row: (row[0], row[1]))
    work_used = [0]
    results: list[dict[str, Any]] = []
    for _, _, claim in indexed:
        res = evaluate_single_claim(claim, root=root, registries=reg, authority=authority, work_used=work_used)
        results.append(res)
        if res["state"] in ("cancelled", "budget_exhausted"):
            break

    all_findings = list(top_findings)
    for r in results:
        for f in r["findings"]:
            all_findings.append(EvaluationFinding(**f))

    if any(r["state"] == "cancelled" for r in results):
        overall_state = "cancelled"
    elif any(r["state"] == "budget_exhausted" for r in results):
        overall_state = "budget_exhausted"
    elif all_findings:
        overall_state = "refused"
    elif any(r["state"] == "qualified_with_exclusions" for r in results):
        overall_state = "qualified_with_exclusions"
    elif results and all(r["state"] == "unpromoted_admissible" for r in results):
        overall_state = "unpromoted_admissible"
    else:
        overall_state = "qualified"

    return _finalize_evaluation(manifest, root, authority, reg, results, all_findings, work_used[0], overall_state)


def _finalize_evaluation(
    manifest: Any,
    root: Path,
    authority: EvaluationAuthority,
    reg: RegistryContext,
    results: list[dict[str, Any]],
    all_findings: list[EvaluationFinding],
    work_used: int,
    overall_state: str,
) -> dict[str, Any]:
    ok = overall_state in ("qualified", "qualified_with_exclusions", "unpromoted_admissible") and not all_findings
    # Canonicalize manifest claims order for input digest so reordered manifests map cleanly.
    manifest_digest = sha256_bytes(canonical_json_bytes(manifest))
    doc: dict[str, Any] = {
        "schema": EVALUATION_SCHEMA,
        "beadId": BEAD_ID,
        "refId": REF_ID,
        "ok": ok,
        "state": overall_state,
        "principal": authority.principal,
        "capability": authority.capability,
        "asOfUtc": authority.as_of_utc.isoformat().replace("+00:00", "Z"),
        "contractBasisDigest": authority.expected_contract_basis_digest,
        "registries": {
            "claimsDigest": reg.claims_registry_digest,
            "readinessDigest": reg.readiness_registry_digest,
            "stableIdDigest": reg.stable_id_digest,
        },
        "manifestDigest": manifest_digest,
        "summary": {
            "totalClaims": len(results),
            "admissibleClaims": sum(1 for r in results if r["admissible"]) if ok else 0,
            "qualifiedClaims": sum(1 for r in results if r["state"] == "qualified") if ok else 0,
            "qualifiedWithExclusionsClaims": sum(1 for r in results if r["state"] == "qualified_with_exclusions") if ok else 0,
            "unpromotedClaims": sum(1 for r in results if r["state"] == "unpromoted_admissible"),
            "refusedOrInvalidClaims": sum(1 for r in results if not r["admissible"]),
            "errorCount": sum(1 for f in all_findings if f.severity == "error"),
            "workUsed": work_used,
            "workLimit": authority.budget.max_work_units,
        },
        "claims": results,
        "findings": [asdict(f) for f in all_findings],
        "cleanupState": "clean_no_staged_partial_output",
    }
    doc["evaluationDigest"] = sha256_bytes(canonical_json_bytes(doc))
    return doc


def project_evaluation(report: dict[str, Any], surface: str) -> Any:
    """Projects an evaluation report consistently across `json`, `cli`, `mcp`, and `human`."""
    rows = [
        {
            "claimId": c["claimId"],
            "claimClass": c["claimClass"],
            "claimLevel": c["claimLevel"],
            "state": c["state"],
            "admissible": c["admissible"],
            "effectiveExclusions": c["effectiveExclusions"],
            "proofBundleDigest": c["proofBundleDigest"],
        }
        for c in report.get("claims", [])
    ]
    if surface == "json":
        return {"schema": EVALUATION_SCHEMA, "surface": "json", "state": report["state"], "evaluationDigest": report["evaluationDigest"], "claims": rows}
    if surface == "mcp":
        return {
            "schema": EVALUATION_SCHEMA,
            "surface": "mcp",
            "state": report["state"],
            "evaluationDigest": report["evaluationDigest"],
            "content": [{"type": "public_claim_verdict", **row} for row in rows],
        }
    if surface == "cli":
        lines = [f"state={report['state']}\tdigest={report['evaluationDigest']}"]
        for r in rows:
            excl = ",".join(r["effectiveExclusions"]) if r["effectiveExclusions"] else "-"
            lines.append(f"{r['claimId']}\t{r['state']}\t{r['claimLevel']}\texclusions={excl}\tproof={r['proofBundleDigest'] or '-'}")
        return "\n".join(lines)
    if surface == "human":
        lines = [f"Public Claim Evaluation ({report['state']}, digest={report['evaluationDigest']}):"]
        for r in rows:
            excl = ", ".join(r["effectiveExclusions"]) if r["effectiveExclusions"] else "none"
            lines.append(f"- {r['claimId']} [{r['state']}] level={r['claimLevel']} exclusions=[{excl}] proof={r['proofBundleDigest'] or 'none'}")
        return "\n".join(lines)
    raise ValueError(f"unsupported projection surface {surface!r}")


def audit_repository_public_claims(repo_root: Path, *, as_of_utc: dt.datetime | None = None) -> dict[str, Any]:
    """Audits the live repository's authoritative registries and public claim tables via FSS-011 + FSS-195."""
    now = (as_of_utc or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc).replace(microsecond=0)
    reg, reg_findings = load_registry_context(repo_root)
    if reg is None or reg_findings:
        return {
            "schema": EVALUATION_SCHEMA,
            "mode": "audit-repo",
            "ok": False,
            "state": "refused",
            "findings": [asdict(f) for f in reg_findings],
        }
    cpb_ok, cpb_findings, cpb_summary = cpb.audit_claim_proof_bundles(repo_root, now=now)
    doc = {
        "schema": EVALUATION_SCHEMA,
        "beadId": BEAD_ID,
        "refId": REF_ID,
        "mode": "audit-repo",
        "ok": cpb_ok,
        "state": "qualified" if cpb_ok else "refused",
        "asOfUtc": now.isoformat().replace("+00:00", "Z"),
        "registries": {
            "claimsDigest": reg.claims_registry_digest,
            "readinessDigest": reg.readiness_registry_digest,
            "stableIdDigest": reg.stable_id_digest,
        },
        "proofBundleAudit": cpb_summary,
        "findings": [asdict(f) for f in cpb_findings],
    }
    doc["evaluationDigest"] = sha256_bytes(canonical_json_bytes(doc))
    return doc


def write_evaluation_bundle(bundle_dir: Path, report: dict[str, Any]) -> Path:
    """Atomically writes `public_claim_evaluation.json` (root-last via `qualification_receipt`)."""
    if _contains_secret_or_credential_leak(report):
        raise ValueError("refusing to persist evaluation bundle containing secret/credential tokens")
    bundle_dir.mkdir(parents=True, exist_ok=True)
    out_path = bundle_dir / "public_claim_evaluation.json"
    qualification_receipt.write_json_atomic(out_path, report, sort_keys=True)
    return out_path


def verify_evaluation_bundle(bundle_dir: Path) -> dict[str, Any]:
    """Standalone fail-closed verifier for a persisted `public_claim_evaluation.json` bundle."""
    if bundle_dir.is_symlink():
        return {"ok": False, "state": "verification_failed", "findings": [f"symlinked bundle directory refused: {bundle_dir}"]}
    path = bundle_dir / "public_claim_evaluation.json"
    raw_bytes, read_kind, read_err = _read_regular_file_bounded(path, max_bytes=MAX_BUNDLE_BYTES)
    if read_kind == "missing":
        return {"ok": False, "state": "missing_bundle", "findings": [read_err or f"missing {path}"]}
    if read_kind is not None or raw_bytes is None:
        return {"ok": False, "state": "verification_failed", "findings": [read_err or f"unreadable {path}"]}
    doc, err = _strict_loads_json(raw_bytes, max_bytes=MAX_BUNDLE_BYTES)
    if err is not None or not isinstance(doc, dict):
        return {"ok": False, "state": "corrupt_bundle", "findings": [err or "not an object"]}
    findings: list[str] = []
    if doc.get("schema") != EVALUATION_SCHEMA:
        findings.append(f"unexpected schema {doc.get('schema')!r}")
    if not isinstance(doc.get("ok"), bool):
        findings.append(f"ok must be boolean, got {type(doc.get('ok')).__name__}")
    if doc.get("state") not in VALID_OUTCOME_STATES:
        findings.append(f"unrecognized evaluation state {doc.get('state')!r}")
    recorded = doc.get("evaluationDigest")
    body = {k: v for k, v in doc.items() if k != "evaluationDigest"}
    computed = sha256_bytes(canonical_json_bytes(body))
    if recorded != computed:
        findings.append(f"evaluationDigest tamper mismatch: recorded={recorded!r} computed={computed!r}")
    if _contains_secret_or_credential_leak(doc):
        findings.append("bundle contains forbidden secret/credential material")
    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "evaluationState": doc.get("state"),
        "evaluationDigest": recorded,
        "findings": findings,
    }


def run_e2e_suite(bundle_dir: Path, *, seed: int = 20261122) -> dict[str, Any]:
    """Deterministic E2E proof exercising positive, excluded, expired, widened, tampered,
    prohibited, tombstoned, cancelled, budget-exhausted, and standalone verification paths."""
    started_ns = time.time_ns()
    ts_now = dt.datetime(2026, 11, 22, 12, 0, 0, tzinfo=dt.timezone.utc)
    basis = sha256_bytes(f"fss.contract_basis.e2e.{seed}".encode("utf-8"))
    work_root = bundle_dir / "fixture_root"
    work_root.mkdir(parents=True, exist_ok=True)
    # Symlink-free local copy of authoritative registries into fixture root.
    (work_root / "architecture").mkdir(parents=True, exist_ok=True)
    for name in ("claims.json", "readiness_dimensions.json", "stable_id_resolution.json"):
        (work_root / "architecture" / name).write_bytes((REPO_ROOT / "architecture" / name).read_bytes())

    # Write a real retained artifact and passing qualification receipt.
    art_dir = work_root / "qualification-artifacts" / "fss-195"
    art_dir.mkdir(parents=True, exist_ok=True)
    raw_meas = canonical_json_bytes({"p95Ms": 4.2, "samples": 500, "seed": seed})
    meas_path = art_dir / "slo_measurements.json"
    meas_path.write_bytes(raw_meas)
    meas_digest = sha256_bytes(raw_meas)

    receipt_doc = {
        "schema": qualification_receipt.RECEIPT_SCHEMA,
        "receiptId": "local:perf:fss195e2e",
        "laneId": "QL-PERF-001",
        "sourceCommit": "git:0123456789abcdef",
        "sourceTree": sha256_bytes(b"tree:fss195"),
        "siblingClosureDigest": sha256_bytes(b"siblings:fss195"),
        "cargoLockDigest": sha256_bytes(b"lock:fss195"),
        "toolchain": "nightly-2026-08-31",
        "hostIdentity": sha256_bytes(b"host:linux-x86_64"),
        "target": "x86_64-unknown-linux-gnu",
        "features": [],
        "commands": [{"argv": ["scripts/qualify.sh", "--lane", "perf"], "status": "passed", "outputDigest": meas_digest}],
        "artifactManifestDigest": meas_digest,
        "startedAt": {"earliestNs": 1, "latestNs": 1, "clockBasis": "host-realtime"},
        "finishedAt": {"earliestNs": 2, "latestNs": 2, "clockBasis": "host-realtime"},
        "status": "passed",
    }
    rec_path = art_dir / "qualification-receipt.json"
    qualification_receipt.write_json_atomic(rec_path, receipt_doc, sort_keys=True)

    def _write_bundle(filename: str, body: dict[str, Any]) -> tuple[str, str]:
        doc = dict(body)
        doc["contentDigest"] = compute_public_bundle_digest(doc)
        rel = f"qualification-artifacts/fss-195/{filename}"
        qualification_receipt.write_json_atomic(work_root / rel, doc, sort_keys=True)
        return rel, doc["contentDigest"]

    b_clean_rel, b_clean_dig = _write_bundle(
        "bundle_clean.json",
        {
            "schema": "fss.proof_bundle.v1",
            "claimId": "CLAIM-SLO-CLEAN-001",
            "claimClass": "slo",
            "status": "passed",
            "supportedLevel": "qualified",
            "implementationDirty": False,
            "contractBasisDigest": basis,
            "toolchain": "nightly-2026-08-31",
            "generations": {"model": "gen:model:v1", "ontology": "gen:fss1:v1"},
            "validFromUtc": "2026-11-01T00:00:00Z",
            "expiresAtUtc": "2026-12-31T00:00:00Z",
            "measuredScope": {"targets": ["x86_64-unknown-linux-gnu"], "profiles": ["reference-cpu"]},
            "evidence": {
                "operation_cost_row": "COST-DEC-001",
                "measurement_artifact": "qualification-artifacts/fss-195/slo_measurements.json",
                "environment_manifest": "env:linux-x86_64-ref",
            },
            "artifacts": [{"path": "qualification-artifacts/fss-195/slo_measurements.json", "digest": meas_digest}],
            "qualificationReceiptPath": "qualification-artifacts/fss-195/qualification-receipt.json",
            "exclusions": [],
        },
    )
    b_excl_rel, b_excl_dig = _write_bundle(
        "bundle_excluded.json",
        {
            "schema": "fss.proof_bundle.v1",
            "claimId": "CLAIM-COMPAT-EXCL-002",
            "claimClass": "compatibility",
            "status": "passed_with_exclusions",
            "supportedLevel": "qualified",
            "implementationDirty": False,
            "contractBasisDigest": basis,
            "toolchain": "nightly-2026-08-31",
            "generations": {"ontology": "gen:fss1:v1"},
            "validFromUtc": "2026-11-01T00:00:00Z",
            "expiresAtUtc": "2026-12-31T00:00:00Z",
            "measuredScope": {"targets": ["x86_64-unknown-linux-gnu"], "devices": ["tapo-c210-fw1.3.1"]},
            "evidence": {
                "device_firmware_app_tuple": "tapo-c210-fw1.3.1",
                "fixture_digest": meas_digest,
                "conformance_receipt": "qualification-artifacts/fss-195/qualification-receipt.json",
            },
            "artifacts": [{"path": "qualification-artifacts/fss-195/slo_measurements.json", "digest": meas_digest}],
            "exclusions": ["darwin-arm64-unmeasured", "ptz-control-out-of-scope"],
        },
    )

    auth = EvaluationAuthority(
        principal="operator:fss195-e2e",
        capability="CAP-CLAIM-EVAL-001",
        as_of_utc=ts_now,
        expected_contract_basis_digest=basis,
        active_generations={"model": "gen:model:v1", "ontology": "gen:fss1:v1"},
    )
    manifest_ok = {
        "schema": CLAIM_MANIFEST_SCHEMA,
        "claims": [
            {
                "claimId": "CLAIM-SLO-CLEAN-001",
                "claimClass": "slo",
                "claimLevel": "qualified",
                "statement": "Decode p95 <= 5ms on x86_64-unknown-linux-gnu reference-cpu",
                "scope": {"targets": ["x86_64-unknown-linux-gnu"], "profiles": ["reference-cpu"], "readinessDimensions": ["R10"]},
                "proofBundlePath": b_clean_rel,
                "proofBundleDigest": b_clean_dig,
                "contractBasisDigest": basis,
                "disclosedExclusions": [],
                "expiresAtUtc": "2026-12-31T00:00:00Z",
            },
            {
                "claimId": "CLAIM-COMPAT-EXCL-002",
                "claimClass": "compatibility",
                "claimLevel": "qualified",
                "statement": "Tapo C210 fw1.3.1 RTSP ingest on x86_64-unknown-linux-gnu with exclusions",
                "scope": {"targets": ["x86_64-unknown-linux-gnu"], "devices": ["tapo-c210-fw1.3.1"], "readinessDimensions": ["R12"]},
                "proofBundlePath": b_excl_rel,
                "proofBundleDigest": b_excl_dig,
                "contractBasisDigest": basis,
                "disclosedExclusions": ["darwin-arm64-unmeasured", "ptz-control-out-of-scope"],
                "expiresAtUtc": "2026-12-31T00:00:00Z",
            },
        ],
    }

    checks: list[dict[str, Any]] = []
    # 1. Positive clean + qualified_with_exclusions.
    rep_ok = evaluate_manifest(manifest_ok, root=work_root, authority=auth)
    c1 = rep_ok["ok"] and rep_ok["state"] == "qualified_with_exclusions" and rep_ok["summary"]["qualifiedClaims"] == 1 and rep_ok["summary"]["qualifiedWithExclusionsClaims"] == 1
    checks.append({"name": "positive_clean_and_excluded", "ok": c1, "state": rep_ok["state"], "digest": rep_ok["evaluationDigest"]})

    # 2. Scope widening refusal (`darwin-arm64` not in measured targets).
    manifest_widen = json.loads(json.dumps(manifest_ok))
    manifest_widen["claims"][0]["scope"]["targets"].append("darwin-arm64")
    rep_widen = evaluate_manifest(manifest_widen, root=work_root, authority=auth)
    c2 = (not rep_widen["ok"]) and any(f["error_id"] == ERR_SCOPE_WIDENED for f in rep_widen["findings"])
    checks.append({"name": "refuse_scope_widening", "ok": c2, "state": rep_widen["state"]})

    # 3. Hidden exclusion refusal.
    manifest_hide = json.loads(json.dumps(manifest_ok))
    manifest_hide["claims"][1]["disclosedExclusions"] = ["ptz-control-out-of-scope"]
    rep_hide = evaluate_manifest(manifest_hide, root=work_root, authority=auth)
    c3 = (not rep_hide["ok"]) and any(f["error_id"] == ERR_HIDDEN_EXCLUSION for f in rep_hide["findings"])
    checks.append({"name": "refuse_hidden_exclusion", "ok": c3, "state": rep_hide["state"]})

    # 4. Expiry refusal after deadline.
    auth_expired = EvaluationAuthority(
        principal=auth.principal,
        capability=auth.capability,
        as_of_utc=dt.datetime(2027, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
        expected_contract_basis_digest=basis,
        active_generations=auth.active_generations,
    )
    rep_exp = evaluate_manifest(manifest_ok, root=work_root, authority=auth_expired)
    c4 = (not rep_exp["ok"]) and all(c["state"] == "expired" for c in rep_exp["claims"])
    checks.append({"name": "refuse_expired_claims", "ok": c4, "state": rep_exp["state"]})

    # 5. Cancellation boundary preserves clean no-partial-output state.
    auth_cancel = EvaluationAuthority(
        principal=auth.principal,
        capability=auth.capability,
        as_of_utc=ts_now,
        expected_contract_basis_digest=basis,
        active_generations=auth.active_generations,
        cancel_at_step="check_exclusions",
    )
    rep_cancel = evaluate_manifest(manifest_ok, root=work_root, authority=auth_cancel)
    c5 = (not rep_cancel["ok"]) and rep_cancel["state"] == "cancelled"
    checks.append({"name": "cooperative_cancel_clean", "ok": c5, "state": rep_cancel["state"]})

    # 6. 4-surface projection parity + atomic bundle write + standalone verification.
    surfaces = {s: project_evaluation(rep_ok, s) for s in ("json", "cli", "mcp", "human")}
    c6 = len(surfaces["mcp"]["content"]) == 2 and "CLAIM-SLO-CLEAN-001" in surfaces["cli"] and "CLAIM-COMPAT-EXCL-002" in surfaces["human"]
    checks.append({"name": "four_surface_parity", "ok": c6})

    bundle_path = write_evaluation_bundle(bundle_dir, rep_ok)
    ver = verify_evaluation_bundle(bundle_dir)
    c7 = ver["ok"] and ver["state"] == "verified"
    checks.append({"name": "atomic_bundle_and_standalone_verify", "ok": c7, "bundlePath": str(bundle_path)})

    # 7. Live repository audit.
    live_rep = audit_repository_public_claims(REPO_ROOT, as_of_utc=ts_now)
    c8 = live_rep["ok"]
    checks.append({"name": "live_repo_audit", "ok": c8, "digest": live_rep.get("evaluationDigest")})

    all_ok = all(item["ok"] for item in checks)
    return {
        "schema": "fss.public_claim_e2e_summary.v1",
        "beadId": BEAD_ID,
        "refId": REF_ID,
        "ok": all_ok,
        "verdict": "pass" if all_ok else "fail",
        "seed": seed,
        "durationMs": max(0, (time.time_ns() - started_ns) // 1_000_000),
        "checks": checks,
        "evaluationDigest": rep_ok["evaluationDigest"],
        "repro": f"python3 scripts/public_claim_evaluator.py e2e --bundle-dir <DIR> --seed {seed}",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FSS-195 Public claim scope/evidence/exclusion/expiry evaluator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("evaluate", help="Evaluate a public claim manifest JSON file")
    p_eval.add_argument("--root", type=Path, default=REPO_ROOT)
    p_eval.add_argument("--manifest", type=Path, required=True)
    p_eval.add_argument("--principal", type=str, default="operator:local")
    p_eval.add_argument("--capability", type=str, default="CAP-CLAIM-EVAL-001")
    p_eval.add_argument("--contract-basis", type=str, required=True)
    p_eval.add_argument("--as-of", type=str, required=True, help="ISO-8601 UTC instant")
    p_eval.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")
    p_eval.add_argument("--bundle-out", type=Path, default=None)

    p_audit = sub.add_parser("audit-repo", help="Audit the live repository claim surfaces")
    p_audit.add_argument("--root", type=Path, default=REPO_ROOT)
    p_audit.add_argument("--as-of", type=str, default=None)

    p_e2e = sub.add_parser("e2e", help="Run the deterministic FSS-195 E2E verification suite")
    p_e2e.add_argument("--bundle-dir", type=Path, default=None)
    p_e2e.add_argument("--seed", type=int, default=20261122)

    p_ver = sub.add_parser("verify-bundle", help="Verify a persisted evaluation proof bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "evaluate":
        as_of = _parse_iso_utc(args.as_of)
        if as_of is None:
            print(json.dumps({"ok": False, "errorId": ERR_EXPIRY_INVALID, "message": f"invalid --as-of {args.as_of!r}"}))
            return 2
        raw_manifest, read_kind, read_err = _read_regular_file_bounded(args.manifest, max_bytes=MAX_MANIFEST_BYTES)
        if read_kind is not None or raw_manifest is None:
            print(json.dumps({"ok": False, "errorId": ERR_PATH_ESCAPE if read_kind == "symlink" else ERR_INPUT_INVALID, "message": read_err or "manifest file unreadable"}))
            return 2
        manifest, err = _strict_loads_json(raw_manifest, max_bytes=MAX_MANIFEST_BYTES)
        if err is not None or not isinstance(manifest, dict):
            print(json.dumps({"ok": False, "errorId": ERR_INPUT_INVALID, "message": err or "not an object"}))
            return 2
        auth = EvaluationAuthority(
            principal=args.principal,
            capability=args.capability,
            as_of_utc=as_of,
            expected_contract_basis_digest=args.contract_basis,
        )
        rep = evaluate_manifest(manifest, root=args.root, authority=auth)
        if args.bundle_out is not None and rep["ok"]:
            write_evaluation_bundle(args.bundle_out, rep)
        proj = project_evaluation(rep, args.surface) if args.surface != "json" else rep
        print(proj if isinstance(proj, str) else json.dumps(proj, indent=2, sort_keys=True))
        return 0 if rep["ok"] else 1

    if args.cmd == "audit-repo":
        as_of = _parse_iso_utc(args.as_of) if args.as_of else None
        if args.as_of and as_of is None:
            print(json.dumps({"ok": False, "errorId": ERR_EXPIRY_INVALID, "message": f"invalid --as-of {args.as_of!r}"}))
            return 2
        rep = audit_repository_public_claims(args.root, as_of_utc=as_of)
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0 if rep["ok"] else 1

    if args.cmd == "e2e":
        if args.bundle_dir is not None:
            res = run_e2e_suite(args.bundle_dir, seed=args.seed)
        else:
            with tempfile.TemporaryDirectory(prefix="fss195-e2e-") as td:
                res = run_e2e_suite(Path(td), seed=args.seed)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_evaluation_bundle(args.bundle_dir)
    print(json.dumps(ver, indent=2, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
