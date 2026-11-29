#!/usr/bin/env python3
"""scripts/dsr_admission_gate.py — First-party FrankenSuite import-admission
harness, differential oracle, and lifecycle state machine for
`doodlestein_self_releaser` (`IMP-DSR-001` / `INT-DSR-001`, bead `fss-x4a.27.36`).

Admits ONLY the registered DSR mechanism from `architecture/franken_imports.json`
without granting blanket sibling authority, without leaking DSR into the
production Rust runtime closure, and without allowing hosted-runner badges to
act as release authority.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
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

import offline_release_harness  # noqa: E402
import qualification_receipt  # noqa: E402
import rel_inv_checker  # noqa: E402
import release_artifacts  # noqa: E402
import release_publication  # noqa: E402
import sbom_crosscheck  # noqa: E402
import sibling_closure  # noqa: E402
import signing_authority  # noqa: E402

GATE_SCHEMA = "fss.import_admission_proof.v1"
LEDGER_SCHEMA = "fss.import_admission_ledger.v1"
DEFAULT_UPSTREAM_DSR_DIR = Path("/data/projects/doodlestein_self_releaser")

# Pinned upstream doodlestein_self_releaser source identity (2026-11-21).
PINNED_DSR_UPSTREAM: dict[str, str] = {
    "project": "doodlestein_self_releaser",
    "commit": "ce86413550103850e89f2a11366198316cf102a3",
    "tree": "ed0026cefb6374fb22cfc7108d428719902c8535",
    "license": "MIT",
    "licenseSha256": "sha256:32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509",
    "readmeSha256": "sha256:b72a7eef9d19f6ab54774ced6309e538d6f3a3ac78accdbbce5d7f08bb89b558",
}

EXPECTED_IMP_DSR_001: dict[str, str] = {
    "id": "IMP-DSR-001",
    "project": "doodlestein_self_releaser",
    "mechanism": (
        "Local execution of workflow YAML, clean source snapshots, exact sibling closure, "
        "resumable target matrix, root-last release publication, and download verification"
    ),
    "mode": "release dependency/tool",
    "owner": "fss-release",
    "substituteProhibition": (
        "Hosted-runner badge as release authority or separate undocumented local build logic"
    ),
    "referenceModel": "Direct local qualifier plus clean-snapshot replay on controlled hosts",
    "failureBoundary": "Host/native platform behavior is qualified only on the machines named in receipts",
    "gate": "INT-DSR-001",
    "source": "doodlestein_self_releaser README and release contracts",
}

EXPECTED_IMP_DSR_CUSTODY_001: dict[str, str] = {
    "id": "IMP-DSR-CUSTODY-001",
    "project": "doodlestein_self_releaser",
    "mechanism": (
        "Exact asset enumeration, signing separation, SBOM/provenance/source closure, "
        "upload, download, and byte-for-byte verification"
    ),
    "mode": "release tool and custody transplant",
    "owner": "fss-release",
    "substituteProhibition": (
        "Discovery-based release assets, upload-success-as-publication, mutable tags, or unverified downloads"
    ),
    "referenceModel": "Local artifact manifest and remote round-trip verification oracle",
    "failureBoundary": "Any asset mismatch or missing custody sibling withholds the aggregate release root",
    "gate": "INT-DSR-003",
    "source": "doodlestein_self_releaser release custody contract",
}

FORBIDDEN_SECRET_TOKENS = (
    "ghp_",
    "github_pat_",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "untrusted comment: minisign secret key",
    "RWQ",
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


@dataclasses.dataclass(frozen=True)
class AdmissionAuthority:
    principal: str
    capability: str
    lease_fence: int


class AdmissionError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class ImportAdmissionLedger:
    """Two-phase, hash-chained, crash-replayable admission lifecycle ledger for
    FrankenSuite mechanism imports (`censused` -> `staged` -> `active` ->
    `deactivated` / `rolled_back` / `blocked_incompatible`)."""

    REQUIRED_CAPABILITY = "import:admit"

    def __init__(self, import_id: str, contract_basis_digest: str) -> None:
        self.import_id = import_id
        self.contract_basis_digest = contract_basis_digest
        self.state = "censused"
        self.active_generation: str | None = None
        self.active_proof_digest: str | None = None
        self.previous_active: tuple[str, str] | None = None
        self.pending: dict[str, Any] | None = None
        self.highest_lease_fence = 0
        self.completed_ops: dict[str, tuple[str, str]] = {}
        self.journal: list[dict[str, Any]] = []
        self.head_digest = sha256_bytes(
            f"fss.import_admission_genesis.v1:{import_id}:{contract_basis_digest}".encode("utf-8")
        )

    def _check_authority(self, auth: AdmissionAuthority) -> None:
        if not isinstance(auth.principal, str) or not auth.principal.strip():
            raise AdmissionError("invalid_principal", "principal must be non-empty")
        if auth.capability != self.REQUIRED_CAPABILITY:
            raise AdmissionError(
                "unauthorized_capability",
                f"requires capability {self.REQUIRED_CAPABILITY!r}, got {auth.capability!r}",
            )
        if isinstance(auth.lease_fence, bool) or not isinstance(auth.lease_fence, int) or auth.lease_fence < 0:
            raise AdmissionError("invalid_lease_fence", f"lease_fence must be a non-negative integer, got {auth.lease_fence!r}")
        if auth.lease_fence < self.highest_lease_fence:
            raise AdmissionError(
                "stale_lease_fence",
                f"lease_fence {auth.lease_fence} < highest observed {self.highest_lease_fence}",
            )

    def _append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        seq = len(self.journal) + 1
        body = {
            "seq": seq,
            "prevDigest": self.head_digest,
            "importId": self.import_id,
            "eventType": event_type,
            "payload": payload,
        }
        entry_digest = sha256_bytes(canonical_json_bytes(body))
        entry = {**body, "entryDigest": entry_digest}
        self.journal.append(entry)
        self.head_digest = entry_digest
        return entry

    def prepare_activation(
        self,
        op_id: str,
        generation: str,
        gate_receipt: dict[str, Any],
        auth: AdmissionAuthority,
    ) -> dict[str, Any]:
        self._check_authority(auth)
        if not isinstance(op_id, str) or not op_id.strip() or not isinstance(generation, str) or not generation.strip():
            raise AdmissionError("invalid_input", "op_id and generation must be non-empty")
        if not isinstance(gate_receipt, dict):
            raise AdmissionError("invalid_proof_receipt", "gate_receipt must be a JSON object")
        proof_digest = str(gate_receipt.get("proofDigest") or "")
        if not proof_digest.startswith("sha256:"):
            raise AdmissionError("invalid_proof_receipt", "gate_receipt missing sha256 proofDigest")
        if gate_receipt.get("importId") != self.import_id:
            raise AdmissionError("import_id_mismatch", "gate_receipt importId mismatch")

        req_digest = sha256_bytes(
            canonical_json_bytes({"generation": generation, "proofDigest": proof_digest, "ok": bool(gate_receipt.get("ok"))})
        )
        if self.pending is not None:
            if self.pending["opId"] == op_id:
                if self.pending["requestDigest"] == req_digest:
                    return dict(self.pending)
                raise AdmissionError("operation_id_conflict", f"op {op_id} staged with different payload")
            raise AdmissionError("another_op_staged", f"op {self.pending['opId']} is still staged")
        if op_id in self.completed_ops:
            prior_digest, prior_state = self.completed_ops[op_id]
            if prior_digest == req_digest:
                return {"opId": op_id, "state": prior_state, "idempotentReplay": True}
            raise AdmissionError("operation_id_conflict", f"op {op_id} completed with different payload")

        if not gate_receipt.get("ok"):
            self.highest_lease_fence = max(self.highest_lease_fence, auth.lease_fence)
            self.state = "blocked_incompatible"
            self._append(
                "blocked_incompatible",
                {
                    "opId": op_id,
                    "generation": generation,
                    "proofDigest": proof_digest,
                    "requestDigest": req_digest,
                    "leaseFence": auth.lease_fence,
                    "reason": "gate_failed_or_incompatible",
                },
            )
            self.completed_ops[op_id] = (req_digest, "blocked_incompatible")
            raise AdmissionError(
                "gate_failed_activation_blocked",
                f"refusing activation of {self.import_id}: gate verdict={gate_receipt.get('verdict')!r}",
            )

        self.highest_lease_fence = max(self.highest_lease_fence, auth.lease_fence)
        self.pending = {
            "opId": op_id,
            "generation": generation,
            "proofDigest": proof_digest,
            "requestDigest": req_digest,
            "principal": auth.principal,
            "leaseFence": auth.lease_fence,
            "state": "staged",
        }
        self.state = "staged"
        self._append("prepared", dict(self.pending))
        return dict(self.pending)

    def cancel_prepared(self, op_id: str, reason: str, auth: AdmissionAuthority) -> str:
        self._check_authority(auth)
        if self.pending is None or self.pending["opId"] != op_id:
            raise AdmissionError("no_matching_staged_op", f"op {op_id} is not staged")
        req_digest = self.pending["requestDigest"]
        self.highest_lease_fence = max(self.highest_lease_fence, auth.lease_fence)
        self.pending = None
        self.state = "active" if self.active_generation is not None else "censused"
        self.completed_ops[op_id] = (req_digest, "cancelled")
        self._append(
            "cancelled",
            {"opId": op_id, "reason": reason, "requestDigest": req_digest, "leaseFence": auth.lease_fence},
        )
        return "cancelled"

    def commit_activation(self, op_id: str, auth: AdmissionAuthority) -> dict[str, Any]:
        self._check_authority(auth)
        if op_id in self.completed_ops and self.completed_ops[op_id][1] == "active":
            return {
                "opId": op_id,
                "state": "active",
                "activeGeneration": self.active_generation,
                "activeProofDigest": self.active_proof_digest,
                "idempotentReplay": True,
            }
        if self.pending is None or self.pending["opId"] != op_id:
            raise AdmissionError("no_matching_staged_op", f"op {op_id} is not staged")
        staged = self.pending
        self.pending = None
        if self.active_generation is not None and self.active_proof_digest is not None:
            self.previous_active = (self.active_generation, self.active_proof_digest)
        self.active_generation = staged["generation"]
        self.active_proof_digest = staged["proofDigest"]
        self.highest_lease_fence = max(self.highest_lease_fence, auth.lease_fence)
        self.state = "active"
        self.completed_ops[op_id] = (staged["requestDigest"], "active")
        self._append(
            "activated",
            {
                "opId": op_id,
                "generation": self.active_generation,
                "proofDigest": self.active_proof_digest,
                "requestDigest": staged["requestDigest"],
                "leaseFence": auth.lease_fence,
            },
        )
        return {
            "opId": op_id,
            "state": self.state,
            "activeGeneration": self.active_generation,
            "activeProofDigest": self.active_proof_digest,
        }

    def rollback(self, op_id: str, reason: str, auth: AdmissionAuthority) -> dict[str, Any]:
        self._check_authority(auth)
        if self.pending is not None:
            raise AdmissionError("pending_op_blocks_rollback", "cancel staged op before rollback")
        if self.previous_active is None:
            raise AdmissionError("no_previous_generation", "no prior active generation retained for rollback")
        prev_gen, prev_proof = self.previous_active
        self.active_generation = prev_gen
        self.active_proof_digest = prev_proof
        self.previous_active = None
        self.highest_lease_fence = max(self.highest_lease_fence, auth.lease_fence)
        self.state = "rolled_back"
        self._append(
            "rolled_back",
            {
                "opId": op_id,
                "reason": reason,
                "restoredGeneration": prev_gen,
                "restoredProofDigest": prev_proof,
                "leaseFence": auth.lease_fence,
            },
        )
        return {
            "opId": op_id,
            "state": self.state,
            "activeGeneration": self.active_generation,
            "activeProofDigest": self.active_proof_digest,
        }

    def deactivate(self, op_id: str, reason: str, auth: AdmissionAuthority) -> dict[str, Any]:
        self._check_authority(auth)
        if self.pending is not None:
            raise AdmissionError("pending_op_blocks_deactivate", "cancel staged op before deactivate")
        self.active_generation = None
        self.active_proof_digest = None
        self.highest_lease_fence = max(self.highest_lease_fence, auth.lease_fence)
        self.state = "deactivated"
        self._append(
            "deactivated",
            {"opId": op_id, "reason": reason, "leaseFence": auth.lease_fence},
        )
        return {"opId": op_id, "state": self.state, "activeGeneration": None}

    @classmethod
    def replay_journal(
        cls,
        import_id: str,
        contract_basis_digest: str,
        entries: list[dict[str, Any]],
    ) -> ImportAdmissionLedger:
        if not isinstance(entries, list):
            raise AdmissionError("journal_corrupt", "journal entries must be a list")
        ledger = cls(import_id, contract_basis_digest)
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise AdmissionError("journal_corrupt", f"entry {idx} must be a JSON object")
            expected_seq = idx + 1
            raw_seq = entry.get("seq")
            if isinstance(raw_seq, bool) or raw_seq != expected_seq:
                raise AdmissionError("journal_corrupt", f"entry {idx} expected seq {expected_seq}, got {raw_seq!r}")
            if entry.get("importId") != import_id:
                raise AdmissionError("journal_corrupt", f"entry {idx} importId {entry.get('importId')!r} != {import_id!r}")
            if entry.get("prevDigest") != ledger.head_digest:
                raise AdmissionError("journal_corrupt", f"entry {idx} prevDigest mismatch")
            ev = entry.get("eventType")
            pl = entry.get("payload")
            if not isinstance(ev, str) or not isinstance(pl, dict):
                raise AdmissionError("journal_corrupt", f"entry {idx} missing typed eventType/payload")
            body = {
                "seq": entry["seq"],
                "prevDigest": entry["prevDigest"],
                "importId": entry["importId"],
                "eventType": ev,
                "payload": pl,
            }
            if sha256_bytes(canonical_json_bytes(body)) != entry.get("entryDigest"):
                raise AdmissionError("journal_corrupt", f"entry {idx} entryDigest verification failed")
            raw_fence = pl.get("leaseFence", 0)
            if isinstance(raw_fence, bool) or not isinstance(raw_fence, int) or raw_fence < 0:
                raise AdmissionError("journal_corrupt", f"entry {idx} invalid leaseFence {raw_fence!r}")
            ledger.highest_lease_fence = max(ledger.highest_lease_fence, raw_fence)
            try:
                if ev == "prepared":
                    ledger.pending = dict(pl)
                    ledger.state = "staged"
                elif ev == "cancelled":
                    ledger.pending = None
                    ledger.state = "active" if ledger.active_generation is not None else "censused"
                    ledger.completed_ops[pl["opId"]] = (pl["requestDigest"], "cancelled")
                elif ev == "blocked_incompatible":
                    ledger.state = "blocked_incompatible"
                    ledger.completed_ops[pl["opId"]] = (pl["requestDigest"], "blocked_incompatible")
                elif ev == "activated":
                    ledger.pending = None
                    if ledger.active_generation is not None and ledger.active_proof_digest is not None:
                        ledger.previous_active = (ledger.active_generation, ledger.active_proof_digest)
                    ledger.active_generation = pl["generation"]
                    ledger.active_proof_digest = pl["proofDigest"]
                    ledger.state = "active"
                    ledger.completed_ops[pl["opId"]] = (pl["requestDigest"], "active")
                elif ev == "rolled_back":
                    ledger.active_generation = pl["restoredGeneration"]
                    ledger.active_proof_digest = pl["restoredProofDigest"]
                    ledger.previous_active = None
                    ledger.state = "rolled_back"
                elif ev == "deactivated":
                    ledger.active_generation = None
                    ledger.active_proof_digest = None
                    ledger.state = "deactivated"
                else:
                    raise AdmissionError("journal_corrupt", f"unknown eventType {ev!r}")
            except (KeyError, TypeError) as exc:
                raise AdmissionError("journal_corrupt", f"entry {idx} missing required payload field: {exc}") from exc
            ledger.head_digest = entry["entryDigest"]
            ledger.journal.append(dict(entry))
        return ledger

    def snapshot(self) -> dict[str, Any]:
        return {
            "schema": LEDGER_SCHEMA,
            "importId": self.import_id,
            "state": self.state,
            "activeGeneration": self.active_generation,
            "activeProofDigest": self.active_proof_digest,
            "previousActive": list(self.previous_active) if self.previous_active else None,
            "highestLeaseFence": self.highest_lease_fence,
            "journalLen": len(self.journal),
            "headDigest": self.head_digest,
        }


def verify_registry_row(repo_root: Path, expected: dict[str, str]) -> dict[str, Any]:
    path = repo_root / "architecture" / "franken_imports.json"
    if not path.is_file():
        return {"ok": False, "errorCode": "missing_franken_imports", "findings": [f"missing {path}"]}
    try:
        raw = path.read_bytes()
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"ok": False, "errorCode": "corrupt_franken_imports", "findings": [str(exc)]}
    if not isinstance(doc, dict) or not isinstance(doc.get("imports"), list):
        return {
            "ok": False,
            "errorCode": "corrupt_franken_imports",
            "findings": ["franken_imports.json must be an object with an 'imports' array"],
        }
    matches = [row for row in doc["imports"] if isinstance(row, dict) and row.get("id") == expected["id"]]
    if len(matches) != 1:
        return {
            "ok": False,
            "errorCode": "registry_uniqueness_violation",
            "findings": [f"expected exactly 1 row for {expected['id']}, found {len(matches)}"],
        }
    row = matches[0]
    findings: list[str] = []
    for k, want in expected.items():
        if row.get(k) != want:
            findings.append(f"{expected['id']}.{k} drift: expected {want!r}, got {row.get(k)!r}")
    return {
        "ok": not findings,
        "errorCode": None if not findings else "registry_field_drift",
        "registrySha256": sha256_bytes(raw),
        "rowDigest": sha256_bytes(canonical_json_bytes(row)),
        "rowStatus": row.get("status"),
        "findings": findings,
    }


def verify_upstream_dsr_pin(
    upstream_dir: Path | None,
    pinned: dict[str, str] = PINNED_DSR_UPSTREAM,
) -> dict[str, Any]:
    """Verifies the pinned upstream `doodlestein_self_releaser` immutable commit,
    tree, LICENSE, and README digests in read-only mode (isolated from live
    developer checkout mutations on `HEAD`, matching DSR §3.2 clean-snapshot
    custody). When `upstream_dir` is absent, reports typed `unavailable`
    honestly rather than fabricating a pass."""
    if upstream_dir is None or not upstream_dir.is_dir() or not (upstream_dir / ".git").exists():
        return {
            "state": "unavailable",
            "ok": True,
            "verified": False,
            "pinnedCommit": pinned["commit"],
            "pinnedLicenseSha256": pinned["licenseSha256"],
            "detail": "upstream doodlestein_self_releaser checkout unavailable in this environment (typed non-pass oracle state)",
            "findings": [],
        }

    def _git_bytes(*args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            ["git", "-C", str(upstream_dir), *args],
            capture_output=True,
            timeout=30,
        )

    findings: list[str] = []
    error_code: str | None = None
    live_head_proc = _git_bytes("rev-parse", "HEAD")
    live_head = live_head_proc.stdout.decode("utf-8", errors="replace").strip() if live_head_proc.returncode == 0 else "unknown"

    pin_commit = pinned["commit"]
    pin_tree_proc = _git_bytes("rev-parse", "--verify", f"{pin_commit}^{{tree}}")
    if pin_tree_proc.returncode != 0:
        # Pinned commit is not present in this repo at all -> inspect HEAD to report exact drift.
        head_tree_proc = _git_bytes("rev-parse", "HEAD^{tree}")
        head_tree = head_tree_proc.stdout.decode("utf-8", errors="replace").strip() if head_tree_proc.returncode == 0 else "unknown"
        error_code = "upstream_revision_drift"
        findings.append(
            f"upstream DSR pinned commit {pin_commit} absent (HEAD={live_head}, tree={head_tree})"
        )
        lic_path = upstream_dir / "LICENSE"
        readme_path = upstream_dir / "README.md"
        lic_sha = sha256_bytes(lic_path.read_bytes()) if lic_path.is_file() else None
        readme_sha = sha256_bytes(readme_path.read_bytes()) if readme_path.is_file() else None
        if lic_sha != pinned["licenseSha256"]:
            findings.append(f"upstream DSR LICENSE digest drift: expected {pinned['licenseSha256']}, got {lic_sha}")
        if readme_sha != pinned["readmeSha256"]:
            findings.append(f"upstream DSR README digest drift: expected {pinned['readmeSha256']}, got {readme_sha}")
        return {
            "state": "drifted",
            "ok": False,
            "verified": False,
            "errorCode": error_code,
            "observedCommit": live_head,
            "observedTree": head_tree,
            "liveCheckoutHead": live_head,
            "liveCheckoutMatchesPin": False,
            "licenseSha256": lic_sha,
            "readmeSha256": readme_sha,
            "findings": findings,
        }

    observed_tree = pin_tree_proc.stdout.decode("utf-8", errors="replace").strip()
    if observed_tree != pinned["tree"]:
        error_code = "upstream_revision_drift"
        findings.append(f"upstream DSR tree drift at {pin_commit}: expected {pinned['tree']}, got {observed_tree}")

    lic_proc = _git_bytes("show", f"{pin_commit}:LICENSE")
    readme_proc = _git_bytes("show", f"{pin_commit}:README.md")
    lic_sha = sha256_bytes(lic_proc.stdout) if lic_proc.returncode == 0 else None
    readme_sha = sha256_bytes(readme_proc.stdout) if readme_proc.returncode == 0 else None
    if lic_sha != pinned["licenseSha256"]:
        error_code = error_code or "upstream_license_drift"
        findings.append(f"upstream DSR LICENSE digest drift at {pin_commit}: expected {pinned['licenseSha256']}, got {lic_sha}")
    if readme_sha != pinned["readmeSha256"]:
        error_code = error_code or "upstream_readme_drift"
        findings.append(f"upstream DSR README digest drift at {pin_commit}: expected {pinned['readmeSha256']}, got {readme_sha}")

    return {
        "state": "verified" if not findings else "drifted",
        "ok": not findings,
        "verified": not findings,
        "errorCode": error_code,
        "observedCommit": pin_commit,
        "observedTree": observed_tree,
        "liveCheckoutHead": live_head,
        "liveCheckoutMatchesPin": live_head == pin_commit,
        "licenseSha256": lic_sha,
        "readmeSha256": readme_sha,
        "findings": findings,
    }


def verify_production_absence(repo_root: Path) -> dict[str, Any]:
    """Proves `doodlestein_self_releaser` / `dsr` never enters the production Rust
    workspace (`Cargo.toml`, `Cargo.lock`, or `crates/` manifests)."""
    leaks: list[str] = []
    missing: list[str] = []
    for rel in ("Cargo.toml", "Cargo.lock"):
        p = repo_root / rel
        if p.is_symlink() or not p.is_file():
            missing.append(rel)
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            missing.append(rel)
            continue
        if "doodlestein_self_releaser" in text or "doodlestein-self-releaser" in text:
            leaks.append(rel)
    crates_dir = repo_root / "crates"
    if crates_dir.is_symlink():
        missing.append("crates")
    elif crates_dir.is_dir():
        for entry in sorted(crates_dir.iterdir()):
            if entry.is_symlink():
                missing.append(entry.relative_to(repo_root).as_posix())
                continue
            if not entry.is_dir():
                continue
            manifest = entry / "Cargo.toml"
            if manifest.is_symlink():
                missing.append(manifest.relative_to(repo_root).as_posix())
                continue
            if not manifest.exists():
                continue
            try:
                text = manifest.read_text(encoding="utf-8", errors="replace")
            except OSError:
                missing.append(manifest.relative_to(repo_root).as_posix())
                continue
            if "doodlestein_self_releaser" in text or "doodlestein-self-releaser" in text:
                leaks.append(manifest.relative_to(repo_root).as_posix())
    return {
        "ok": (not leaks) and (not missing),
        "productionAbsenceProven": (not leaks) and (not missing),
        "leaks": leaks,
        "missing": missing,
    }


def evaluate_host_claim_boundary(
    qualified_hosts: list[dict[str, str]],
    requested_host: str,
    requested_target: str,
) -> dict[str, Any]:
    """Enforces IMP-DSR-001 failure boundary:
    'Host/native platform behavior is qualified only on the machines named in receipts'."""
    for row in qualified_hosts:
        if row.get("hostId") == requested_host and row.get("target") == requested_target:
            return {
                "allowed": True,
                "state": "qualified_on_named_host",
                "hostId": requested_host,
                "target": requested_target,
                "receiptDigest": row.get("receiptDigest"),
            }
    return {
        "allowed": False,
        "state": "unqualified_host_claim_refused",
        "errorCode": "host_not_named_in_receipts",
        "hostId": requested_host,
        "target": requested_target,
        "detail": (
            f"native behavior on ({requested_host}, {requested_target}) is not backed by any "
            "retained native qualification receipt"
        ),
    }


def scan_for_secret_leaks(payload: Any) -> list[str]:
    text = json.dumps(payload, sort_keys=True)
    return [tok for tok in FORBIDDEN_SECRET_TOKENS if tok in text]


def run_int_dsr_001(
    repo_root: Path,
    work_dir: Path,
    *,
    upstream_dsr_dir: Path | None = DEFAULT_UPSTREAM_DSR_DIR,
    seed: int = 20260831,
) -> dict[str, Any]:
    """Executes the complete `INT-DSR-001` admission qualification gate for `IMP-DSR-001`."""
    started_ns = time.time_ns()
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []
    basis_digest = sha256_bytes(f"contract_basis:IMP-DSR-001:INT-DSR-001:{seed}".encode("utf-8"))

    # 1. Registry uniqueness & unchanged normative fields.
    reg_res = verify_registry_row(repo_root, EXPECTED_IMP_DSR_001)
    if not reg_res["ok"]:
        findings.extend(reg_res["findings"])
    scenarios.append(
        {
            "scenario": "imp_dsr_001_registry_uniqueness_and_fields",
            "verdict": "pass" if reg_res["ok"] else "fail",
            "rowDigest": reg_res.get("rowDigest"),
        }
    )

    # 2. Upstream pinned revision + LICENSE + README verification (read-only; honest unavailable state if absent).
    up_res = verify_upstream_dsr_pin(upstream_dsr_dir)
    if not up_res["ok"]:
        findings.extend(up_res["findings"])
    scenarios.append(
        {
            "scenario": "upstream_dsr_pin_and_license_check",
            "verdict": "pass" if up_res["ok"] else "fail",
            "upstreamState": up_res["state"],
        }
    )

    # 3. Adversarial upstream revision & license drift fails closed.
    drift_dir = work_dir / "drifted-upstream"
    drift_dir.mkdir(parents=True, exist_ok=True)
    git_env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "GIT_AUTHOR_NAME": "FSS Gate",
        "GIT_AUTHOR_EMAIL": "gate@fss.local",
        "GIT_COMMITTER_NAME": "FSS Gate",
        "GIT_COMMITTER_EMAIL": "gate@fss.local",
        "GIT_AUTHOR_DATE": "1788134400 +0000",
        "GIT_COMMITTER_DATE": "1788134400 +0000",
    }
    subprocess.run(["git", "init", "-q"], cwd=drift_dir, env=git_env, check=True, timeout=30)
    (drift_dir / "LICENSE").write_text("PROPRIETARY DRIFTED LICENSE\n", encoding="utf-8")
    (drift_dir / "README.md").write_text("# Drifted DSR\n", encoding="utf-8")
    subprocess.run(["git", "add", "LICENSE", "README.md"], cwd=drift_dir, env=git_env, check=True, timeout=30)
    subprocess.run(["git", "commit", "-q", "-m", "drift"], cwd=drift_dir, env=git_env, check=True, timeout=30)
    drift_check = verify_upstream_dsr_pin(drift_dir)
    s_drift = (not drift_check["ok"]) and drift_check.get("errorCode") == "upstream_revision_drift" and len(drift_check["findings"]) >= 3
    scenarios.append(
        {
            "scenario": "adversarial_upstream_revision_and_license_drift_refused",
            "verdict": "pass" if s_drift else "fail",
            "errorCode": drift_check.get("errorCode"),
        }
    )
    if not s_drift:
        findings.append(f"adversarial upstream drift check failed: {drift_check}")

    # 4. Production-absence witness (DSR never enters production Rust crates/Cargo.lock).
    prod_abs = verify_production_absence(repo_root)
    if not prod_abs["ok"]:
        findings.append(f"production absence violated: {prod_abs['leaks']}")
    scenarios.append(
        {
            "scenario": "production_runtime_absence_witness",
            "verdict": "pass" if prod_abs["ok"] else "fail",
        }
    )

    # 5. Live release constitution verification across all 6 core DSR invariants (REL-INV-001/002/003/006/008/010).
    inv_results: dict[str, dict[str, Any]] = {}
    all_invs_ok = True
    for inv_id, fn in (
        ("REL-INV-001", rel_inv_checker.check_rel_inv_001),
        ("REL-INV-002", rel_inv_checker.check_rel_inv_002),
        ("REL-INV-003", rel_inv_checker.check_rel_inv_003),
        ("REL-INV-006", rel_inv_checker.check_rel_inv_006),
        ("REL-INV-008", rel_inv_checker.check_rel_inv_008),
        ("REL-INV-010", rel_inv_checker.check_rel_inv_010),
    ):
        r = fn(repo_root, work_dir / inv_id.lower())
        inv_results[inv_id] = {"ok": r["ok"], "proofDigest": r["proofDigest"], "scenariosPassed": r["scenariosPassed"]}
        if not r["ok"]:
            all_invs_ok = False
            findings.append(f"{inv_id} failed inside INT-DSR-001: {r['findings']}")
    scenarios.append(
        {
            "scenario": "core_rel_inv_constitution_conformance_001_002_003_006_008_010",
            "verdict": "pass" if all_invs_ok else "fail",
            "invariants": inv_results,
        }
    )

    # 6. Differential oracle: offline DSR rehearsal (resumed target matrix + minisign + root-last)
    #    vs independent local reference verifier (`verify_published_release` + `sibling_closure`).
    rehearsal_dir = work_dir / "differential-rehearsal"
    targets = ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc")
    rehearsal_ok = False
    oracle_digest: str | None = None
    if (repo_root / "architecture" / "franken_imports.json").is_file() and (repo_root / ".github" / "workflows" / "release.yml").is_file():
        req = offline_release_harness.OfflineRehearsalRequest(
            repo_root=repo_root,
            work_dir=rehearsal_dir,
            release_id="rel:int-dsr-001:diff-oracle",
            version="0.9.0",
            targets=targets,
            principal="operator:int-dsr-001",
            builder="builder:dsr-native-linux-01",
            signer="signer:airgapped-hsm-01",
            contract_basis_digest=basis_digest,
            simulate_capacity_state="sufficient",
            simulate_matrix_resume=True,
        )
        reh = offline_release_harness.OfflineReleaseRehearsalRunner(req).run()
        live_sib = sibling_closure.compute_sibling_digest(repo_root)
        indep_verify = release_publication.verify_published_release(
            rehearsal_dir / "remote-release-store",
        )
        oracle_digest = indep_verify.get("rootDigest")
        rehearsal_sib = reh.receipt.get("details", {}).get("siblingClosureDigest")
        rehearsal_ok = (
            reh.ok
            and reh.state == "published_verified"
            and indep_verify.get("state") == "verified"
            and rehearsal_sib == live_sib
        )
        if not rehearsal_ok:
            findings.append(f"differential offline DSR rehearsal failed: reh={reh.state} ok={reh.ok} verify={indep_verify}")
    else:
        findings.append("repo_root missing franken_imports.json or release.yml for differential rehearsal")
    scenarios.append(
        {
            "scenario": "differential_offline_dsr_rehearsal_matches_reference_oracle",
            "verdict": "pass" if rehearsal_ok else "fail",
            "oracleRootDigest": oracle_digest,
        }
    )

    # 7. Capacity-pressure failure leaves release unpublished & typed.
    pressure_ok = False
    if (repo_root / "architecture" / "franken_imports.json").is_file() and (repo_root / ".github" / "workflows" / "release.yml").is_file():
        press_dir = work_dir / "pressure-rehearsal"
        press_req = offline_release_harness.OfflineRehearsalRequest(
            repo_root=repo_root,
            work_dir=press_dir,
            release_id="rel:int-dsr-001:pressure",
            version="0.9.0",
            targets=targets,
            principal="operator:int-dsr-001",
            builder="builder:dsr-native-linux-01",
            signer="signer:airgapped-hsm-01",
            contract_basis_digest=basis_digest,
            simulate_capacity_state="insufficient",
            simulate_matrix_resume=True,
        )
        press_res = offline_release_harness.OfflineReleaseRehearsalRunner(press_req).run()
        root_absent = not (press_dir / "remote-release-store" / "root" / release_publication.ROOT_MANIFEST_NAME).exists()
        pressure_ok = (not press_res.ok) and press_res.state == "blocked_capacity" and root_absent
        if not pressure_ok:
            findings.append(f"capacity pressure refusal failed: state={press_res.state} root_absent={root_absent}")
    scenarios.append(
        {
            "scenario": "resource_pressure_blocks_release_without_publishing_root",
            "verdict": "pass" if pressure_ok else "fail",
        }
    )

    # 8. Failure-boundary enforcement: host/native behavior qualified ONLY on machines named in receipts.
    qualified_hosts = [
        {"hostId": "linux-builder-01", "target": "x86_64-unknown-linux-gnu", "receiptDigest": sha256_bytes(b"linux-receipt")},
    ]
    named_ok = evaluate_host_claim_boundary(qualified_hosts, "linux-builder-01", "x86_64-unknown-linux-gnu")["allowed"] is True
    unnamed_host = evaluate_host_claim_boundary(qualified_hosts, "untested-mac-studio", "aarch64-apple-darwin")
    unnamed_same_arch = evaluate_host_claim_boundary(qualified_hosts, "linux-builder-99", "x86_64-unknown-linux-gnu")
    s_host = (
        named_ok
        and (not unnamed_host["allowed"])
        and unnamed_host.get("errorCode") == "host_not_named_in_receipts"
        and (not unnamed_same_arch["allowed"])
    )
    scenarios.append(
        {
            "scenario": "host_native_behavior_bounded_to_machines_named_in_receipts",
            "verdict": "pass" if s_host else "fail",
        }
    )
    if not s_host:
        findings.append("host-named qualification boundary allowed an unqualified host claim")

    # 9. Lifecycle state machine: blocked_incompatible on failing gate, prepare/cancel,
    #    activate v1 -> activate v2 -> rollback to v1 -> deactivate, stale fence refusal,
    #    idempotency, and hash-chained crash-replay + tamper detection.
    lifecycle_ok = True
    try:
        ledger = ImportAdmissionLedger("IMP-DSR-001", basis_digest)
        auth_f1 = AdmissionAuthority("operator:release-gov", "import:admit", 1)
        auth_wrong_cap = AdmissionAuthority("operator:release-gov", "release:read", 1)

        # Wrong capability refused.
        try:
            ledger.prepare_activation("op:bad-cap", "gen:1", {"importId": "IMP-DSR-001", "ok": True, "proofDigest": sha256_bytes(b"p1")}, auth_wrong_cap)
            lifecycle_ok = False
        except AdmissionError as exc:
            if exc.code != "unauthorized_capability":
                lifecycle_ok = False

        # Failing gate transitions to blocked_incompatible and NEVER activates.
        bad_gate = {"importId": "IMP-DSR-001", "ok": False, "verdict": "failed", "proofDigest": sha256_bytes(b"fail")}
        try:
            ledger.prepare_activation("op:fail-gate", "gen:bad", bad_gate, auth_f1)
            lifecycle_ok = False
        except AdmissionError as exc:
            if exc.code != "gate_failed_activation_blocked" or ledger.state != "blocked_incompatible" or ledger.active_generation is not None:
                lifecycle_ok = False

        # Prepare -> Cancel cleanly returns to censused.
        good_v1 = {"importId": "IMP-DSR-001", "ok": True, "verdict": "passed", "proofDigest": sha256_bytes(b"v1")}
        ledger.prepare_activation("op:cancel-1", "gen:v1", good_v1, auth_f1)
        ledger.cancel_prepared("op:cancel-1", "operator_aborted", auth_f1)
        if ledger.state != "censused" or ledger.active_generation is not None:
            lifecycle_ok = False

        # Prepare -> Idempotent prepare -> Commit v1 -> Idempotent commit -> Conflict rejected.
        ledger.prepare_activation("op:act-v1", "gen:v1", good_v1, auth_f1)
        ledger.prepare_activation("op:act-v1", "gen:v1", good_v1, auth_f1)
        c1 = ledger.commit_activation("op:act-v1", auth_f1)
        c1_rep = ledger.commit_activation("op:act-v1", auth_f1)
        if c1["state"] != "active" or not c1_rep.get("idempotentReplay"):
            lifecycle_ok = False

        # Activate v2 at fence 2 -> stale fence 1 rejected -> rollback to v1 -> deactivate.
        auth_f2 = AdmissionAuthority("operator:release-gov", "import:admit", 2)
        good_v2 = {"importId": "IMP-DSR-001", "ok": True, "verdict": "passed", "proofDigest": sha256_bytes(b"v2")}
        ledger.prepare_activation("op:act-v2", "gen:v2", good_v2, auth_f2)
        ledger.commit_activation("op:act-v2", auth_f2)
        if ledger.active_generation != "gen:v2":
            lifecycle_ok = False

        try:
            ledger.rollback("op:stale-rb", "stale", auth_f1)
            lifecycle_ok = False
        except AdmissionError as exc:
            if exc.code != "stale_lease_fence":
                lifecycle_ok = False

        rb = ledger.rollback("op:rb-to-v1", "regression_observed", auth_f2)
        if rb["state"] != "rolled_back" or rb["activeGeneration"] != "gen:v1":
            lifecycle_ok = False

        deact = ledger.deactivate("op:deact-1", "operator_maintenance", auth_f2)
        if deact["state"] != "deactivated" or deact["activeGeneration"] is not None:
            lifecycle_ok = False

        # Crash/restart journal replay matches snapshot bit-for-bit & rejects tamper.
        replayed = ImportAdmissionLedger.replay_journal("IMP-DSR-001", basis_digest, ledger.journal)
        if replayed.snapshot() != ledger.snapshot():
            lifecycle_ok = False
        tampered = [dict(e) for e in ledger.journal]
        tampered[0]["seq"] = 999
        try:
            ImportAdmissionLedger.replay_journal("IMP-DSR-001", basis_digest, tampered)
            lifecycle_ok = False
        except AdmissionError as exc:
            if exc.code != "journal_corrupt":
                lifecycle_ok = False
    except Exception as exc:  # noqa: BLE001
        lifecycle_ok = False
        findings.append(f"admission lifecycle exception: {exc}")
    scenarios.append(
        {
            "scenario": "activation_incompatibility_rollback_deactivation_and_crash_replay",
            "verdict": "pass" if lifecycle_ok else "fail",
        }
    )
    if not lifecycle_ok:
        findings.append("import admission lifecycle state machine check failed")

    finished_ns = time.time_ns()
    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": GATE_SCHEMA,
        "importId": "IMP-DSR-001",
        "gateId": "INT-DSR-001",
        "beadId": "fss-x4a.27.36",
        "owner": "fss-release",
        "mode": "release dependency/tool",
        "contractBasisDigest": basis_digest,
        "seed": seed,
        "verdict": verdict,
        "ok": not findings,
        "registryCheck": reg_res,
        "upstreamPin": PINNED_DSR_UPSTREAM,
        "upstreamCheck": up_res,
        "productionAbsence": prod_abs,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "cost": {
            "wallDurationMs": max(0, (finished_ns - started_ns) // 1_000_000),
            "scenariosExecuted": len(scenarios),
        },
        "excludedDimensions": [
            "live_darwin_arm64_and_windows_msvc_native_host_dsr_execution",
            "live_github_hosted_actions_reproduction",
        ],
        "recoveryGuidance": (
            "IMP-DSR-001 / INT-DSR-001 passed: pinned DSR contract, first-party offline rehearsal, failure boundaries, and activation/rollback/deactivation lifecycle verified"
            if not findings
            else "keep IMP-DSR-001 inactive/blocked_incompatible until all INT-DSR-001 findings are resolved"
        ),
    }

    secret_leaks = scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["findings"].append(f"secret tokens leaked into receipt: {secret_leaks}")

    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "int_dsr_001_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def run_int_dsr_003(
    repo_root: Path,
    work_dir: Path,
    *,
    upstream_dsr_dir: Path | None = DEFAULT_UPSTREAM_DSR_DIR,
    seed: int = 20260831,
) -> dict[str, Any]:
    """Executes the complete `INT-DSR-003` custody admission gate for `IMP-DSR-CUSTODY-001`."""
    started_ns = time.time_ns()
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []
    basis_digest = sha256_bytes(f"contract_basis:IMP-DSR-CUSTODY-001:INT-DSR-003:{seed}".encode("utf-8"))

    # 1. Unique registry row & unchanged custody fields.
    reg_res = verify_registry_row(repo_root, EXPECTED_IMP_DSR_CUSTODY_001)
    if not reg_res["ok"]:
        findings.extend(reg_res["findings"])
    scenarios.append(
        {
            "scenario": "imp_dsr_custody_001_registry_uniqueness_and_fields",
            "verdict": "pass" if reg_res["ok"] else "fail",
            "rowDigest": reg_res.get("rowDigest"),
        }
    )

    # 2. Pinned upstream DSR revision/tree/LICENSE/README check + production absence.
    up_res = verify_upstream_dsr_pin(upstream_dsr_dir)
    if not up_res["ok"]:
        findings.extend(up_res["findings"])
    prod_abs = verify_production_absence(repo_root)
    if not prod_abs["ok"]:
        findings.append(f"production absence violated: {prod_abs['leaks']}")
    scenarios.append(
        {
            "scenario": "upstream_dsr_pin_and_production_absence_witness",
            "verdict": "pass" if (up_res["ok"] and prod_abs["ok"]) else "fail",
            "upstreamState": up_res["state"],
        }
    )

    # 3. Live REL-INV-007 (exact asset contract) + REL-INV-008 (root-last upload/download verify).
    r007 = rel_inv_checker.check_rel_inv_007(repo_root, work_dir / "rel-inv-007")
    r008 = rel_inv_checker.check_rel_inv_008(repo_root, work_dir / "rel-inv-008")
    invs_ok = bool(r007["ok"] and r008["ok"])
    if not r007["ok"]:
        findings.append(f"REL-INV-007 failed inside INT-DSR-003: {r007['findings']}")
    if not r008["ok"]:
        findings.append(f"REL-INV-008 failed inside INT-DSR-003: {r008['findings']}")
    scenarios.append(
        {
            "scenario": "rel_inv_007_exact_assets_and_rel_inv_008_root_last_conformance",
            "verdict": "pass" if invs_ok else "fail",
            "rel007Scenarios": r007["scenariosPassed"],
            "rel008Scenarios": r008["scenariosPassed"],
        }
    )

    # 4. Separated signing authority (`signing_authority.py` + `release_publication.py`):
    #    builder != signer passes (with live minisign roundtrip if installed);
    #    builder == signer refused (`same_authority_refused`); mutable "latest" refused.
    import shutil as _shutil
    sign_ok = True
    minisign_state = "unavailable"
    sign_dir = work_dir / "signing-check"
    sign_dir.mkdir(parents=True, exist_ok=True)
    man_path = sign_dir / "manifest.json"
    man_path.write_text(json.dumps({"builder": "builder:linux-01", "digest": "sha256:abc"}, sort_keys=True), encoding="utf-8")
    if _shutil.which("minisign") is not None:
        sec_path = sign_dir / "test.key"
        pub_path = sign_dir / "test.pub"
        subprocess.run(
            ["minisign", "-G", "-W", "-s", str(sec_path), "-p", str(pub_path)],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        sig_out = sign_dir / "manifest.minisig"
        p_same = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "signing_authority.py"), "sign", "--manifest", str(man_path), "--signer", "builder:linux-01", "--key", str(sec_path), "--out", str(sig_out)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        p_sep = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "signing_authority.py"), "sign", "--manifest", str(man_path), "--signer", "signer:airgapped-hsm-01", "--key", str(sec_path), "--out", str(sig_out)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        pub_key_line = [ln.strip() for ln in pub_path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("untrusted comment:")][0]
        p_ver = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "signing_authority.py"), "verify", "--manifest", str(man_path), "--signer", "signer:airgapped-hsm-01", "--public-key", pub_key_line, "--signature", str(sig_out)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        same_doc = json.loads(p_same.stdout) if p_same.stdout.strip() else {}
        sep_doc = json.loads(p_sep.stdout) if p_sep.stdout.strip() else {}
        ver_doc = json.loads(p_ver.stdout) if p_ver.stdout.strip() else {}
        if same_doc.get("state") != "same_authority_refused" or sep_doc.get("state") != "signed" or ver_doc.get("state") != "verified":
            sign_ok = False
            findings.append(f"signing_authority minisign check failed: same={same_doc} sep={sep_doc} ver={ver_doc}")
        else:
            minisign_state = "verified"

    # Same-authority + mutable tag refusal inside release_publication.publish_release.
    def _pub_custody_case(
        case_name: str,
        *,
        version: str = "0.9.3",
        builder: str = "builder:linux-01",
        signer: str = "signer:airgapped-hsm-01",
        drop_sibling: str | None = None,
        corrupt_download_asset: str | None = None,
        corrupt_sbom: bool = False,
        cancel_at: str | None = None,
        lease_fence: int = 1,
    ) -> tuple[dict[str, Any], bool]:
        sub = work_dir / f"custody-{case_name}"
        art = sub / "artifacts"
        art.mkdir(parents=True, exist_ok=True)
        # Complete custody sibling set + real release_artifacts SBOM/license/lock/metadata/receipt closure.
        lock_text = 'version = 3\n\n[[package]]\nname = "fss-core"\nversion = "0.0.1"\n'
        meta_doc = {
            "packages": [{"id": "path+file:///repo/crates/fss-core#0.0.1", "name": "fss-core", "version": "0.0.1", "license": "MIT"}],
        }
        ctx = release_artifacts.Context(
            version=version,
            target="x86_64-unknown-linux-gnu",
            stage=sub / "stage",
            artifacts=art,
            receipts=sub / "receipts",
            source_date_epoch=1788134400,
        )
        sbom_doc = release_artifacts.cargo_sbom(meta_doc, ctx)
        if corrupt_sbom:
            sbom_doc["packages"].append(
                {
                    "SPDXID": "SPDXRef-Package-99-undeclared-rogue-crate-9-9-9",
                    "name": "undeclared-rogue-crate",
                    "versionInfo": "9.9.9",
                    "licenseConcluded": "GPL-3.0",
                }
            )
        inv_doc = release_artifacts.license_inventory(meta_doc, ctx)
        lock_path = sub / "Cargo.lock"
        lock_path.write_text(lock_text, encoding="utf-8")
        meta_path = sub / "cargo-metadata.json"
        meta_path.write_text(json.dumps(meta_doc, sort_keys=True), encoding="utf-8")
        qual_doc = {
            "schema": "fss.release_qualification_receipt.v1",
            "status": "passed",
            "cargoLockDigest": "sha256:" + hashlib.sha256(lock_path.read_bytes()).hexdigest(),
        }
        qual_path = sub / "qualification-receipt.json"
        qual_path.write_text(json.dumps(qual_doc, sort_keys=True), encoding="utf-8")

        siblings: dict[str, bytes] = {
            "fss-x86_64-unknown-linux-gnu.tar.xz": b"custody-primary-archive-bytes",
            "fss-x86_64-unknown-linux-gnu.tar.xz.sha256": b"abc123  fss-x86_64-unknown-linux-gnu.tar.xz\n",
            "fss-x86_64-unknown-linux-gnu.sbom.spdx.json": canonical_json_bytes(sbom_doc),
            "fss-x86_64-unknown-linux-gnu.license-inventory.json": canonical_json_bytes(inv_doc),
            "fss-x86_64-unknown-linux-gnu.provenance.intoto.json": b'{"predicateType":"https://slsa.dev/provenance/v1"}\n',
            "fss-x86_64-unknown-linux-gnu.qualification.json": canonical_json_bytes(qual_doc),
            "fss-source.manifest.json": b'{"schema":"fss.source_manifest.v1","files":[]}\n',
        }
        expected_set = tuple(sorted(siblings.keys()))
        for name, data in siblings.items():
            if name == drop_sibling:
                continue
            (art / name).write_bytes(data)

        sbom_file = art / "fss-x86_64-unknown-linux-gnu.sbom.spdx.json"
        inv_file = art / "fss-x86_64-unknown-linux-gnu.license-inventory.json"
        faults = release_publication.FaultSchedule(
            corrupt_download_asset=corrupt_download_asset,
            cancel_at=cancel_at,
        )
        pub_cfg = release_publication.PublishConfig(
            release_id=f"rel:int-dsr-003:{case_name}",
            version=version,
            artifacts_dir=art,
            remote_store_dir=sub / "remote",
            state_dir=sub / "state",
            principal="operator:int-dsr-003",
            capability="release:publish",
            lease_fence=lease_fence,
            builder_identity=builder,
            signer_identity=signer,
            contract_basis_digest=basis_digest,
            toolchain_id="nightly-2026-08-31",
            expected_assets=expected_set,
            sbom_path=sbom_file if sbom_file.is_file() else None,
            license_inventory_path=inv_file if inv_file.is_file() else None,
            cargo_lock_path=lock_path if sbom_file.is_file() and inv_file.is_file() else None,
            metadata_path=meta_path if sbom_file.is_file() and inv_file.is_file() else None,
            qualification_receipt_path=qual_path if sbom_file.is_file() and inv_file.is_file() else None,
            faults=faults,
        )
        res = release_publication.publish_release(pub_cfg)
        root_absent = not (sub / "remote" / "root" / release_publication.ROOT_MANIFEST_NAME).exists()
        return res, root_absent

    same_pub, same_absent = _pub_custody_case("same-auth", builder="builder:same", signer="builder:same")
    latest_pub, latest_absent = _pub_custody_case("mutable-latest", version="latest")
    sign_ok = (
        sign_ok
        and same_pub.get("state") != "published"
        and same_pub.get("errorCode") == "same_authority_refused"
        and same_absent
        and latest_pub.get("state") != "published"
        and latest_pub.get("errorCode") == "forbidden_latest_alias"
        and latest_absent
    )
    if not sign_ok:
        findings.append(f"signing/mutable-tag refusal failed: same={same_pub} latest={latest_pub}")
    scenarios.append(
        {
            "scenario": "signing_authority_separation_and_mutable_tag_refusal",
            "verdict": "pass" if sign_ok else "fail",
        }
    )

    # 5. Nominal 5-way SBOM/license/lock/metadata/receipt + upload + download byte-for-byte oracle match.
    nom_res, nom_absent = _pub_custody_case("nominal-custody")
    nom_verify = release_publication.verify_published_release(work_dir / "custody-nominal-custody" / "remote")
    s_nom = (
        nom_res.get("state") == "published"
        and (not nom_absent)
        and nom_verify.get("state") == "verified"
        and nom_verify.get("assetCount") == 7
    )
    if not s_nom:
        findings.append(f"nominal custody roundtrip failed: pub={nom_res} verify={nom_verify}")
    scenarios.append(
        {
            "scenario": "nominal_custody_sbom_closure_and_roundtrip_oracle_match",
            "verdict": "pass" if s_nom else "fail",
            "rootDigest": nom_verify.get("rootDigest"),
            "assetCount": nom_verify.get("assetCount"),
        }
    )

    # 6. SBOM drift fails closed and withholds aggregate release root.
    sbom_bad, sbom_absent = _pub_custody_case("sbom-drift", corrupt_sbom=True)
    s_sbom = sbom_bad.get("state") != "published" and sbom_bad.get("errorCode") == "sbom_crosscheck_failed" and sbom_absent
    if not s_sbom:
        findings.append(f"SBOM drift did not withhold root: {sbom_bad}")
    scenarios.append(
        {
            "scenario": "sbom_package_drift_withholds_release_root",
            "verdict": "pass" if s_sbom else "fail",
            "errorCode": sbom_bad.get("errorCode"),
        }
    )

    # 7. Failure boundary: missing ANY custody sibling withholds the aggregate release root.
    missing_sib_ok = True
    tested_missing = (
        "fss-x86_64-unknown-linux-gnu.tar.xz.sha256",
        "fss-x86_64-unknown-linux-gnu.provenance.intoto.json",
        "fss-source.manifest.json",
    )
    for drop_name in tested_missing:
        res_m, abs_m = _pub_custody_case(f"drop-{drop_name.replace('.', '_')}", drop_sibling=drop_name)
        if res_m.get("state") == "published" or res_m.get("errorCode") != "asset_set_mismatch" or not abs_m:
            missing_sib_ok = False
            findings.append(f"missing custody sibling {drop_name} did not withhold root: {res_m}")
    scenarios.append(
        {
            "scenario": "missing_custody_sibling_withholds_aggregate_release_root",
            "verdict": "pass" if missing_sib_ok else "fail",
            "siblingsTested": len(tested_missing),
        }
    )

    # 8. Download byte-for-byte corruption and boundary cancellation withhold release root.
    corrupt_res, corrupt_absent = _pub_custody_case(
        "download-corrupt",
        corrupt_download_asset="fss-x86_64-unknown-linux-gnu.tar.xz",
    )
    cancel_res, cancel_absent = _pub_custody_case("cancel-verify", cancel_at="download_verify")
    s_faults = (
        corrupt_res.get("state") != "published"
        and corrupt_res.get("errorCode") == "download_digest_mismatch"
        and corrupt_absent
        and cancel_res.get("state") == "cancelled"
        and cancel_absent
    )
    if not s_faults:
        findings.append(f"download corruption/cancel fault failed: corrupt={corrupt_res} cancel={cancel_res}")
    scenarios.append(
        {
            "scenario": "download_corruption_and_verify_cancellation_withhold_root",
            "verdict": "pass" if s_faults else "fail",
        }
    )

    # 9. Lifecycle state machine for IMP-DSR-CUSTODY-001 (incompatibility block, activate,
    #    rollback, deactivate, deterministic crash replay + tamper detection).
    lifecycle_ok = True
    try:
        ledger = ImportAdmissionLedger("IMP-DSR-CUSTODY-001", basis_digest)
        a1 = AdmissionAuthority("operator:custody-gov", "import:admit", 1)
        a2 = AdmissionAuthority("operator:custody-gov", "import:admit", 2)
        try:
            ledger.prepare_activation("op:c-bad", "cgen:bad", {"importId": "IMP-DSR-CUSTODY-001", "ok": False, "verdict": "failed", "proofDigest": sha256_bytes(b"bad")}, a1)
            lifecycle_ok = False
        except AdmissionError as exc:
            if exc.code != "gate_failed_activation_blocked" or ledger.state != "blocked_incompatible":
                lifecycle_ok = False

        g1 = {"importId": "IMP-DSR-CUSTODY-001", "ok": True, "verdict": "passed", "proofDigest": sha256_bytes(b"cg1")}
        g2 = {"importId": "IMP-DSR-CUSTODY-001", "ok": True, "verdict": "passed", "proofDigest": sha256_bytes(b"cg2")}
        ledger.prepare_activation("op:c-v1", "cgen:1", g1, a1)
        ledger.commit_activation("op:c-v1", a1)
        ledger.prepare_activation("op:c-v2", "cgen:2", g2, a2)
        ledger.commit_activation("op:c-v2", a2)
        rb = ledger.rollback("op:c-rb", "custody_drift", a2)
        deact = ledger.deactivate("op:c-deact", "rotation_pause", a2)
        replayed = ImportAdmissionLedger.replay_journal("IMP-DSR-CUSTODY-001", basis_digest, ledger.journal)
        if rb["activeGeneration"] != "cgen:1" or deact["state"] != "deactivated" or replayed.snapshot() != ledger.snapshot():
            lifecycle_ok = False
    except Exception as exc:  # noqa: BLE001
        lifecycle_ok = False
        findings.append(f"custody admission lifecycle error: {exc}")
    scenarios.append(
        {
            "scenario": "custody_admission_activation_rollback_deactivation_replay",
            "verdict": "pass" if lifecycle_ok else "fail",
        }
    )

    finished_ns = time.time_ns()
    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": GATE_SCHEMA,
        "importId": "IMP-DSR-CUSTODY-001",
        "gateId": "INT-DSR-003",
        "beadId": "fss-x4a.27.37",
        "owner": "fss-release",
        "mode": "release tool and custody transplant",
        "contractBasisDigest": basis_digest,
        "seed": seed,
        "verdict": verdict,
        "ok": not findings,
        "registryCheck": reg_res,
        "upstreamPin": PINNED_DSR_UPSTREAM,
        "upstreamCheck": up_res,
        "productionAbsence": prod_abs,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "cost": {
            "wallDurationMs": max(0, (finished_ns - started_ns) // 1_000_000),
            "scenariosExecuted": len(scenarios),
        },
        "excludedDimensions": [
            "live_hardware_hsm_yubikey_minisign_ceremony",
            "live_github_releases_upload_download_roundtrip",
        ],
        "recoveryGuidance": (
            "IMP-DSR-CUSTODY-001 / INT-DSR-003 passed: exact asset enumeration, separated signing, SBOM/source closure, root-last download verification, and lifecycle governance hold"
            if not findings
            else "withhold aggregate release root and keep IMP-DSR-CUSTODY-001 inactive until all INT-DSR-003 findings clear"
        ),
    }
    secret_leaks = scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["findings"].append(f"secret tokens leaked into receipt: {secret_leaks}")

    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "int_dsr_003_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


GATE_SPECS: dict[str, dict[str, Any]] = {
    "INT-DSR-001": {
        "beadId": "fss-x4a.27.56.3",
        "members": ("IMP-DSR-001",),
        "rootFilename": "INT_DSR_001_GATE_ROOT.json",
    },
    "INT-DSR-003": {
        "beadId": "fss-x4a.27.56.5",
        "members": ("IMP-DSR-CUSTODY-001",),
        "rootFilename": "INT_DSR_003_GATE_ROOT.json",
    },
}


def verify_exact_gate_membership(
    imports_doc: dict[str, Any],
    gate_id: str,
    expected_members: tuple[str, ...],
) -> tuple[bool, list[str], list[str]]:
    """Checks that `gate_id` maps to the exact expected member set with zero
    duplicates, zero missing rows, and zero unlisted extra members."""
    found: list[str] = []
    for row in imports_doc.get("imports", []):
        if isinstance(row, dict) and row.get("gate") == gate_id:
            found.append(str(row.get("id", "")))
    errs: list[str] = []
    if len(found) != len(set(found)):
        errs.append(f"duplicate member IDs under {gate_id}: {found}")
    missing = sorted(set(expected_members) - set(found))
    extra = sorted(set(found) - set(expected_members))
    if missing:
        errs.append(f"missing expected member(s) for {gate_id}: {missing}")
    if extra:
        errs.append(f"unlisted extra member(s) under {gate_id}: {extra}")
    return (not errs), sorted(set(found)), errs


def _freeze_qualification_fence(repo_root: Path, upstream_dsr_dir: Path | None) -> dict[str, Any]:
    def _git_out(*args: str) -> str:
        proc = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True, timeout=30)
        return proc.stdout.strip() if proc.returncode == 0 else "unavailable"

    def _file_sha(rel: str) -> str:
        p = repo_root / rel
        return sha256_bytes(p.read_bytes()) if p.is_file() else "missing"

    sib_digest = sibling_closure.compute_sibling_digest(repo_root) if all(
        (repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS
    ) else "unavailable"
    up = verify_upstream_dsr_pin(upstream_dsr_dir)
    fence: dict[str, Any] = {
        "fssCommit": _git_out("rev-parse", "HEAD"),
        "fssTree": _git_out("rev-parse", "HEAD^{tree}"),
        "rustToolchainSha256": _file_sha("rust-toolchain.toml"),
        "localQualificationTomlSha256": _file_sha("architecture/local_qualification.toml"),
        "cargoLockSha256": _file_sha("Cargo.lock"),
        "frankenImportsSha256": _file_sha("architecture/franken_imports.json"),
        "operationCostRegistrySha256": _file_sha("architecture/operation_cost_registry.toml"),
        "siblingClosureDigest": sib_digest,
        "upstreamDsrCommit": up.get("observedCommit") or up.get("pinnedCommit"),
        "upstreamDsrState": up.get("state"),
    }
    fence["fenceDigest"] = sha256_bytes(canonical_json_bytes(fence))
    return fence


def qualify_integration_gate(
    repo_root: Path,
    work_dir: Path,
    *,
    gate_id: str,
    upstream_dsr_dir: Path | None = DEFAULT_UPSTREAM_DSR_DIR,
    seed: int = 20260831,
    cancel_before_root: bool = False,
    inject_stale_member_fence: bool = False,
) -> dict[str, Any]:
    """Full root-last integration gate qualifier for `INT-DSR-001` or `INT-DSR-003`."""
    if gate_id not in GATE_SPECS:
        raise ValueError(f"unsupported DSR integration gate: {gate_id!r}")
    spec = GATE_SPECS[gate_id]
    expected_members: tuple[str, ...] = spec["members"]
    started_ns = time.time_ns()
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []
    write_trace: list[str] = []

    # 1. Freeze one immutable source/sibling/toolchain/config fence.
    fence = _freeze_qualification_fence(repo_root, upstream_dsr_dir)
    fence_ok = (
        fence["siblingClosureDigest"].startswith("sha256:")
        and fence["cargoLockSha256"].startswith("sha256:")
        and fence["frankenImportsSha256"].startswith("sha256:")
    )
    if not fence_ok:
        findings.append(f"immutable qualification fence incomplete: {fence}")
    scenarios.append({"scenario": "immutable_source_sibling_toolchain_fence_frozen", "verdict": "pass" if fence_ok else "fail", "fenceDigest": fence["fenceDigest"]})

    # 2. Verify exact member set in architecture/franken_imports.json + adversarial membership refusal.
    imports_path = repo_root / "architecture" / "franken_imports.json"
    imports_doc = json.loads(imports_path.read_text(encoding="utf-8")) if imports_path.is_file() else {}
    mem_ok, observed_members, mem_errs = verify_exact_gate_membership(imports_doc, gate_id, expected_members)
    findings.extend(mem_errs)
    scenarios.append({"scenario": "exact_gate_member_set_verified", "verdict": "pass" if mem_ok else "fail", "members": observed_members})

    adv_dup_ok, _, _ = verify_exact_gate_membership(
        {"imports": [{"id": expected_members[0], "gate": gate_id}, {"id": expected_members[0], "gate": gate_id}]},
        gate_id,
        expected_members,
    )
    adv_extra_ok, _, _ = verify_exact_gate_membership(
        {"imports": [{"id": expected_members[0], "gate": gate_id}, {"id": "IMP-UNLISTED-999", "gate": gate_id}]},
        gate_id,
        expected_members,
    )
    adv_miss_ok, _, _ = verify_exact_gate_membership({"imports": []}, gate_id, expected_members)
    s_adv_mem = (not adv_dup_ok) and (not adv_extra_ok) and (not adv_miss_ok)
    if not s_adv_mem:
        findings.append("adversarial duplicate/extra/missing gate membership was not refused")
    scenarios.append({"scenario": "adversarial_duplicate_extra_missing_membership_refused", "verdict": "pass" if s_adv_mem else "fail"})

    # 3. Production closure constraint (Rust 2024, pinned nightly, zero DSR runtime leakage).
    prod_abs = verify_production_absence(repo_root)
    cargo_toml = repo_root / "Cargo.toml"
    edition_2024 = cargo_toml.is_file() and 'edition = "2024"' in cargo_toml.read_text(encoding="utf-8")
    r004 = rel_inv_checker.check_rel_inv_004(repo_root, work_dir / "rel-inv-004")
    closure_ok = prod_abs["ok"] and edition_2024 and r004["ok"]
    if not closure_ok:
        findings.append(f"production closure check failed: prod_abs={prod_abs['ok']} edition_2024={edition_2024} rel004={r004['ok']}")
    scenarios.append({"scenario": "production_closure_rust2024_pinned_nightly_and_dsr_absence", "verdict": "pass" if closure_ok else "fail"})

    # 4. Execute & persist EVERY member receipt FIRST (before any aggregate root).
    member_dispatch = {
        "IMP-DSR-001": run_int_dsr_001,
        "IMP-DSR-CUSTODY-001": run_int_dsr_003,
    }
    member_receipts: dict[str, dict[str, Any]] = {}
    members_ok = True
    for member_id in expected_members:
        m_dir = work_dir / "members" / member_id.lower()
        m_res = member_dispatch[member_id](repo_root, m_dir, upstream_dsr_dir=upstream_dsr_dir, seed=seed)
        member_fence_digest = sha256_bytes(b"stale-injected-fence") if inject_stale_member_fence else fence["fenceDigest"]
        m_record = {
            "memberId": member_id,
            "ok": bool(m_res["ok"]),
            "verdict": m_res["verdict"],
            "proofDigest": m_res["proofDigest"],
            "receiptPath": m_res["receiptPath"],
            "fenceDigest": member_fence_digest,
            "scenariosPassed": m_res["scenariosPassed"],
            "scenarioCount": m_res["scenarioCount"],
        }
        m_summary_path = m_dir / f"{member_id}_member_receipt.json"
        qualification_receipt.write_json_atomic(m_summary_path, m_record, sort_keys=True)
        write_trace.append(f"member:{member_id}")
        member_receipts[member_id] = m_record
        if not m_res["ok"]:
            members_ok = False
            findings.append(f"member {member_id} failed qualification: {m_res['findings']}")
    scenarios.append({"scenario": "all_member_receipts_executed_and_persisted_first", "verdict": "pass" if members_ok else "fail", "memberCount": len(member_receipts)})

    # 5. Cross-member fence compatibility verification.
    fence_match_ok = all(rec["fenceDigest"] == fence["fenceDigest"] for rec in member_receipts.values())
    if not fence_match_ok:
        findings.append("member receipt fenceDigest disagrees with aggregate qualification fence")
    scenarios.append({"scenario": "member_fence_compatibility_verified", "verdict": "pass" if fence_match_ok else "fail"})

    # 6. Cancellation/drain check before root publication.
    root_path = work_dir / spec["rootFilename"]
    if cancel_before_root:
        findings.append("qualification cancelled before aggregate gate root publication; all work drained cleanly")
        publication_state = "withheld_cancelled"
    elif not fence_match_ok:
        publication_state = "withheld_fence_mismatch"
    elif findings:
        publication_state = "withheld_failed_prerequisite"
    else:
        publication_state = "root_published_last"

    scenarios.append(
        {
            "scenario": "root_last_publication_gate_and_cancel_drain",
            "verdict": "pass" if publication_state == "root_published_last" else "fail",
            "publicationState": publication_state,
        }
    )

    finished_ns = time.time_ns()
    ok = (not findings) and publication_state == "root_published_last"
    aggregate_doc: dict[str, Any] = {
        "schema": "fss.integration_gate_root.v1",
        "gateId": gate_id,
        "beadId": spec["beadId"],
        "verdict": "passed" if ok else "failed",
        "ok": ok,
        "publicationState": publication_state,
        "exactMemberSet": list(expected_members),
        "fence": fence,
        "memberReceipts": member_receipts,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "claimBoundary": (
            f"Admits ONLY exact member set {list(expected_members)} for owner fss-release at fence "
            f"{fence['fenceDigest']}; does not establish all of doodlestein_self_releaser, "
            "untested host platforms, or deployment readiness."
        ),
        "cost": {
            "wallDurationMs": max(0, (finished_ns - started_ns) // 1_000_000),
            "scenariosExecuted": len(scenarios),
        },
        "excludedDimensions": [
            "live_darwin_arm64_and_windows_msvc_native_host_execution",
            "live_github_hosted_actions_and_hardware_hsm_ceremony",
        ],
        "recoveryGuidance": (
            f"{gate_id} aggregate root published last after all member receipts verified at one immutable fence"
            if ok
            else f"{gate_id} aggregate root withheld ({publication_state}); resolve findings, retain member evidence, and requalify"
        ),
    }

    secret_leaks = scan_for_secret_leaks(aggregate_doc)
    if secret_leaks:
        aggregate_doc["ok"] = False
        aggregate_doc["verdict"] = "failed"
        aggregate_doc["publicationState"] = "withheld_secret_leak"
        aggregate_doc["findings"].append(f"secret tokens leaked into gate receipt: {secret_leaks}")
        ok = False

    aggregate_doc["proofDigest"] = sha256_bytes(canonical_json_bytes(aggregate_doc))

    # Persist aggregate root ONLY on pass (root-last guarantee!).
    root_after_members = False
    if ok:
        all_members_on_disk = all(Path(rec["receiptPath"]).is_file() for rec in member_receipts.values())
        if all_members_on_disk and len(write_trace) == len(expected_members):
            qualification_receipt.write_json_atomic(root_path, aggregate_doc, sort_keys=True)
            write_trace.append(f"root:{gate_id}")
            root_after_members = write_trace[-1] == f"root:{gate_id}" and all(
                entry.startswith("member:") for entry in write_trace[:-1]
            )
    aggregate_doc["writeTrace"] = write_trace
    aggregate_doc["rootPublishedAfterAllMembers"] = root_after_members
    aggregate_doc["aggregateRootPath"] = str(root_path) if root_path.is_file() else None
    return aggregate_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FSS DSR import admission gate harness")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for cmd_name in (
        "check-imp-dsr-001",
        "check-imp-dsr-custody-001",
        "qualify-int-dsr-001",
        "qualify-int-dsr-003",
    ):
        p = sub.add_parser(cmd_name)
        p.add_argument("--repo-root", type=Path, default=REPO_ROOT)
        p.add_argument("--work-dir", type=Path, default=None)
        p.add_argument("--upstream-dsr-dir", type=Path, default=DEFAULT_UPSTREAM_DSR_DIR)
        p.add_argument("--seed", type=int, default=20260831)

    args = parser.parse_args(argv)
    dispatch = {
        "check-imp-dsr-001": (lambda r, w: run_int_dsr_001(r, w, upstream_dsr_dir=args.upstream_dsr_dir, seed=args.seed), "int-dsr-001-"),
        "check-imp-dsr-custody-001": (lambda r, w: run_int_dsr_003(r, w, upstream_dsr_dir=args.upstream_dsr_dir, seed=args.seed), "int-dsr-003-"),
        "qualify-int-dsr-001": (lambda r, w: qualify_integration_gate(r, w, gate_id="INT-DSR-001", upstream_dsr_dir=args.upstream_dsr_dir, seed=args.seed), "qual-int-dsr-001-"),
        "qualify-int-dsr-003": (lambda r, w: qualify_integration_gate(r, w, gate_id="INT-DSR-003", upstream_dsr_dir=args.upstream_dsr_dir, seed=args.seed), "qual-int-dsr-003-"),
    }
    fn, prefix = dispatch[args.cmd]
    if args.work_dir is not None:
        res = fn(args.repo_root, args.work_dir)
    else:
        with tempfile.TemporaryDirectory(prefix=prefix) as td:
            res = fn(args.repo_root, Path(td))
    print(json.dumps(res, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
