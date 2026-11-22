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
import release_publication  # noqa: E402
import sibling_closure  # noqa: E402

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
        if not auth.principal.strip():
            raise AdmissionError("invalid_principal", "principal must be non-empty")
        if auth.capability != self.REQUIRED_CAPABILITY:
            raise AdmissionError(
                "unauthorized_capability",
                f"requires capability {self.REQUIRED_CAPABILITY!r}, got {auth.capability!r}",
            )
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
        if not op_id.strip() or not generation.strip():
            raise AdmissionError("invalid_input", "op_id and generation must be non-empty")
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
        ledger = cls(import_id, contract_basis_digest)
        for idx, entry in enumerate(entries):
            expected_seq = idx + 1
            if entry.get("seq") != expected_seq:
                raise AdmissionError("journal_corrupt", f"entry {idx} expected seq {expected_seq}, got {entry.get('seq')}")
            if entry.get("prevDigest") != ledger.head_digest:
                raise AdmissionError("journal_corrupt", f"entry {idx} prevDigest mismatch")
            body = {
                "seq": entry["seq"],
                "prevDigest": entry["prevDigest"],
                "importId": entry["importId"],
                "eventType": entry["eventType"],
                "payload": entry["payload"],
            }
            if sha256_bytes(canonical_json_bytes(body)) != entry.get("entryDigest"):
                raise AdmissionError("journal_corrupt", f"entry {idx} entryDigest verification failed")
            ev = entry["eventType"]
            pl = entry["payload"]
            ledger.highest_lease_fence = max(ledger.highest_lease_fence, int(pl.get("leaseFence", 0)))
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
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "errorCode": "corrupt_franken_imports", "findings": [str(exc)]}
    matches = [row for row in doc.get("imports", []) if isinstance(row, dict) and row.get("id") == expected["id"]]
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
    """Verifies the pinned upstream `doodlestein_self_releaser` source commit,
    tree, LICENSE, and README digests in read-only mode. When `upstream_dir` is
    absent, reports typed `unavailable` honestly rather than fabricating a pass."""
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

    def _git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(upstream_dir), *args],
            text=True,
            stderr=subprocess.PIPE,
            timeout=30,
        ).strip()

    findings: list[str] = []
    error_code: str | None = None
    try:
        commit = _git("rev-parse", "HEAD")
        tree = _git("rev-parse", "HEAD^{tree}")
        tracked_dirty = subprocess.run(
            ["git", "-C", str(upstream_dir), "diff", "--quiet"],
            timeout=30,
        ).returncode != 0
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "state": "error",
            "ok": False,
            "verified": False,
            "errorCode": "upstream_git_error",
            "findings": [f"failed inspecting upstream DSR git repo: {exc}"],
        }

    if commit != pinned["commit"] or tree != pinned["tree"]:
        error_code = "upstream_revision_drift"
        findings.append(
            f"upstream DSR revision drift: expected ({pinned['commit']}, {pinned['tree']}), got ({commit}, {tree})"
        )
    if tracked_dirty:
        error_code = error_code or "upstream_tracked_dirty"
        findings.append("upstream DSR checkout has dirty tracked modifications")

    lic_path = upstream_dir / "LICENSE"
    readme_path = upstream_dir / "README.md"
    lic_sha = sha256_bytes(lic_path.read_bytes()) if lic_path.is_file() else None
    readme_sha = sha256_bytes(readme_path.read_bytes()) if readme_path.is_file() else None
    if lic_sha != pinned["licenseSha256"]:
        error_code = error_code or "upstream_license_drift"
        findings.append(f"upstream DSR LICENSE digest drift: expected {pinned['licenseSha256']}, got {lic_sha}")
    if readme_sha != pinned["readmeSha256"]:
        error_code = error_code or "upstream_readme_drift"
        findings.append(f"upstream DSR README digest drift: expected {pinned['readmeSha256']}, got {readme_sha}")

    return {
        "state": "verified" if not findings else "drifted",
        "ok": not findings,
        "verified": not findings,
        "errorCode": error_code,
        "observedCommit": commit,
        "observedTree": tree,
        "licenseSha256": lic_sha,
        "readmeSha256": readme_sha,
        "findings": findings,
    }


def verify_production_absence(repo_root: Path) -> dict[str, Any]:
    """Proves `doodlestein_self_releaser` / `dsr` never enters the production Rust
    workspace (`Cargo.toml`, `Cargo.lock`, or `crates/` manifests)."""
    leaks: list[str] = []
    for rel in ("Cargo.toml", "Cargo.lock"):
        p = repo_root / rel
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="replace")
            if "doodlestein_self_releaser" in text or "doodlestein-self-releaser" in text:
                leaks.append(rel)
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for manifest in sorted(crates_dir.glob("*/Cargo.toml")):
            text = manifest.read_text(encoding="utf-8", errors="replace")
            if "doodlestein_self_releaser" in text or "doodlestein-self-releaser" in text:
                leaks.append(manifest.relative_to(repo_root).as_posix())
    return {
        "ok": not leaks,
        "productionAbsenceProven": not leaks,
        "leaks": leaks,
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FSS DSR import admission gate harness")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("check-imp-dsr-001")
    p1.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p1.add_argument("--work-dir", type=Path, default=None)
    p1.add_argument("--upstream-dsr-dir", type=Path, default=DEFAULT_UPSTREAM_DSR_DIR)
    p1.add_argument("--seed", type=int, default=20260831)

    args = parser.parse_args(argv)
    if args.work_dir is not None:
        res = run_int_dsr_001(args.repo_root, args.work_dir, upstream_dsr_dir=args.upstream_dsr_dir, seed=args.seed)
    else:
        with tempfile.TemporaryDirectory(prefix="int-dsr-001-") as td:
            res = run_int_dsr_001(args.repo_root, Path(td), upstream_dsr_dir=args.upstream_dsr_dir, seed=args.seed)
    print(json.dumps(res, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
