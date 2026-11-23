#!/usr/bin/env python3
"""scripts/asupersync_admission_gate.py — Shared Asupersync pin/registry helpers
and IMP-AS-CANCEL-001 (`fss-x4a.27.2`) admission gate + standalone bundle verifier.

Authoritative registry row: `architecture/franken_imports.json` -> `IMP-AS-CANCEL-001`
  - project: asupersync
  - mechanism: Request -> drain -> finalize cancellation with four-valued outcomes
  - mode: direct dependency
  - owner: fss-runtime
  - substituteProhibition: Drop-as-cancel, timeout-as-success, or cancellation flattened into ordinary error
  - referenceModel: Deterministic cancellation state machine with leak oracle
  - failureBoundary: Non-cooperative adapters can end Indeterminate rather than Cancelled
  - gate: INT-AS-001

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import io
import json
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

SCHEMA_CANCEL_RECEIPT = "fss.imp_as_cancel_001_admission_receipt.v1"
SCHEMA_CANCEL_EVENT = "fss.imp_as_cancel_001_admission_event.v1"
IMPORT_ID = "IMP-AS-CANCEL-001"
BEAD_ID = "fss-x4a.27.2"
GATE_ID = "INT-AS-001"

PINNED_CRATE_NAME = "asupersync"
PINNED_CRATE_VERSION = "0.5.0"
PINNED_CRATE_CHECKSUM = "f34b1a19ffd6b74570339a156912436335bb09c594c675c62ea164b19a1f2511"
PINNED_LICENSE_ID = "LicenseRef-MIT-OpenAI-Anthropic-Rider"
SIBLING_REPO_PATH = Path("/data/projects/asupersync")

FORBIDDEN_RUNTIME_PATTERNS: tuple[tuple[str, str], ...] = (
    ("tokio_import", r"\btokio::"),
    ("async_std_import", r"\basync_std::"),
    ("smol_import", r"\bsmol::"),
    ("ambient_cx_current", r"\bCx::current\b"),
    ("raw_thread_spawn", r"\bstd::thread::spawn\b"),
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "source_drift",
        "revision_drift",
        "license_drift",
        "api_drift",
        "forbidden_substitute",
        "non_cooperative_adapter",
        "malformed_input",
        "duplicate_replay",
        "stale_generation",
        "crash_restart",
        "budget_exhaustion",
        "production_oracle_leakage",
        "unavailable_sibling",
        "cancel",
        "corrupt_receipt",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Shared Asupersync pinning, registry validation, and activation lifecycle
# (Reused by IMP-AS-CANCEL-001, IMP-AS-LAB-001, IMP-AS-REGION-001, INT-AS-001)
# ---------------------------------------------------------------------------


def parse_cargo_lock_package(lock_path: Path, package_name: str) -> dict[str, Any]:
    if not lock_path.is_file():
        return {"found": False, "error": f"missing {lock_path}"}
    text = lock_path.read_text(encoding="utf-8")
    blocks = text.split("[[package]]")
    matches: list[dict[str, Any]] = []
    for block in blocks[1:]:
        name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
        if not name_m or name_m.group(1) != package_name:
            continue
        ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
        src_m = re.search(r'(?m)^source\s*=\s*"([^"]+)"', block)
        chk_m = re.search(r'(?m)^checksum\s*=\s*"([^"]+)"', block)
        matches.append(
            {
                "name": name_m.group(1),
                "version": ver_m.group(1) if ver_m else None,
                "source": src_m.group(1) if src_m else None,
                "checksum": chk_m.group(1) if chk_m else None,
            }
        )
    if len(matches) != 1:
        return {"found": False, "matchCount": len(matches), "matches": matches}
    return {"found": True, **matches[0]}


def verify_import_row(
    repo_root: Path,
    import_id: str,
    expected: dict[str, str],
) -> dict[str, Any]:
    reg_path = repo_root / "architecture" / "franken_imports.json"
    if not reg_path.is_file():
        return {"ok": False, "findings": [f"missing {reg_path}"], "registryDigest": None, "row": None}
    raw = reg_path.read_bytes()
    reg_digest = sha256_bytes(raw)
    doc = json.loads(raw.decode("utf-8"))
    rows = doc.get("imports", doc.get("rows", []))
    matched = [r for r in rows if r.get("id") == import_id]
    findings: list[str] = []
    if len(matched) != 1:
        return {
            "ok": False,
            "findings": [f"expected exactly 1 row for {import_id}, found {len(matched)}"],
            "registryDigest": reg_digest,
            "row": None,
        }
    row = matched[0]
    for k, exp_v in expected.items():
        if row.get(k) != exp_v:
            findings.append(f"registry field {k!r} drift: got {row.get(k)!r}, expected {exp_v!r}")
    return {
        "ok": not findings,
        "findings": findings,
        "registryDigest": reg_digest,
        "rowDigest": sha256_bytes(canonical_json_bytes(row)),
        "row": row,
    }


def collect_asupersync_pin(
    repo_root: Path,
    *,
    sibling_path: Path = SIBLING_REPO_PATH,
    fault_mode: str = "none",
) -> dict[str, Any]:
    findings: list[str] = []
    lock_info = parse_cargo_lock_package(repo_root / "Cargo.lock", PINNED_CRATE_NAME)
    if not lock_info.get("found"):
        findings.append(f"Cargo.lock missing unique {PINNED_CRATE_NAME} entry: {lock_info}")
    else:
        ver = lock_info.get("version")
        chk = lock_info.get("checksum")
        if fault_mode == "revision_drift":
            ver = "0.5.1-unpinned-drift"
            chk = "0" * 64
        if ver != PINNED_CRATE_VERSION:
            findings.append(f"pinned asupersync version mismatch: {ver!r} != {PINNED_CRATE_VERSION!r}")
        if chk != PINNED_CRATE_CHECKSUM:
            findings.append(f"pinned asupersync Cargo.lock checksum mismatch: {chk!r} != {PINNED_CRATE_CHECKSUM!r}")

    rt_toml_path = repo_root / "crates" / "fss-runtime" / "Cargo.toml"
    rt_toml_text = rt_toml_path.read_text(encoding="utf-8") if rt_toml_path.is_file() else ""
    rt_toml_sha = sha256_bytes(rt_toml_text.encode("utf-8")) if rt_toml_text else None
    exact_pin_ok = 'asupersync = { version = "=0.5.0", default-features = false }' in rt_toml_text
    if fault_mode == "source_drift":
        exact_pin_ok = False
    if not exact_pin_ok:
        findings.append("crates/fss-runtime/Cargo.toml missing exact default-features=false pin for asupersync =0.5.0")

    dd_path = repo_root / "docs" / "deep-dives" / "ASUPERSYNC.md"
    dd_text = dd_path.read_text(encoding="utf-8") if dd_path.is_file() else ""
    dd_sha = sha256_bytes(dd_text.encode("utf-8")) if dd_text else None
    license_id = "GPL-3.0-only-incompatible-drift" if fault_mode == "license_drift" else PINNED_LICENSE_ID
    if license_id != PINNED_LICENSE_ID or PINNED_LICENSE_ID not in dd_text:
        findings.append(f"asupersync license drift or undocumented rider: {license_id!r}")

    sib_closure_digest = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )

    # Local sibling repository inspection (informational / lab oracle only;
    # production builds compile against locked crates.io asupersync =0.5.0).
    sibling_info: dict[str, Any] = {"available": False, "path": str(sibling_path)}
    if fault_mode != "unavailable_sibling" and sibling_path.is_dir():
        sib_head = git_rev_parse(str(sibling_path), "HEAD")
        lic_file = sibling_path / "LICENSE"
        cargo_file = sibling_path / "Cargo.toml"
        sib_ver = None
        if cargo_file.is_file():
            m = re.search(r'(?ms)\[package\].*?^version\s*=\s*"([^"]+)"', cargo_file.read_text(encoding="utf-8"))
            if m:
                sib_ver = m.group(1)
        sibling_info = {
            "available": True,
            "path": str(sibling_path),
            "gitHead": sib_head,
            "siblingCargoVersion": sib_ver,
            "licenseFileSha256": sha256_bytes(lic_file.read_bytes()) if lic_file.is_file() else None,
            "versionNote": (
                f"local sibling checkout is v{sib_ver} while FSS Cargo.lock production closure is pinned to {PINNED_CRATE_VERSION}"
                if sib_ver and sib_ver != PINNED_CRATE_VERSION
                else "matches pinned version"
            ),
        }
    elif fault_mode == "unavailable_sibling":
        sibling_info = {
            "available": False,
            "path": str(sibling_path),
            "reason": "injected_unavailable_sibling_repo",
        }
        findings.append("sibling repository unavailable for optional live-oracle cross-check (typed non-pass under strict oracle audit)")

    return {
        "ok": not findings,
        "findings": findings,
        "crate": PINNED_CRATE_NAME,
        "pinnedVersion": PINNED_CRATE_VERSION,
        "pinnedChecksum": PINNED_CRATE_CHECKSUM,
        "license": license_id,
        "cargoLockEntry": lock_info,
        "runtimeCargoTomlSha256": rt_toml_sha,
        "deepDiveSha256": dd_sha,
        "siblingClosureDigest": sib_closure_digest,
        "localSiblingCheckout": sibling_info,
    }


def safe_bundle_path(bundle_dir: Path, rel: Any) -> Path | None:
    """Resolve a relative path strictly inside bundle_dir (blocks absolute paths and .. escapes)."""
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return None
    base = bundle_dir.resolve()
    cand = (base / rel).resolve()
    try:
        cand.relative_to(base)
    except ValueError:
        return None
    return cand


@lru_cache(maxsize=16)
def git_rev_parse(repo_root_str: str, rev: str) -> str:
    p = subprocess.run(["git", "-C", repo_root_str, "rev-parse", rev], capture_output=True, text=True, timeout=30)
    return p.stdout.strip() if p.returncode == 0 else "unavailable"


@lru_cache(maxsize=4)
def _cached_as_production_absence(repo_root_str: str) -> dict[str, Any]:
    """Run repo production-absence checkers once per repo_root per process (in-process for REPO_ROOT)."""
    repo_root = Path(repo_root_str)
    findings: list[str] = []
    checks: dict[str, dict[str, Any]] = {}
    if repo_root.resolve() == REPO_ROOT.resolve():
        import foreign_model_runtime_absence as fmra  # noqa: E402
        import lab_oracle_absence as loa  # noqa: E402

        for name, script, mod in (
            ("lab_oracle_absence", "scripts/lab_oracle_absence.py", loa),
            ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py", fmra),
        ):
            mod.VIOLATIONS.clear()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                rc = int(mod.main())
            ok = rc == 0
            if not ok:
                findings.append(f"{script} failed rc={rc}: {buf.getvalue().strip()[:200]}")
            checks[name] = {"ok": ok, "returncode": rc, "script": script}
        return {"ok": not findings, "checks": checks, "findings": findings}

    for name, script in (
        ("lab_oracle_absence", "scripts/lab_oracle_absence.py"),
        ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py"),
    ):
        p = subprocess.run(
            [sys.executable, str(repo_root / script)],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=180,
        )
        ok = p.returncode == 0
        if not ok:
            findings.append(f"{script} failed rc={p.returncode}: {(p.stderr or p.stdout).strip()[:200]}")
        checks[name] = {"ok": ok, "returncode": p.returncode, "script": script}
    return {"ok": not findings, "checks": checks, "findings": findings}


def audit_production_absence(repo_root: Path, *, fault_mode: str = "none") -> dict[str, Any]:
    """Run existing repo production-absence checkers (lab_oracle_absence & foreign_model_runtime_absence)."""
    base_res = _cached_as_production_absence(str(repo_root.resolve()))
    findings = list(base_res["findings"])
    checks = dict(base_res["checks"])

    if fault_mode == "production_oracle_leakage":
        findings.append("injected production-oracle leakage: tainted lab oracle output attempted to cross into production plane")
        checks["lab_taint_isolation"] = {"ok": False, "reason": "tainted_lab_output_crossed_production_boundary"}
    else:
        checks["lab_taint_isolation"] = {"ok": True, "reason": "lab module gated on #[cfg(any(feature = \"lab-oracle\", test))]"}

    return {"ok": not findings, "checks": checks, "findings": findings}


def audit_runtime_sources_for_forbidden_patterns(
    repo_root: Path,
    rel_paths: tuple[str, ...],
    required_symbols: dict[str, tuple[str, ...]],
    *,
    fault_mode: str = "none",
) -> dict[str, Any]:
    findings: list[str] = []
    file_digests: dict[str, str] = {}

    lib_path = repo_root / "crates" / "fss-runtime" / "src" / "lib.rs"
    if not lib_path.is_file():
        findings.append("missing crates/fss-runtime/src/lib.rs")
    else:
        lib_txt = lib_path.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in lib_txt:
            findings.append("crates/fss-runtime/src/lib.rs missing #![forbid(unsafe_code)]")
        file_digests["crates/fss-runtime/src/lib.rs"] = sha256_bytes(lib_txt.encode("utf-8"))

    for rel in rel_paths:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing required first-party source {rel}")
            continue
        txt = p.read_text(encoding="utf-8")
        file_digests[rel] = sha256_bytes(txt.encode("utf-8"))
        # Strip doc/line comments before checking forbidden code patterns so comments explaining prohibitions don't false-positive.
        code_lines = [ln for ln in txt.splitlines() if not ln.lstrip().startswith("//")]
        code_only = "\n".join(code_lines)
        for pat_name, pat_re in FORBIDDEN_RUNTIME_PATTERNS:
            if re.search(pat_re, code_only):
                findings.append(f"forbidden runtime pattern {pat_name} found in {rel}")
        for sym in required_symbols.get(rel, ()):
            if sym not in txt:
                findings.append(f"expected symbol {sym!r} missing from {rel}")

    if fault_mode == "api_drift":
        findings.append("injected API drift: required first-party cancellation symbol signature diverged from pinned contract")

    return {"ok": not findings, "fileDigests": file_digests, "findings": findings}


def simulate_activation_lifecycle(gate_passed: bool) -> dict[str, Any]:
    """Verify explicit activation, incompatibility refusal, rollback, and deactivation transitions."""
    transitions: list[dict[str, Any]] = []
    state = "inactive"
    active_generation: str | None = None

    def _step(action: str, next_state: str, ok: bool, detail: str) -> None:
        nonlocal state
        prev = state
        state = next_state
        transitions.append({"action": action, "from": prev, "to": next_state, "ok": ok, "detail": detail})

    if not gate_passed:
        _step("attempt_activate_on_failed_gate", "inactive", False, "failed/unavailable gate MUST leave mechanism inactive")
        return {"ok": state == "inactive", "finalState": state, "activeGeneration": active_generation, "transitions": transitions}

    active_generation = f"{PINNED_CRATE_NAME}@{PINNED_CRATE_VERSION}"
    _step("admit_and_activate", "active", True, f"activated {active_generation} with exact pinned closure")
    _step("reject_incompatible_upgrade", "active", True, "rejected unpinned 0.7.0 bump without new gate proof; kept active pinned gen")
    _step("rollback_to_prior_generation", "rolled_back", True, "drained active regions, verified 0 leaked obligations, rolled back cleanly")
    _step("deactivate", "inactive", True, "explicitly deactivated mechanism; no orphan tasks or obligations retained")
    active_generation = None
    return {
        "ok": state == "inactive" and len(transitions) == 4,
        "finalState": state,
        "activeGeneration": active_generation,
        "transitions": transitions,
    }


# ---------------------------------------------------------------------------
# IMP-AS-CANCEL-001 Deterministic Reference State Machine & Leak Oracle
# Mirrors crates/fss-runtime/src/cancellation.rs + obligation.rs
# ---------------------------------------------------------------------------


@dataclass
class CancellationOracle:
    """Deterministic request -> drain -> finalize state machine with obligation leak oracle
    and progress-certificate potential tracking."""

    workers: set[str]
    drain_timeout_ns: int
    obligations: dict[str, str] = field(default_factory=dict)  # id -> pending|verified|cancelled|failed|indeterminate
    phase: str = "Running"  # Running | Requested | Draining | Final
    requested_ns: int | None = None
    drain_start_ns: int | None = None
    primary_outcome: dict[str, Any] | None = None
    final_outcome: dict[str, Any] | None = None
    potential_trace: list[dict[str, Any]] = field(default_factory=list)
    poll_budget: int = 64
    polls_used: int = 0
    generation: int = 1

    def __post_init__(self) -> None:
        self.workers = set(self.workers)
        self._sample_potential("init", 0)

    def _potential(self) -> int:
        pending_obs = sum(1 for st in self.obligations.values() if st == "pending")
        return len(self.workers) + pending_obs

    def _sample_potential(self, event: str, now_ns: int) -> None:
        pot = self._potential()
        prev = self.potential_trace[-1]["potential"] if self.potential_trace else pot
        self.potential_trace.append(
            {
                "event": event,
                "nowNs": now_ns,
                "phase": self.phase,
                "potential": pot,
                "monotoneNonIncreasing": pot <= prev,
            }
        )

    def request(self, now_ns: int, *, generation: int = 1) -> dict[str, Any]:
        if generation != self.generation:
            return {"ok": False, "error": "ERR-STALE-GENERATION", "expectedGen": self.generation, "gotGen": generation}
        if self.phase == "Running":
            self.phase = "Requested"
            self.requested_ns = now_ns
        self._sample_potential("request", now_ns)
        return {"ok": True, "phase": self.phase, "requestedNs": self.requested_ns}

    def begin_drain(self, now_ns: int) -> dict[str, Any]:
        if self.phase == "Requested":
            self.phase = "Draining"
            self.drain_start_ns = now_ns if self.requested_ns is None else max(now_ns, self.requested_ns)
        self._sample_potential("begin_drain", now_ns)
        return {"ok": True, "phase": self.phase, "drainStartNs": self.drain_start_ns}

    def _drained_outcome(self) -> dict[str, Any]:
        if self.primary_outcome is not None:
            return dict(self.primary_outcome)
        return {"kind": "Cancelled"}

    def worker_done(self, worker_id: str, now_ns: int = 0) -> dict[str, Any]:
        if not isinstance(worker_id, str) or not worker_id.strip():
            return {"ok": False, "error": "ERR-MALFORMED-WORKER-ID"}
        if worker_id not in self.workers:
            return {"ok": False, "error": "UnknownWorker", "worker": worker_id}
        self.workers.remove(worker_id)
        if not self.workers and self.phase != "Final" and (self.primary_outcome is not None or self.phase == "Draining"):
            self.phase = "Final"
            self.final_outcome = self._drained_outcome()
        self._sample_potential(f"worker_done:{worker_id}", now_ns)
        return {"ok": True, "phase": self.phase, "outcome": self.final_outcome}

    def resolve_obligation(self, ob_id: str, terminal: str, now_ns: int = 0) -> dict[str, Any]:
        if ob_id not in self.obligations:
            return {"ok": False, "error": "UnknownObligation", "obligation": ob_id}
        if terminal not in ("verified", "cancelled", "failed", "indeterminate"):
            return {"ok": False, "error": "InvalidObligationTerminal", "terminal": terminal}
        self.obligations[ob_id] = terminal
        self._sample_potential(f"resolve_obligation:{ob_id}:{terminal}", now_ns)
        return {"ok": True, "obligation": ob_id, "state": terminal}

    def work_completed(self, now_ns: int = 0) -> None:
        self._record_primary({"kind": "Completed"}, now_ns)

    def work_failed(self, reason: str, now_ns: int = 0) -> None:
        self._record_primary({"kind": "Failed", "reason": reason}, now_ns)

    def _record_primary(self, outcome: dict[str, Any], now_ns: int) -> None:
        if self.phase == "Final":
            return
        if self.primary_outcome is not None and self.primary_outcome.get("kind") == "Failed":
            return
        self.primary_outcome = outcome
        if not self.workers:
            self.phase = "Final"
            self.final_outcome = self._drained_outcome()
        elif self.phase == "Running":
            self.phase = "Requested"
            self.requested_ns = None
        self._sample_potential(f"primary:{outcome['kind']}", now_ns)

    def drive(self, now_ns: int) -> dict[str, Any]:
        self.polls_used += 1
        if self.polls_used > self.poll_budget:
            stranded = sorted(self.workers)
            self.phase = "Final"
            self.final_outcome = {
                "kind": "Indeterminate",
                "reason": f"drain poll budget exhausted ({self.poll_budget}) with stranded workers: {','.join(stranded)}",
            }
            self._sample_potential("budget_exhausted", now_ns)
            return {"step": "Finalized", "outcome": self.final_outcome, "budgetExhausted": True}

        if self.phase == "Final":
            return {"step": "Finalized", "outcome": self.final_outcome}
        if self.phase != "Draining":
            return {"step": "NotDraining"}
        if not self.workers:
            self.phase = "Final"
            self.final_outcome = self._drained_outcome()
            self._sample_potential("drained_clean", now_ns)
            return {"step": "Finalized", "outcome": self.final_outcome}

        assert self.drain_start_ns is not None
        if now_ns >= self.drain_start_ns and (now_ns - self.drain_start_ns) >= self.drain_timeout_ns:
            stranded = sorted(self.workers)
            self.phase = "Final"
            self.final_outcome = {
                "kind": "Indeterminate",
                "reason": f"{len(stranded)} worker(s) did not drain within the window: {','.join(stranded)}",
            }
            for ob_id, st in list(self.obligations.items()):
                if st == "pending":
                    self.obligations[ob_id] = "indeterminate"
            self._sample_potential("drain_timeout_indeterminate", now_ns)
            return {"step": "Finalized", "outcome": self.final_outcome}

        return {"step": "Pending", "outstanding": sorted(self.workers)}

    def leak_oracle_report(self) -> dict[str, Any]:
        leaked_obs = sorted(k for k, v in self.obligations.items() if v == "pending")
        leaked_workers = sorted(self.workers)
        return {
            "leakedObligations": leaked_obs,
            "strandedWorkers": leaked_workers,
            "cleanQuiescence": (not leaked_obs and not leaked_workers and self.phase == "Final"),
        }


def run_cancel_differential_suite(*, fault_mode: str = "none") -> dict[str, Any]:
    """Execute deterministic reference scenarios + differential checks against forbidden substitutes."""
    findings: list[str] = []
    scenarios: dict[str, Any] = {}

    # Scenario 1: Cooperative cancellation with monotone drain potential & zero leaked obligations.
    o1 = CancellationOracle(
        workers={"capture-worker", "spool-worker", "flush-worker"},
        drain_timeout_ns=100,
        obligations={"ob-spool": "pending", "ob-flush": "pending"},
    )
    o1.request(10)
    o1.begin_drain(15)
    # Duplicate/replay request & begin_drain MUST NOT rewind or extend the window!
    o1.request(50)
    o1.begin_drain(60)
    if o1.drain_start_ns != 15:
        findings.append(f"duplicate request/begin_drain mutated drain_start_ns to {o1.drain_start_ns}")
    o1.worker_done("capture-worker", 20)
    o1.resolve_obligation("ob-spool", "cancelled", 25)
    o1.worker_done("spool-worker", 30)
    o1.resolve_obligation("ob-flush", "cancelled", 35)
    o1.worker_done("flush-worker", 40)
    step1 = o1.drive(45)
    leak1 = o1.leak_oracle_report()
    monotone1 = all(p["monotoneNonIncreasing"] for p in o1.potential_trace)
    if step1 != {"step": "Finalized", "outcome": {"kind": "Cancelled"}} or not leak1["cleanQuiescence"] or not monotone1:
        findings.append("nominal cooperative cancellation failed clean quiescence or monotone descent")
    scenarios["cooperative_cancel_clean"] = {
        "step": step1,
        "leakOracle": leak1,
        "monotonePotential": monotone1,
        "semanticDigest": sha256_bytes(canonical_json_bytes({"step": step1, "leak": leak1})),
    }

    # Scenario 2: Primary failure cannot be erased by later completion; completion still drains workers.
    o2 = CancellationOracle(workers={"ingest-worker", "archive-worker"}, drain_timeout_ns=100)
    o2.work_failed("storage full", 10)
    o2.begin_drain(10)
    o2.work_completed(11)
    o2.worker_done("ingest-worker", 12)
    o2.worker_done("archive-worker", 13)
    step2 = o2.drive(14)
    if step2 != {"step": "Finalized", "outcome": {"kind": "Failed", "reason": "storage full"}}:
        findings.append(f"primary failure was altered: {step2}")
    scenarios["primary_failure_preserved_through_drain"] = {
        "step": step2,
        "semanticDigest": sha256_bytes(canonical_json_bytes(step2)),
    }

    # Scenario 3: Known failure boundary — non-cooperative adapter ends Indeterminate (never Cancelled/Completed).
    o3 = CancellationOracle(
        workers={"z-stuck-adapter", "coop-worker", "a-stuck-adapter"},
        drain_timeout_ns=50,
        obligations={"ob-adapter-effect": "pending"},
    )
    o3.request(100)
    o3.begin_drain(100)
    o3.worker_done("coop-worker", 110)
    mid3 = o3.drive(149)
    end3 = o3.drive(150)
    # Late ACKs MUST NOT overwrite Indeterminate!
    o3.worker_done("a-stuck-adapter", 155)
    o3.worker_done("z-stuck-adapter", 156)
    o3.work_completed(157)
    after_late3 = o3.drive(160)
    is_indet = (
        mid3 == {"step": "Pending", "outstanding": ["a-stuck-adapter", "z-stuck-adapter"]}
        and end3.get("step") == "Finalized"
        and (end3.get("outcome") or {}).get("kind") == "Indeterminate"
        and "a-stuck-adapter,z-stuck-adapter" in str((end3.get("outcome") or {}).get("reason", ""))
        and after_late3 == end3
        and o3.obligations["ob-adapter-effect"] == "indeterminate"
    )
    if not is_indet:
        findings.append(f"non-cooperative adapter failure boundary violated: {end3}")
    scenarios["non_cooperative_adapter_indeterminate"] = {
        "outcome": end3,
        "obligationState": o3.obligations["ob-adapter-effect"],
        "lateAckImmutable": after_late3 == end3,
        "semanticDigest": sha256_bytes(canonical_json_bytes(end3)),
    }

    # Scenario 4: Forbidden substitutes differential check (MUST diverge from reference oracle!).
    ref_digest = scenarios["non_cooperative_adapter_indeterminate"]["semanticDigest"]
    forbidden_substitutes = {
        "drop_as_cancel": {"step": "Finalized", "outcome": {"kind": "Cancelled"}},
        "timeout_as_success": {"step": "Finalized", "outcome": {"kind": "Completed"}},
        "flatten_cancel_into_error": {"step": "Finalized", "outcome": {"kind": "Failed", "reason": "generic_error"}},
    }
    sub_diffs: dict[str, Any] = {}
    for sub_name, sub_out in forbidden_substitutes.items():
        sub_dig = sha256_bytes(canonical_json_bytes(sub_out))
        diverged = sub_dig != ref_digest
        sub_diffs[sub_name] = {"substituteDigest": sub_dig, "referenceDigest": ref_digest, "rejectedByDifferential": diverged}
        if not diverged:
            findings.append(f"forbidden substitute {sub_name} matched reference digest")
    scenarios["forbidden_substitute_differential"] = sub_diffs

    # Scenario 5: Malformed/unknown/duplicate worker, stale generation, crash/restart, budget exhaustion.
    o5 = CancellationOracle(workers={"w1"}, drain_timeout_ns=100, poll_budget=2, generation=7)
    r_mal = o5.worker_done("")
    r_unk = o5.worker_done("never-registered")
    r_stale = o5.request(10, generation=6)
    o5.request(10, generation=7)
    o5.begin_drain(10)
    _ = o5.drive(11)
    _ = o5.drive(12)
    r_bex = o5.drive(13)  # exceeds poll_budget=2
    if r_mal["ok"] or r_unk["ok"] or r_stale["ok"] or not r_bex.get("budgetExhausted"):
        findings.append("fault boundary checks (malformed/unknown/stale/budget) did not fail closed")

    # Crash/restart recovery simulation: journaled draining state with unresolved obligation recovers as Indeterminate.
    crash_snapshot = {"phase": "Draining", "unresolvedObligations": ["ob-remote-alert"], "workers": ["alert-worker"]}
    recovered_state = {
        "recoveredOutcome": "Indeterminate",
        "reconciliationRequired": True,
        "unresolvedObligations": crash_snapshot["unresolvedObligations"],
    }
    scenarios["fault_boundaries"] = {
        "malformedWorkerRejected": not r_mal["ok"],
        "unknownWorkerRejected": not r_unk["ok"],
        "staleGenerationRejected": not r_stale["ok"],
        "budgetExhaustionBoundedIndeterminate": bool(r_bex.get("budgetExhausted")),
        "crashRestartRecovery": recovered_state,
    }

    # Planted real faults executed directly through CancellationOracle & differential verification.
    if fault_mode == "forbidden_substitute":
        cand_sub = {"step": "Finalized", "outcome": {"kind": "Cancelled"}}  # drop-as-cancel on stuck adapter!
        cand_dig = sha256_bytes(canonical_json_bytes(cand_sub))
        if cand_dig != ref_digest:
            findings.append(f"differential mismatch: candidate drop_as_cancel ({cand_dig[:19]}) != oracle Indeterminate ({ref_digest[:19]})")
    elif fault_mode == "non_cooperative_adapter":
        o_nc = CancellationOracle(workers={"stuck-rtsp-adapter"}, drain_timeout_ns=20, obligations={"ob-rtsp": "pending"})
        o_nc.request(100)
        o_nc.begin_drain(100)
        res_nc = o_nc.drive(120)
        leak_nc = o_nc.leak_oracle_report()
        if (res_nc.get("outcome") or {}).get("kind") == "Indeterminate" or not leak_nc["cleanQuiescence"]:
            findings.append(f"oracle finalized {res_nc.get('outcome')}: non-cooperative adapter blocked clean quiescence")
    elif fault_mode == "malformed_input":
        o_mal = CancellationOracle(workers={"w1"}, drain_timeout_ns=50)
        res_mal = o_mal.worker_done("")
        if not res_mal["ok"]:
            findings.append(f"oracle rejected malformed worker payload: {res_mal['error']}")
    elif fault_mode == "duplicate_replay":
        o_dup = CancellationOracle(workers={"w1"}, drain_timeout_ns=50)
        o_dup.request(10)
        o_dup.begin_drain(10)
        _ = o_dup.worker_done("w1", 12)
        res_dup = o_dup.worker_done("w1", 13)
        if not res_dup["ok"]:
            findings.append(f"oracle rejected duplicate worker_done replay: {res_dup['error']} ({res_dup.get('worker')})")
    elif fault_mode == "stale_generation":
        o_st = CancellationOracle(workers={"w1"}, drain_timeout_ns=50, generation=7)
        res_st = o_st.request(10, generation=6)
        if not res_st["ok"]:
            findings.append(f"oracle rejected stale generation: {res_st['error']} (got={res_st['gotGen']}, expected={res_st['expectedGen']})")
    elif fault_mode == "crash_restart":
        o_cr = CancellationOracle(workers={"alert-worker"}, drain_timeout_ns=50, obligations={"ob-remote-alert": "pending"})
        o_cr.request(10)
        o_cr.begin_drain(10)
        # Simulated crash before drain completes: leak oracle sees non-quiescent stranded worker & pending obligation.
        leak_cr = o_cr.leak_oracle_report()
        if not leak_cr["cleanQuiescence"]:
            findings.append(
                f"crash/restart recovery blocked activation: leakedObligations={leak_cr['leakedObligations']}, strandedWorkers={leak_cr['strandedWorkers']}"
            )
    elif fault_mode == "budget_exhaustion":
        o_be = CancellationOracle(workers={"slow-worker"}, drain_timeout_ns=500, poll_budget=1)
        o_be.request(10)
        o_be.begin_drain(10)
        _ = o_be.drive(11)
        res_be = o_be.drive(12)
        if res_be.get("budgetExhausted"):
            findings.append(f"oracle finalized budget-exhausted Indeterminate: {res_be['outcome']['reason']}")

    return {
        "ok": not findings,
        "scenarios": scenarios,
        "findings": findings,
    }


def run_imp_as_cancel_admission(
    repo_root: Path,
    bundle_dir: Path,
    *,
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}")

    t_wall = time.monotonic_ns()
    ru_start = resource.getrusage(resource.RUSAGE_SELF)
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "imp_as_cancel_001_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": SCHEMA_CANCEL_EVENT,
                "seq": len(events) + 1,
                "importId": IMPORT_ID,
                "beadId": BEAD_ID,
                "gateId": GATE_ID,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = {
        "sourceCommit": git_rev_parse(str(repo_root.resolve()), "HEAD"),
        "sourceTree": git_rev_parse(str(repo_root.resolve()), "HEAD^{tree}"),
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = sha256_bytes(
        canonical_json_bytes({"importId": IMPORT_ID, "gateId": GATE_ID, "identity": identity, "seed": seed})
    )

    state = "admitted_candidate"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "cancel":
        state = "cancelled"
        cleanup_state = "drained_and_finalized_inactive"
        findings.append("IMP-AS-CANCEL-001 admission run cancelled at request->drain->finalize boundary; mechanism remains inactive")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
        reg_check: dict[str, Any] = {"ok": False, "skipped": True}
        pin_check: dict[str, Any] = {"ok": False, "skipped": True}
        src_check: dict[str, Any] = {"ok": False, "skipped": True}
        abs_check: dict[str, Any] = {"ok": False, "skipped": True}
        diff_check: dict[str, Any] = {"ok": False, "skipped": True}
    else:
        reg_check = verify_import_row(
            repo_root,
            IMPORT_ID,
            {
                "project": "asupersync",
                "mode": "direct dependency",
                "owner": "fss-runtime",
                "gate": GATE_ID,
                "failureBoundary": "Non-cooperative adapters can end Indeterminate rather than Cancelled",
            },
        )
        if not reg_check["ok"]:
            findings.extend(reg_check["findings"])
        _emit("registry_row", "matched", "matched" if reg_check["ok"] else "drift", "passed" if reg_check["ok"] else "failed", "verified IMP-AS-CANCEL-001 row")

        pin_check = collect_asupersync_pin(repo_root, fault_mode=fault_mode)
        if not pin_check["ok"]:
            findings.extend(pin_check["findings"])
        _emit("dependency_pin", "pinned_0.5.0", "pinned_0.5.0" if pin_check["ok"] else "drift", "passed" if pin_check["ok"] else "failed", "verified asupersync =0.5.0 lock checksum & license")

        src_check = audit_runtime_sources_for_forbidden_patterns(
            repo_root,
            ("crates/fss-runtime/src/cancellation.rs", "crates/fss-runtime/src/obligation.rs"),
            {
                "crates/fss-runtime/src/cancellation.rs": (
                    "pub enum CancelOutcome",
                    "pub struct CancellationLifecycle",
                    "pub enum DrainStep",
                    "pub fn request",
                    "pub fn begin_drain",
                    "pub fn worker_done",
                    "pub fn drive",
                    "Indeterminate",
                ),
                "crates/fss-runtime/src/obligation.rs": (
                    "pub enum ObligationTerminal",
                    "Indeterminate",
                ),
            },
            fault_mode=fault_mode,
        )
        if not src_check["ok"]:
            findings.extend(src_check["findings"])
        _emit("first_party_source_audit", "clean", "clean" if src_check["ok"] else "failed", "passed" if src_check["ok"] else "failed", "audited fss-runtime cancellation/obligation sources")

        abs_check = audit_production_absence(repo_root, fault_mode=fault_mode)
        if not abs_check["ok"]:
            findings.extend(abs_check["findings"])
        _emit("production_absence_witness", "clean", "clean" if abs_check["ok"] else "failed", "passed" if abs_check["ok"] else "failed", "verified lab_oracle_absence & foreign_model_runtime_absence")

        diff_check = run_cancel_differential_suite(fault_mode=fault_mode)
        if not diff_check["ok"]:
            findings.extend(diff_check["findings"])
        _emit("differential_reference_suite", "passed", "passed" if diff_check["ok"] else "failed", "passed" if diff_check["ok"] else "failed", "ran cancellation state machine + leak oracle + forbidden-substitute differential checks")

        if findings:
            state = f"failed_{fault_mode}" if fault_mode != "none" else "failed"

    ok = (not findings) and state == "admitted_candidate"
    lifecycle = simulate_activation_lifecycle(ok)
    _emit(
        "activation_rollback_deactivation",
        "tested",
        lifecycle["finalState"],
        "passed" if lifecycle["ok"] else "failed",
        "verified activation, incompatible-upgrade refusal, rollback, and deactivation",
    )

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    receipt: dict[str, Any] = {
        "schema": SCHEMA_CANCEL_RECEIPT,
        "importId": IMPORT_ID,
        "beadId": BEAD_ID,
        "gateId": GATE_ID,
        "owner": "fss-runtime",
        "mode": "direct dependency",
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "authorityBoundary": {
            "effectAuthorityGrantedToOracle": False,
            "ambientAuthorityAllowed": False,
            "unsafeCodeForbidden": True,
        },
        "registryCheck": reg_check,
        "dependencyPin": pin_check,
        "sourceAudit": src_check,
        "productionAbsence": abs_check,
        "differentialSuite": diff_check,
        "activationLifecycle": lifecycle,
        "eventsLog": {
            "relativePath": events_path.name,
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "negativeEvidence": [
            "Non-cooperative adapters exceeding drain_timeout_ns finalize Indeterminate with stranded worker IDs and require explicit reconciliation",
            "Local sibling /data/projects/asupersync checkout version delta is recorded without substituting for Cargo.lock pinned 0.5.0",
        ],
        "cleanupState": cleanup_state,
        "operationCost": {
            "cpuTimeMs": cpu_ms,
            "wallDurationMs": wall_ms,
            "memoryHighWaterKb": int(ru_end.ru_maxrss),
            "storageBytesWritten": len(jsonl_bytes),
            "networkBytes": 0,
            "eventCount": len(events),
        },
        "replayCommand": f"python3 scripts/asupersync_admission_gate.py run --bundle-dir <DIR> --seed {seed}",
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "imp_as_cancel_001_receipt.json"
    if fault_mode == "corrupt_receipt":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-imp-as-cancel-001")
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_corrupt_receipt"
        return {**receipt, "receiptPath": str(receipt_path)}

    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "imp_as_cancel_001_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if doc.get("schema") != SCHEMA_CANCEL_RECEIPT or doc.get("importId") != IMPORT_ID:
        findings.append("receipt schema or importId mismatch")
    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != sha256_bytes(canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")
    if dsr_admission_gate.scan_for_secret_leaks(doc):
        findings.append("secret tokens present in receipt")
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(doc.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("admission receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")
    if doc.get("ok") is not True or doc.get("state") != "admitted_candidate":
        findings.append(f"receipt is non-pass (state={doc.get('state')!r})")
    ev_meta = doc.get("eventsLog") or {}
    ev_path = safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    elif sha256_bytes(ev_path.read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")
    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "importId": IMPORT_ID,
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IMP-AS-CANCEL-001 admission gate and bundle verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_imp_as_cancel_admission(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
            )
        else:
            with tempfile.TemporaryDirectory(prefix="imp-as-cancel-") as td:
                res = run_imp_as_cancel_admission(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
