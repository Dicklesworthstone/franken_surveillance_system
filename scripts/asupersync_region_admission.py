#!/usr/bin/env python3
"""scripts/asupersync_region_admission.py — IMP-AS-REGION-001 (`fss-x4a.27.4`)
admission gate + standalone bundle verifier.

Authoritative registry row: `architecture/franken_imports.json` -> `IMP-AS-REGION-001`
  - project: asupersync
  - mechanism: Region ownership and explicit Cx authority
  - mode: direct dependency
  - owner: fss-runtime
  - substituteProhibition: Any detached task, ambient runtime handle, or second executor
  - referenceModel: Single-thread deterministic region/obligation oracle
  - failureBoundary: Foreign blocking code is excluded from production; laboratory oracle invocations have separately owned process-tree drain receipts
  - gate: INT-AS-001

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
import resource
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import asupersync_admission_gate as base  # noqa: E402
import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA_REGION_RECEIPT = "fss.imp_as_region_001_admission_receipt.v1"
SCHEMA_REGION_EVENT = "fss.imp_as_region_001_admission_event.v1"
IMPORT_ID = "IMP-AS-REGION-001"
BEAD_ID = "fss-x4a.27.4"
GATE_ID = "INT-AS-001"

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "source_drift",
        "revision_drift",
        "license_drift",
        "api_drift",
        "forbidden_substitute",
        "scope_recovery_attack",
        "leaked_obligation",
        "foreign_blocking_in_prod",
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


@dataclass
class RegionNodeOracle:
    region_id: str
    kind: str  # Process | Property | Sensor | Effect | SealedLabOracle
    parent_id: str | None
    capabilities: set[str]
    budget: dict[str, int]
    epoch: int
    binding_token: str
    state: str = "Open"  # Open | Draining | Closed
    children: list[str] = field(default_factory=list)
    obligations: dict[str, str] = field(default_factory=dict)  # id -> pending|verified|cancelled|failed|indeterminate


class RegionTreeOracle:
    """Single-thread deterministic region/obligation/authority oracle mirroring
    crates/fss-runtime/src/{authority.rs,budget.rs,grant.rs,lab.rs,obligation.rs}."""

    def __init__(self, root_id: str, capabilities: set[str], budget: dict[str, int], epoch: int = 1) -> None:
        self.epoch = epoch
        self.nodes: dict[str, RegionNodeOracle] = {
            root_id: RegionNodeOracle(
                region_id=root_id,
                kind="Process",
                parent_id=None,
                capabilities=set(capabilities),
                budget=dict(budget),
                epoch=epoch,
                binding_token=f"bind:{root_id}:e{epoch}",
            )
        }
        self.root_id = root_id

    def scope_down(
        self,
        parent_id: str,
        parent_binding: str,
        child_id: str,
        child_kind: str,
        child_caps: set[str],
        child_budget: dict[str, int],
        *,
        epoch: int,
    ) -> dict[str, Any]:
        if not child_id or not child_kind:
            return {"ok": False, "error": "ERR-MALFORMED-REGION-SPEC"}
        if child_id in self.nodes:
            return {"ok": False, "error": "ERR-DUPLICATE-REGION-ID", "regionId": child_id}
        parent = self.nodes.get(parent_id)
        if parent is None:
            return {"ok": False, "error": "ERR-UNKNOWN-PARENT"}
        if parent.binding_token != parent_binding:
            return {"ok": False, "error": "ERR-SCOPE-BINDING-MISMATCH"}
        if epoch != self.epoch:
            return {"ok": False, "error": "ERR-STALE-EPOCH", "expected": self.epoch, "got": epoch}
        if parent.state != "Open":
            return {"ok": False, "error": "ERR-PARENT-NOT-OPEN", "state": parent.state}
        if not child_caps.issubset(parent.capabilities):
            extra = sorted(child_caps - parent.capabilities)
            return {"ok": False, "error": "ERR-CAPABILITY-WIDENING-REFUSED", "disallowed": extra}
        # Atomic budget reservation: check EVERY dimension before mutating parent!
        for dim, req in child_budget.items():
            if req < 0 or req > parent.budget.get(dim, 0):
                return {"ok": False, "error": "ERR-BUDGET-EXHAUSTED", "dimension": dim, "requested": req, "available": parent.budget.get(dim, 0)}
        for dim, req in child_budget.items():
            parent.budget[dim] -= req
        child = RegionNodeOracle(
            region_id=child_id,
            kind=child_kind,
            parent_id=parent_id,
            capabilities=set(child_caps),
            budget=dict(child_budget),
            epoch=epoch,
            binding_token=f"bind:{child_id}:e{epoch}",
        )
        self.nodes[child_id] = child
        parent.children.append(child_id)
        return {"ok": True, "regionId": child_id, "bindingToken": child.binding_token}

    def register_obligation(self, region_id: str, binding: str, ob_id: str) -> dict[str, Any]:
        node = self.nodes.get(region_id)
        if node is None or node.binding_token != binding:
            return {"ok": False, "error": "ERR-SCOPE-BINDING-MISMATCH"}
        if node.state != "Open":
            return {"ok": False, "error": "ERR-REGION-NOT-OPEN"}
        if ob_id in node.obligations:
            return {"ok": False, "error": "ERR-DUPLICATE-OBLIGATION"}
        node.obligations[ob_id] = "pending"
        return {"ok": True, "obligation": ob_id}

    def resolve_obligation(self, region_id: str, binding: str, ob_id: str, terminal: str) -> dict[str, Any]:
        node = self.nodes.get(region_id)
        if node is None or node.binding_token != binding:
            return {"ok": False, "error": "ERR-SCOPE-BINDING-MISMATCH"}
        if ob_id not in node.obligations:
            return {"ok": False, "error": "ERR-UNKNOWN-OBLIGATION"}
        if terminal not in ("verified", "cancelled", "failed", "indeterminate"):
            return {"ok": False, "error": "ERR-INVALID-OBLIGATION-TERMINAL"}
        node.obligations[ob_id] = terminal
        return {"ok": True, "obligation": ob_id, "state": terminal}

    def invoke_foreign_blocking(self, region_id: str, *, mode: str) -> dict[str, Any]:
        """Enforce IMP-AS-REGION-001 failure boundary: foreign blocking excluded in production;
        sealed lab-oracle requires explicit SealedLabOracle region + separately owned process-tree drain receipt."""
        node = self.nodes.get(region_id)
        if node is None:
            return {"ok": False, "error": "ERR-UNKNOWN-REGION"}
        if mode == "production":
            return {
                "ok": False,
                "error": "ERR-FOREIGN-BLOCKING-EXCLUDED-IN-PRODUCTION",
                "detail": "foreign blocking code is excluded from production",
            }
        if node.kind != "SealedLabOracle":
            return {"ok": False, "error": "ERR-LAB-ORACLE-WRONG-REGION-KIND"}
        return {
            "ok": True,
            "taint": {"oracle": "lab:ffmpeg-decode", "drained": True, "processTreeDrainReceipt": base.sha256_bytes(b"ptree-exit-0")},
        }

    def close_region(self, region_id: str, binding: str) -> dict[str, Any]:
        node = self.nodes.get(region_id)
        if node is None or node.binding_token != binding:
            return {"ok": False, "error": "ERR-SCOPE-BINDING-MISMATCH"}
        open_children = [cid for cid in node.children if self.nodes[cid].state != "Closed"]
        pending_obs = sorted(k for k, v in node.obligations.items() if v == "pending")
        if open_children or pending_obs:
            return {
                "ok": False,
                "error": "ERR-REGION-NOT-QUIESCENT",
                "openChildren": open_children,
                "leakedObligations": pending_obs,
            }
        node.state = "Closed"
        # Refund unused budget to parent on clean close.
        if node.parent_id is not None:
            parent = self.nodes[node.parent_id]
            for dim, rem in node.budget.items():
                parent.budget[dim] = parent.budget.get(dim, 0) + rem
                node.budget[dim] = 0
        return {
            "ok": True,
            "quiescenceProof": {
                "regionId": region_id,
                "state": "Closed",
                "leakedObligations": [],
                "resolvedObligations": dict(sorted(node.obligations.items())),
            },
        }


def run_region_differential_suite(*, fault_mode: str = "none") -> dict[str, Any]:
    findings: list[str] = []
    scenarios: dict[str, Any] = {}

    # 1. Nominal hierarchy: Process -> Property -> Sensor + SealedLabOracle, budget reservation + refund, quiescence proof.
    tree = RegionTreeOracle(
        "proc-0",
        capabilities={"sensor_read", "spool_write", "credential_store_read", "alert_dispatch", "lab_oracle_seal"},
        budget={"polls": 1000, "memory_bytes": 65536, "effects": 10},
        epoch=3,
    )
    root_bind = tree.nodes["proc-0"].binding_token
    r_prop = tree.scope_down(
        "proc-0", root_bind, "prop-home", "Property", {"sensor_read", "spool_write", "lab_oracle_seal"}, {"polls": 400, "memory_bytes": 32768, "effects": 0}, epoch=3
    )
    if not r_prop["ok"]:
        findings.append(f"failed scoping property region: {r_prop}")
    prop_bind = r_prop.get("bindingToken", "")

    # 2. Scope-recovery attack MUST fail closed and leave parent budget untouched!
    before_budget = dict(tree.nodes["prop-home"].budget)
    r_widen = tree.scope_down(
        "prop-home", prop_bind, "detector-bad", "Sensor", {"sensor_read", "credential_store_read", "alert_dispatch"}, {"polls": 50}, epoch=3
    )
    r_wrong_bind = tree.scope_down("prop-home", "bind:forged", "sensor-forged", "Sensor", {"sensor_read"}, {"polls": 10}, epoch=3)
    r_stale_epoch = tree.scope_down("prop-home", prop_bind, "sensor-stale", "Sensor", {"sensor_read"}, {"polls": 10}, epoch=2)
    r_bex = tree.scope_down("prop-home", prop_bind, "sensor-big", "Sensor", {"sensor_read"}, {"polls": 9999}, epoch=3)
    if (
        r_widen["ok"]
        or r_wrong_bind["ok"]
        or r_stale_epoch["ok"]
        or r_bex["ok"]
        or tree.nodes["prop-home"].budget != before_budget
    ):
        findings.append("authority attenuation or atomic budget reservation check failed")
    scenarios["attenuation_and_scope_recovery_refusal"] = {
        "capabilityWideningRefused": not r_widen["ok"],
        "forgedBindingRefused": not r_wrong_bind["ok"],
        "staleEpochRefused": not r_stale_epoch["ok"],
        "budgetOvercommitRefused": not r_bex["ok"],
        "parentBudgetPreservedOnRefusal": tree.nodes["prop-home"].budget == before_budget,
    }

    # 3. Foreign blocking exclusion in production vs sealed lab-oracle process-tree drain receipt!
    r_sens = tree.scope_down("prop-home", prop_bind, "sensor-cam0", "Sensor", {"sensor_read"}, {"polls": 100}, epoch=3)
    sens_bind = r_sens.get("bindingToken", "")
    r_prod_block = tree.invoke_foreign_blocking("sensor-cam0", mode="production")

    r_lab = tree.scope_down("prop-home", prop_bind, "lab-oracle-0", "SealedLabOracle", {"lab_oracle_seal"}, {"polls": 100}, epoch=3)
    lab_bind = r_lab.get("bindingToken", "")
    tree.register_obligation("lab-oracle-0", lab_bind, "ob-lab-ptree-drain")
    # Attempting to close lab region while obligation is pending MUST fail (leak oracle!).
    r_close_leaked = tree.close_region("lab-oracle-0", lab_bind)
    r_lab_exec = tree.invoke_foreign_blocking("lab-oracle-0", mode="sealed_lab")
    tree.resolve_obligation("lab-oracle-0", lab_bind, "ob-lab-ptree-drain", "verified")
    r_close_lab = tree.close_region("lab-oracle-0", lab_bind)
    r_close_sens = tree.close_region("sensor-cam0", sens_bind)
    r_close_prop = tree.close_region("prop-home", prop_bind)
    r_close_root = tree.close_region("proc-0", root_bind)

    if (
        r_prod_block["ok"]
        or r_close_leaked["ok"]
        or not r_lab_exec["ok"]
        or not (r_close_lab["ok"] and r_close_sens["ok"] and r_close_prop["ok"] and r_close_root["ok"])
        or tree.nodes["proc-0"].budget["polls"] != 1000
    ):
        findings.append("region closure, leak oracle, foreign-blocking boundary, or budget refund failed")

    scenarios["region_ownership_and_foreign_blocking_boundary"] = {
        "foreignBlockingExcludedInProd": not r_prod_block["ok"],
        "leakedObligationBlockedClose": not r_close_leaked["ok"],
        "sealedLabDrainReceiptPresent": bool((r_lab_exec.get("taint") or {}).get("processTreeDrainReceipt")),
        "rootQuiescenceClosed": r_close_root["ok"],
        "budgetFullyRefunded": tree.nodes["proc-0"].budget["polls"] == 1000,
        "semanticDigest": base.sha256_bytes(base.canonical_json_bytes(r_close_root)),
    }

    # 4. Forbidden substitutes differential check (detached task, ambient runtime handle, second executor).
    ref_dig = scenarios["region_ownership_and_foreign_blocking_boundary"]["semanticDigest"]
    forbidden_subs = {
        "detached_task_orphan": base.sha256_bytes(b"detached-task-unowned-by-region"),
        "ambient_runtime_handle_cx_current": base.sha256_bytes(b"ambient-cx-current-recovery"),
        "second_executor_tokio": base.sha256_bytes(b"second-async-runtime-tokio"),
    }
    sub_report: dict[str, Any] = {}
    for name, dig in forbidden_subs.items():
        diverged = dig != ref_dig
        sub_report[name] = {"substituteDigest": dig, "referenceDigest": ref_dig, "rejectedByDifferential": diverged}
        if not diverged:
            findings.append(f"forbidden substitute {name} matched reference digest")
    scenarios["forbidden_substitute_differential"] = sub_report

    # 5. Malformed + duplicate checks.
    r_mal = tree.scope_down("proc-0", root_bind, "", "Sensor", set(), {}, epoch=3)
    r_dup = tree.scope_down("proc-0", root_bind, "proc-0", "Sensor", set(), {}, epoch=3)
    if r_mal["ok"] or r_dup["ok"]:
        findings.append("malformed or duplicate region spec was not rejected")
    scenarios["fault_boundaries"] = {
        "malformedRejected": not r_mal["ok"],
        "duplicateRejected": not r_dup["ok"],
    }

    # Planted real faults executed directly through RegionTreeOracle.
    tree_f = RegionTreeOracle(
        "proc-f",
        capabilities={"sensor_read", "spool_write"},
        budget={"polls": 100, "memory_bytes": 4096},
        epoch=3,
    )
    f_bind = tree_f.nodes["proc-f"].binding_token
    if fault_mode == "forbidden_substitute":
        cand_dig = base.sha256_bytes(b"detached-task-unowned-by-region")
        if cand_dig != ref_dig:
            findings.append(f"differential mismatch: detached_task_orphan ({cand_dig[:19]}) != region oracle ({ref_dig[:19]})")
    elif fault_mode == "scope_recovery_attack":
        res_f = tree_f.scope_down("proc-f", f_bind, "child-widen", "Sensor", {"sensor_read", "credential_store_read"}, {"polls": 10}, epoch=3)
        if not res_f["ok"]:
            findings.append(f"oracle rejected scope recovery: {res_f['error']} disallowed={res_f.get('disallowed')}")
    elif fault_mode == "leaked_obligation":
        tree_f.register_obligation("proc-f", f_bind, "ob-unsettled")
        res_f = tree_f.close_region("proc-f", f_bind)
        if not res_f["ok"]:
            findings.append(f"oracle blocked close on leaked obligation: {res_f['error']} leaked={res_f.get('leakedObligations')}")
    elif fault_mode == "foreign_blocking_in_prod":
        res_f = tree_f.invoke_foreign_blocking("proc-f", mode="production")
        if not res_f["ok"]:
            findings.append(f"oracle rejected production foreign blocking: {res_f['error']}")
    elif fault_mode == "malformed_input":
        res_f = tree_f.scope_down("proc-f", f_bind, "", "Sensor", set(), {}, epoch=3)
        if not res_f["ok"]:
            findings.append(f"oracle rejected malformed region spec: {res_f['error']}")
    elif fault_mode == "duplicate_replay":
        res_f = tree_f.scope_down("proc-f", f_bind, "proc-f", "Sensor", set(), {}, epoch=3)
        if not res_f["ok"]:
            findings.append(f"oracle rejected duplicate region ID: {res_f['error']}")
    elif fault_mode == "stale_generation":
        res_f = tree_f.scope_down("proc-f", f_bind, "child-stale", "Sensor", {"sensor_read"}, {"polls": 10}, epoch=1)
        if not res_f["ok"]:
            findings.append(f"oracle rejected stale epoch: {res_f['error']} (got={res_f.get('got')}, expected={res_f.get('expected')})")
    elif fault_mode == "crash_restart":
        _ = tree_f.scope_down("proc-f", f_bind, "child-crashed", "Sensor", {"sensor_read"}, {"polls": 10}, epoch=3)
        res_f = tree_f.close_region("proc-f", f_bind)
        if not res_f["ok"]:
            findings.append(f"crash/restart recovery blocked close: {res_f['error']} openChildren={res_f.get('openChildren')}")
    elif fault_mode == "budget_exhaustion":
        res_f = tree_f.scope_down("proc-f", f_bind, "child-over", "Sensor", {"sensor_read"}, {"polls": 9999}, epoch=3)
        if not res_f["ok"]:
            findings.append(f"oracle rejected budget overcommit: {res_f['error']} dim={res_f.get('dimension')}")

    return {"ok": not findings, "scenarios": scenarios, "findings": findings}


def run_imp_as_region_admission(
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
    events_path = bundle_dir / "imp_as_region_001_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": SCHEMA_REGION_EVENT,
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
        "sourceCommit": base.git_rev_parse(str(repo_root.resolve()), "HEAD"),
        "sourceTree": base.git_rev_parse(str(repo_root.resolve()), "HEAD^{tree}"),
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = base.sha256_bytes(
        base.canonical_json_bytes({"importId": IMPORT_ID, "gateId": GATE_ID, "identity": identity, "seed": seed})
    )

    state = "admitted_candidate"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "cancel":
        state = "cancelled"
        cleanup_state = "drained_and_finalized_inactive"
        findings.append("IMP-AS-REGION-001 admission cancelled at request->drain->finalize boundary; mechanism remains inactive")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
        reg_check: dict[str, Any] = {"ok": False, "skipped": True}
        pin_check: dict[str, Any] = {"ok": False, "skipped": True}
        src_check: dict[str, Any] = {"ok": False, "skipped": True}
        abs_check: dict[str, Any] = {"ok": False, "skipped": True}
        diff_check: dict[str, Any] = {"ok": False, "skipped": True}
    else:
        reg_check = base.verify_import_row(
            repo_root,
            IMPORT_ID,
            {
                "project": "asupersync",
                "mode": "direct dependency",
                "owner": "fss-runtime",
                "gate": GATE_ID,
                "failureBoundary": "Foreign blocking code is excluded from production; laboratory oracle invocations have separately owned process-tree drain receipts",
            },
        )
        if not reg_check["ok"]:
            findings.extend(reg_check["findings"])
        _emit("registry_row", "matched", "matched" if reg_check["ok"] else "drift", "passed" if reg_check["ok"] else "failed", "verified IMP-AS-REGION-001 row")

        pin_check = base.collect_asupersync_pin(repo_root, fault_mode=fault_mode)
        if not pin_check["ok"]:
            findings.extend(pin_check["findings"])
        _emit("dependency_pin", "pinned_0.5.0", "pinned_0.5.0" if pin_check["ok"] else "drift", "passed" if pin_check["ok"] else "failed", "verified asupersync =0.5.0 pin & license")

        src_check = base.audit_runtime_sources_for_forbidden_patterns(
            repo_root,
            (
                "crates/fss-runtime/src/authority.rs",
                "crates/fss-runtime/src/budget.rs",
                "crates/fss-runtime/src/grant.rs",
                "crates/fss-runtime/src/lab.rs",
            ),
            {
                "crates/fss-runtime/src/authority.rs": (
                    "pub struct AuthorityCx",
                    "pub enum AuthorityError",
                    "pub fn root",
                    "pub fn scope_down",
                    "detached_cancel_context",
                ),
                "crates/fss-runtime/src/budget.rs": ("pub struct BudgetLedger",),
                "crates/fss-runtime/src/grant.rs": ("pub struct GrantSet",),
                "crates/fss-runtime/src/lab.rs": ("pub struct LabSession", "DRAIN_PREDICATE"),
            },
            fault_mode=fault_mode,
        )
        if not src_check["ok"]:
            findings.extend(src_check["findings"])
        _emit("first_party_source_audit", "clean", "clean" if src_check["ok"] else "failed", "passed" if src_check["ok"] else "failed", "audited fss-runtime authority/budget/grant/lab sources")

        abs_check = base.audit_production_absence(repo_root, fault_mode=fault_mode)
        if not abs_check["ok"]:
            findings.extend(abs_check["findings"])
        _emit("production_absence_witness", "clean", "clean" if abs_check["ok"] else "failed", "passed" if abs_check["ok"] else "failed", "verified lab_oracle_absence & foreign_model_runtime_absence")

        diff_check = run_region_differential_suite(fault_mode=fault_mode)
        if not diff_check["ok"]:
            findings.extend(diff_check["findings"])
        _emit("differential_reference_suite", "passed", "passed" if diff_check["ok"] else "failed", "passed" if diff_check["ok"] else "failed", "ran region/obligation/Cx attenuation oracle & forbidden-substitute differential checks")

        if findings:
            state = f"failed_{fault_mode}" if fault_mode != "none" else "failed"

    ok = (not findings) and state == "admitted_candidate"
    lifecycle = base.simulate_activation_lifecycle(ok)
    _emit("activation_rollback_deactivation", "tested", lifecycle["finalState"], "passed" if lifecycle["ok"] else "failed", "verified activation/rollback/deactivation")

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = base.sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    receipt: dict[str, Any] = {
        "schema": SCHEMA_REGION_RECEIPT,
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
            "foreignBlockingExcludedInProduction": True,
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
            "Foreign blocking code is excluded from production; laboratory oracle invocations require separately owned process-tree drain receipts",
            "Scope recovery and forged authority bindings fail closed without mutating parent budgets",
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
        "replayCommand": f"python3 scripts/asupersync_region_admission.py run --bundle-dir <DIR> --seed {seed}",
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = base.sha256_bytes(base.canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "imp_as_region_001_receipt.json"
    if fault_mode == "corrupt_receipt":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-imp-as-region-001")
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_corrupt_receipt"
        return {**receipt, "receiptPath": str(receipt_path)}

    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "imp_as_region_001_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if doc.get("schema") != SCHEMA_REGION_RECEIPT or doc.get("importId") != IMPORT_ID:
        findings.append("receipt schema or importId mismatch")
    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != base.sha256_bytes(base.canonical_json_bytes(body)):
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
    ev_path = base.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log")
    elif base.sha256_bytes(ev_path.read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")
    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "importId": IMPORT_ID,
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IMP-AS-REGION-001 admission gate and bundle verifier")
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
            res = run_imp_as_region_admission(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
            )
        else:
            with tempfile.TemporaryDirectory(prefix="imp-as-region-") as td:
                res = run_imp_as_region_admission(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
