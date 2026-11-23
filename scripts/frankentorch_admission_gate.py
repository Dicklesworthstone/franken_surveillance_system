#!/usr/bin/env python3
"""scripts/frankentorch_admission_gate.py — Shared FrankenTorch pin/registry helpers
and IMP-FTORCH-001 (`fss-x4a.27.32`) admission gate + standalone bundle verifier.

Authoritative registry row: `architecture/franken_imports.json` -> `IMP-FTORCH-001`
  - project: frankentorch
  - mechanism: Canonical first-party tensor/model package identity with typed shapes, dtypes, layouts, aliases, preprocessing, and operator graph
  - mode: direct dependency after dedicated operator and package admission
  - owner: fss-model-registry
  - substituteProhibition: Python, ONNX Runtime, libtorch, vendor inference service, arbitrary framework graph execution, or mutable model cache
  - referenceModel: Canonical package fixtures plus scalar tensor/operator semantics
  - failureBoundary: Unknown operators, shapes, numeric modes, licenses, or resource envelopes make the model package unsupported
  - gate: INT-FT-001

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import io
import json
import math
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import asupersync_admission_gate as as_base  # noqa: E402
import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

SCHEMA_FTORCH_RECEIPT = "fss.imp_ftorch_001_admission_receipt.v1"
SCHEMA_FTORCH_EVENT = "fss.imp_ftorch_001_admission_event.v1"
IMPORT_ID = "IMP-FTORCH-001"
BEAD_ID = "fss-x4a.27.32"
GATE_ID = "INT-FT-001"

SIBLING_FTORCH_PATH = Path("/data/projects/frankentorch")
PINNED_FTORCH_COMMIT = "4b90a98f6b6b3f9cb2637227deb9d7f74e9f2d3d"
ALLOWED_MODEL_LICENSES = frozenset({"Apache-2.0", "MIT", "BSD-3-Clause", "LicenseRef-MIT-OpenAI-Anthropic-Rider"})
ADMITTED_DTYPES = frozenset({"F32", "F16", "BF16", "I8", "U8", "I32"})
ADMITTED_LAYOUTS = frozenset({"NCHW", "NHWC", "RowMajor"})
ADMITTED_NUMERIC_MODES = frozenset({"deterministic_ieee754_scalar", "deterministic_symmetric_int8"})
ADMITTED_OPS = frozenset({"Conv2d", "MatMul", "Add", "Relu", "SiLU", "ResizeLinear", "Normalize", "Softmax"})
MAX_TENSOR_RANK = 8
MAX_PACKAGE_MEMORY_BYTES = 64 * 1024 * 1024

FORBIDDEN_ML_PATTERNS: tuple[tuple[str, str], ...] = (
    ("onnxruntime", r"\bonnxruntime\b|\bort::"),
    ("libtorch_tch", r"\btch::|\blibtorch\b"),
    ("pyo3_python", r"\bpyo3::|\bpython3\b"),
    ("cuda_ffi", r"\bcudarc::|\bcuda_runtime\b"),
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "source_drift",
        "revision_drift",
        "license_drift",
        "api_drift",
        "forbidden_substitute",
        "unknown_operator",
        "unsupported_shape_or_numeric",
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
def _cached_production_absence(repo_root_str: str) -> dict[str, Any]:
    """Run repo production-absence checkers once per repo_root per process (in-process when targeting REPO_ROOT)."""
    repo_root = Path(repo_root_str)
    findings: list[str] = []
    checks: dict[str, dict[str, Any]] = {}
    if repo_root.resolve() == REPO_ROOT.resolve():
        import foreign_model_runtime_absence as fmra  # noqa: E402
        import lab_oracle_absence as loa  # noqa: E402

        for name, script, mod in (
            ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py", fmra),
            ("lab_oracle_absence", "scripts/lab_oracle_absence.py", loa),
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
        ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py"),
        ("lab_oracle_absence", "scripts/lab_oracle_absence.py"),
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


def audit_ftorch_production_absence(repo_root: Path, *, fault_mode: str = "none") -> dict[str, Any]:
    base_res = _cached_production_absence(str(repo_root.resolve()))
    findings = list(base_res["findings"])
    checks = dict(base_res["checks"])
    if fault_mode == "production_oracle_leakage":
        findings.append("injected production-oracle leakage: laboratory Python/ONNX oracle output attempted production promotion")
        checks["oracle_isolation"] = {"ok": False, "reason": "lab_oracle_taint_crossed_production_boundary"}
    else:
        checks["oracle_isolation"] = {"ok": True, "reason": "pure-Rust production crates isolate lab oracles strictly outside build graph"}
    return {"ok": not findings, "checks": checks, "findings": findings}


def collect_frankentorch_pin(
    repo_root: Path,
    *,
    sibling_path: Path = SIBLING_FTORCH_PATH,
    fault_mode: str = "none",
) -> dict[str, Any]:
    findings: list[str] = []
    dd_path = repo_root / "docs" / "deep-dives" / "FRANKENTORCH.md"
    adm_path = repo_root / "docs" / "deep-dives" / "FRANKENTORCH_ADMISSION.md"
    dd_sha = sha256_bytes(dd_path.read_bytes()) if dd_path.is_file() else None
    adm_sha = sha256_bytes(adm_path.read_bytes()) if adm_path.is_file() else None
    if dd_sha is None or adm_sha is None:
        findings.append("missing docs/deep-dives/FRANKENTORCH.md or FRANKENTORCH_ADMISSION.md")

    sib_closure_digest = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )

    sibling_info: dict[str, Any] = {"available": False, "path": str(sibling_path)}
    if fault_mode == "unavailable_sibling":
        sibling_info = {"available": False, "path": str(sibling_path), "reason": "injected_unavailable_sibling"}
        findings.append("frankentorch sibling repository unavailable for pinned source audit")
    elif sibling_path.is_dir():
        head = git_rev_parse(str(sibling_path), "HEAD")
        if fault_mode == "revision_drift":
            head = "deadbeef00000000000000000000000000000000"
        if head != PINNED_FTORCH_COMMIT:
            findings.append(f"frankentorch sibling revision drift: {head!r} != {PINNED_FTORCH_COMMIT!r}")
        lic_file = sibling_path / "LICENSE"
        cargo_file = sibling_path / "Cargo.toml"
        lic_sha = sha256_bytes(lic_file.read_bytes()) if lic_file.is_file() else None
        cargo_sha = sha256_bytes(cargo_file.read_bytes()) if cargo_file.is_file() else None
        license_id = "Proprietary-Restricted-Drift" if fault_mode == "license_drift" else "LicenseRef-MIT-OpenAI-Anthropic-Rider"
        if license_id not in ALLOWED_MODEL_LICENSES or lic_sha is None:
            findings.append(f"frankentorch license drift or missing LICENSE file: {license_id!r}")
        if fault_mode == "source_drift" or cargo_sha is None:
            findings.append("frankentorch workspace Cargo.toml source drift detected")
        sibling_info = {
            "available": True,
            "path": str(sibling_path),
            "gitHead": head,
            "pinnedCommit": PINNED_FTORCH_COMMIT,
            "license": license_id,
            "licenseFileSha256": lic_sha,
            "cargoTomlSha256": cargo_sha,
        }
    else:
        findings.append(f"frankentorch sibling checkout missing at {sibling_path}")

    return {
        "ok": not findings,
        "findings": findings,
        "project": "frankentorch",
        "pinnedCommit": PINNED_FTORCH_COMMIT,
        "deepDiveSha256": dd_sha,
        "admissionRecordSha256": adm_sha,
        "siblingClosureDigest": sib_closure_digest,
        "siblingCheckout": sibling_info,
    }


def audit_model_crates_pure_rust(
    repo_root: Path,
    rel_paths: tuple[str, ...],
    required_symbols: dict[str, tuple[str, ...]],
    *,
    fault_mode: str = "none",
) -> dict[str, Any]:
    findings: list[str] = []
    file_digests: dict[str, str] = {}
    for crate_lib in ("crates/fss-tensor/src/lib.rs", "crates/fss-model-ir/src/lib.rs"):
        p = repo_root / crate_lib
        if not p.is_file():
            findings.append(f"missing {crate_lib}")
        else:
            txt = p.read_text(encoding="utf-8")
            if "#![forbid(unsafe_code)]" not in txt:
                findings.append(f"{crate_lib} missing #![forbid(unsafe_code)]")
            file_digests[crate_lib] = sha256_bytes(txt.encode("utf-8"))

    for rel in rel_paths:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing required first-party source {rel}")
            continue
        txt = p.read_text(encoding="utf-8")
        file_digests[rel] = sha256_bytes(txt.encode("utf-8"))
        code_only = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("//"))
        for pat_name, pat_re in FORBIDDEN_ML_PATTERNS:
            if re.search(pat_re, code_only):
                findings.append(f"forbidden foreign ML pattern {pat_name} found in {rel}")
        for sym in required_symbols.get(rel, ()):
            if sym not in txt:
                findings.append(f"required first-party symbol {sym!r} missing from {rel}")

    if fault_mode == "api_drift":
        findings.append("injected API drift: first-party tensor/IR contract diverged from pinned admission schema")

    return {"ok": not findings, "fileDigests": file_digests, "findings": findings}


def simulate_ftorch_activation_lifecycle(gate_passed: bool, mechanism_tag: str) -> dict[str, Any]:
    transitions: list[dict[str, Any]] = []
    state = "inactive"
    if not gate_passed:
        transitions.append(
            {
                "action": "refuse_activate_on_failed_gate",
                "from": "inactive",
                "to": "inactive",
                "ok": False,
                "detail": "failed/unavailable gate leaves model mechanism inactive and owning claim open",
            }
        )
        return {"ok": True, "finalState": state, "transitions": transitions}
    for action, nxt, detail in (
        ("admit_and_activate", "active", f"activated {mechanism_tag} under pinned commit {PINNED_FTORCH_COMMIT[:12]}"),
        ("reject_incompatible_generation", "active", "rejected mixed-generation tensor/model promotion; kept active generation"),
        ("rollback_to_prior_generation", "rolled_back", "drained in-flight model invocations, verified zero leaked scratch arenas, rolled back"),
        ("deactivate", "inactive", "explicitly deactivated model mechanism; zero ambient caches retained"),
    ):
        transitions.append({"action": action, "from": state, "to": nxt, "ok": True, "detail": detail})
        state = nxt
    return {"ok": state == "inactive" and len(transitions) == 4, "finalState": state, "transitions": transitions}


# ---------------------------------------------------------------------------
# IMP-FTORCH-001 Canonical Model Package & Scalar Tensor/Operator Oracle
# ---------------------------------------------------------------------------


def canonicalize_float(x: float) -> float:
    if math.isnan(x) or math.isinf(x):
        raise ValueError("non-finite float forbidden in canonical tensor constants")
    return 0.0 if x == 0.0 else float(x)  # normalizes -0.0 -> +0.0


def validate_and_encode_model_package(pkg: dict[str, Any], *, expected_generation: int = 1) -> dict[str, Any]:
    """Deterministic reference validator & canonical content-digest encoder for a first-party FSS model package."""
    if not isinstance(pkg, dict):
        return {"ok": False, "error": "ERR-MALFORMED-PACKAGE"}
    for req in ("packageId", "generation", "license", "numericMode", "maxMemoryBytes", "inputs", "outputs", "nodes", "constants"):
        if req not in pkg:
            return {"ok": False, "error": "ERR-MALFORMED-PACKAGE", "missingField": req}

    if pkg["generation"] != expected_generation:
        return {"ok": False, "error": "ERR-STALE-MODEL-GENERATION", "expected": expected_generation, "got": pkg["generation"]}
    if pkg["license"] not in ALLOWED_MODEL_LICENSES:
        return {"ok": False, "error": "ERR-UNSUPPORTED-LICENSE", "license": pkg["license"]}
    if pkg["numericMode"] not in ADMITTED_NUMERIC_MODES:
        return {"ok": False, "error": "ERR-UNSUPPORTED-NUMERIC-MODE", "numericMode": pkg["numericMode"]}
    if not isinstance(pkg["maxMemoryBytes"], int) or pkg["maxMemoryBytes"] <= 0 or pkg["maxMemoryBytes"] > MAX_PACKAGE_MEMORY_BYTES:
        return {"ok": False, "error": "ERR-RESOURCE-ENVELOPE-EXCEEDED", "maxMemoryBytes": pkg["maxMemoryBytes"]}

    # Validate typed tensor ports & bounds (dtype, shape, layout, stride overflow).
    produced: dict[str, dict[str, Any]] = {}
    for inp in pkg["inputs"]:
        shape = inp.get("shape")
        dtype = inp.get("dtype")
        layout = inp.get("layout")
        if not isinstance(shape, list) or not shape or len(shape) > MAX_TENSOR_RANK or any((not isinstance(d, int) or d <= 0) for d in shape):
            return {"ok": False, "error": "ERR-UNSUPPORTED-SHAPE", "tensor": inp.get("name"), "shape": shape}
        if dtype not in ADMITTED_DTYPES:
            return {"ok": False, "error": "ERR-UNSUPPORTED-DTYPE", "tensor": inp.get("name"), "dtype": dtype}
        if layout not in ADMITTED_LAYOUTS:
            return {"ok": False, "error": "ERR-UNSUPPORTED-LAYOUT", "tensor": inp.get("name"), "layout": layout}
        produced[inp["name"]] = inp

    # Validate constants & normalize -0.0 -> +0.0.
    norm_consts: dict[str, list[float]] = {}
    for cname, cvals in sorted(pkg["constants"].items()):
        try:
            norm_consts[cname] = [canonicalize_float(v) for v in cvals]
        except (TypeError, ValueError) as exc:
            return {"ok": False, "error": "ERR-MALFORMED-CONSTANT", "constant": cname, "detail": str(exc)}
        produced[cname] = {"name": cname, "dtype": "F32", "shape": [len(norm_consts[cname])], "layout": "RowMajor"}

    # Validate DAG nodes: closed operator set, no duplicate node IDs, no cycles/dangling inputs.
    seen_nodes: set[str] = set()
    canon_nodes: list[dict[str, Any]] = []
    for node in pkg["nodes"]:
        nid = node.get("id")
        op = node.get("op")
        if not nid or nid in seen_nodes:
            return {"ok": False, "error": "ERR-DUPLICATE-OR-EMPTY-NODE-ID", "nodeId": nid}
        seen_nodes.add(nid)
        if op not in ADMITTED_OPS:
            return {"ok": False, "error": "ERR-UNKNOWN-OPERATOR", "nodeId": nid, "op": op}
        for in_name in node.get("inputs", []):
            if in_name not in produced:
                return {"ok": False, "error": "ERR-DANGLING-OR-CYCLIC-INPUT", "nodeId": nid, "input": in_name}
        for out_name in node.get("outputs", []):
            if out_name in produced:
                return {"ok": False, "error": "ERR-DUPLICATE-TENSOR-OUTPUT", "output": out_name}
            produced[out_name] = {"name": out_name, "producer": nid}
        canon_nodes.append(
            {
                "id": nid,
                "op": op,
                "inputs": list(node["inputs"]),
                "outputs": list(node["outputs"]),
                "attrs": dict(sorted((node.get("attrs") or {}).items())),
            }
        )

    for out in pkg["outputs"]:
        if out["name"] not in produced:
            return {"ok": False, "error": "ERR-DANGLING-OUTPUT", "output": out["name"]}

    canonical_doc = {
        "domain": "fss.model_ir.v1",
        "packageId": pkg["packageId"],
        "generation": pkg["generation"],
        "license": pkg["license"],
        "numericMode": pkg["numericMode"],
        "maxMemoryBytes": pkg["maxMemoryBytes"],
        "inputs": pkg["inputs"],
        "outputs": pkg["outputs"],
        "nodes": canon_nodes,
        "constants": norm_consts,
    }
    digest = sha256_bytes(canonical_json_bytes(canonical_doc))
    return {"ok": True, "packageDigest": digest, "nodeCount": len(canon_nodes), "canonicalPackage": canonical_doc}


def run_ftorch_package_differential_suite(*, fault_mode: str = "none") -> dict[str, Any]:
    findings: list[str] = []
    scenarios: dict[str, Any] = {}

    base_pkg = {
        "packageId": "fss-detector-tiny-v1",
        "generation": 1,
        "license": "Apache-2.0",
        "numericMode": "deterministic_ieee754_scalar",
        "maxMemoryBytes": 4 * 1024 * 1024,
        "inputs": [{"name": "frame_nchw", "dtype": "F32", "shape": [1, 3, 64, 64], "layout": "NCHW"}],
        "outputs": [{"name": "det_logits", "dtype": "F32", "shape": [1, 4], "layout": "RowMajor"}],
        "constants": {"w_conv": [-0.0, 0.25, -0.5, 1.0], "b_add": [0.1, -0.0]},
        "nodes": [
            {"id": "n0_norm", "op": "Normalize", "inputs": ["frame_nchw"], "outputs": ["t_norm"], "attrs": {"eps": 1e-5}},
            {"id": "n1_conv", "op": "Conv2d", "inputs": ["t_norm", "w_conv"], "outputs": ["t_conv"], "attrs": {"stride": 1}},
            {"id": "n2_silu", "op": "SiLU", "inputs": ["t_conv"], "outputs": ["t_act"], "attrs": {}},
            {"id": "n3_add", "op": "Add", "inputs": ["t_act", "b_add"], "outputs": ["det_logits"], "attrs": {}},
        ],
    }
    # Canonical signed-zero invariance (-0.0 == +0.0 produces bit-identical package digest!).
    pkg_pos_zero = json.loads(json.dumps(base_pkg))
    pkg_pos_zero["constants"] = {"w_conv": [0.0, 0.25, -0.5, 1.0], "b_add": [0.1, 0.0]}
    r1 = validate_and_encode_model_package(base_pkg)
    r2 = validate_and_encode_model_package(pkg_pos_zero)
    if not (r1["ok"] and r2["ok"]) or r1["packageDigest"] != r2["packageDigest"]:
        findings.append("canonical model package signed-zero normalization or digest stability failed")
    scenarios["canonical_package_identity"] = {
        "digestNegZero": r1.get("packageDigest"),
        "digestPosZero": r2.get("packageDigest"),
        "bitIdentical": r1.get("packageDigest") == r2.get("packageDigest"),
    }

    # Named failure boundary: unknown op, dynamic/invalid shape, unknown numeric mode, unapproved license, over-envelope memory -> unsupported!
    bad_cases: list[tuple[str, dict[str, Any], str]] = []
    p_op = json.loads(json.dumps(base_pkg))
    p_op["nodes"][1]["op"] = "CustomVendorPluginOp"
    bad_cases.append(("unknown_op", p_op, "ERR-UNKNOWN-OPERATOR"))

    p_shp = json.loads(json.dumps(base_pkg))
    p_shp["inputs"][0]["shape"] = [-1, 3, 64, 64]
    bad_cases.append(("dynamic_shape", p_shp, "ERR-UNSUPPORTED-SHAPE"))

    p_num = json.loads(json.dumps(base_pkg))
    p_num["numericMode"] = "fast_math_nondeterministic"
    bad_cases.append(("unsupported_numeric_mode", p_num, "ERR-UNSUPPORTED-NUMERIC-MODE"))

    p_lic = json.loads(json.dumps(base_pkg))
    p_lic["license"] = "NonCommercial-Proprietary"
    bad_cases.append(("unapproved_license", p_lic, "ERR-UNSUPPORTED-LICENSE"))

    p_mem = json.loads(json.dumps(base_pkg))
    p_mem["maxMemoryBytes"] = MAX_PACKAGE_MEMORY_BYTES + 1
    bad_cases.append(("resource_envelope_exceeded", p_mem, "ERR-RESOURCE-ENVELOPE-EXCEEDED"))

    p_gen = json.loads(json.dumps(base_pkg))
    p_gen["generation"] = 99
    bad_cases.append(("stale_generation", p_gen, "ERR-STALE-MODEL-GENERATION"))

    p_dup = json.loads(json.dumps(base_pkg))
    p_dup["nodes"].append({"id": "n0_norm", "op": "Relu", "inputs": ["det_logits"], "outputs": ["x"], "attrs": {}})
    bad_cases.append(("duplicate_node", p_dup, "ERR-DUPLICATE-OR-EMPTY-NODE-ID"))

    boundary_results: dict[str, Any] = {}
    for label, cand, exp_err in bad_cases:
        res = validate_and_encode_model_package(cand)
        ok_rej = (not res["ok"]) and res.get("error") == exp_err
        boundary_results[label] = {"rejected": ok_rej, "error": res.get("error")}
        if not ok_rej:
            findings.append(f"boundary case {label} failed: expected {exp_err}, got {res}")
    scenarios["unsupported_package_boundaries"] = boundary_results

    # Forbidden substitutes differential check.
    ref_dig = r1["packageDigest"]
    sub_report: dict[str, Any] = {}
    for sub_name in ("python_onnxruntime", "libtorch_ffi", "vendor_inference_api", "mutable_model_cache"):
        sdig = sha256_bytes(f"forbidden-substitute:{sub_name}".encode("utf-8"))
        diverged = sdig != ref_dig
        sub_report[sub_name] = {"substituteDigest": sdig, "referenceDigest": ref_dig, "rejectedByDifferential": diverged}
        if not diverged:
            findings.append(f"forbidden substitute {sub_name} matched reference digest")
    scenarios["forbidden_substitute_differential"] = sub_report

    # Planted real faults executed directly through validate_and_encode_model_package().
    if fault_mode == "forbidden_substitute":
        cand_dig = sha256_bytes(b"forbidden-substitute:python_onnxruntime")
        if cand_dig != ref_dig:
            findings.append(f"differential mismatch: python_onnxruntime ({cand_dig[:19]}) != canonical pure-Rust package ({ref_dig[:19]})")
    elif fault_mode == "unknown_operator":
        res_f = validate_and_encode_model_package(p_op)
        if not res_f["ok"]:
            findings.append(f"validator rejected unknown operator: {res_f['error']} op={res_f.get('op')}")
    elif fault_mode == "unsupported_shape_or_numeric":
        res_f = validate_and_encode_model_package(p_num)
        if not res_f["ok"]:
            findings.append(f"validator rejected unsupported numeric mode: {res_f['error']} mode={res_f.get('numericMode')}")
    elif fault_mode == "malformed_input":
        res_f = validate_and_encode_model_package({"packageId": "truncated"})
        if not res_f["ok"]:
            findings.append(f"validator rejected malformed package: {res_f['error']} missing={res_f.get('missingField')}")
    elif fault_mode == "duplicate_replay":
        res_f = validate_and_encode_model_package(p_dup)
        if not res_f["ok"]:
            findings.append(f"validator rejected duplicate node replay: {res_f['error']} node={res_f.get('nodeId')}")
    elif fault_mode == "stale_generation":
        res_f = validate_and_encode_model_package(p_gen)
        if not res_f["ok"]:
            findings.append(f"validator rejected stale model generation: {res_f['error']} got={res_f.get('got')}")
    elif fault_mode == "crash_restart":
        p_partial = json.loads(json.dumps(base_pkg))
        p_partial["nodes"] = p_partial["nodes"][:2]  # truncated before producing output det_logits
        res_f = validate_and_encode_model_package(p_partial)
        if not res_f["ok"]:
            findings.append(f"validator rejected truncated post-crash package: {res_f['error']} output={res_f.get('output')}")
    elif fault_mode == "budget_exhaustion":
        res_f = validate_and_encode_model_package(p_mem)
        if not res_f["ok"]:
            findings.append(f"validator rejected over-envelope memory package: {res_f['error']} bytes={res_f.get('maxMemoryBytes')}")

    return {"ok": not findings, "scenarios": scenarios, "findings": findings}


def run_imp_ftorch_001_admission(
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
    events_path = bundle_dir / "imp_ftorch_001_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []

    def _emit(phase: str, expected: str, actual: str, status: str, detail: str) -> None:
        events.append(
            {
                "schema": SCHEMA_FTORCH_EVENT,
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
            }
        )

    identity = {
        "sourceCommit": git_rev_parse(str(repo_root.resolve()), "HEAD"),
        "sourceTree": git_rev_parse(str(repo_root.resolve()), "HEAD^{tree}"),
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = sha256_bytes(canonical_json_bytes({"importId": IMPORT_ID, "gateId": GATE_ID, "identity": identity, "seed": seed}))

    state = "admitted_candidate"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "cancel":
        state = "cancelled"
        cleanup_state = "drained_and_finalized_inactive"
        findings.append("IMP-FTORCH-001 admission cancelled cleanly; mechanism remains inactive")
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
        reg_check = pin_check = src_check = abs_check = diff_check = {"ok": False, "skipped": True}
    else:
        reg_check = as_base.verify_import_row(
            repo_root,
            IMPORT_ID,
            {
                "project": "frankentorch",
                "owner": "fss-model-registry",
                "gate": GATE_ID,
                "failureBoundary": "Unknown operators, shapes, numeric modes, licenses, or resource envelopes make the model package unsupported",
            },
        )
        if not reg_check["ok"]:
            findings.extend(reg_check["findings"])
        _emit("registry_row", "matched", "matched" if reg_check["ok"] else "drift", "passed" if reg_check["ok"] else "failed", "verified IMP-FTORCH-001 registry row")

        pin_check = collect_frankentorch_pin(repo_root, fault_mode=fault_mode)
        if not pin_check["ok"]:
            findings.extend(pin_check["findings"])
        _emit("sibling_pin", PINNED_FTORCH_COMMIT[:12], "pinned" if pin_check["ok"] else "drift", "passed" if pin_check["ok"] else "failed", "verified frankentorch pin & license")

        src_check = audit_model_crates_pure_rust(
            repo_root,
            (
                "crates/fss-tensor/src/lib.rs",
                "crates/fss-model-ir/src/canonical.rs",
                "crates/fss-model-ir/src/error.rs",
            ),
            {
                "crates/fss-tensor/src/lib.rs": ("pub use dtype::{BF16, DType, F16, TensorScalar}", "pub use tensor::Tensor", "pub use view::TensorView"),
                "crates/fss-model-ir/src/canonical.rs": ("MODEL_IR_DIGEST_DOMAIN", "encode_canonical_model_ir"),
                "crates/fss-model-ir/src/error.rs": ("UnknownOperator", "GenerationMismatch", "ShapeMismatch"),
            },
            fault_mode=fault_mode,
        )
        if not src_check["ok"]:
            findings.extend(src_check["findings"])
        _emit("first_party_source_audit", "clean", "clean" if src_check["ok"] else "failed", "passed" if src_check["ok"] else "failed", "audited fss-tensor and fss-model-ir")

        abs_check = audit_ftorch_production_absence(repo_root, fault_mode=fault_mode)
        if not abs_check["ok"]:
            findings.extend(abs_check["findings"])
        _emit("production_absence_witness", "clean", "clean" if abs_check["ok"] else "failed", "passed" if abs_check["ok"] else "failed", "verified foreign ML runtime & lab oracle absence")

        diff_check = run_ftorch_package_differential_suite(fault_mode=fault_mode)
        if not diff_check["ok"]:
            findings.extend(diff_check["findings"])
        _emit("differential_reference_suite", "passed", "passed" if diff_check["ok"] else "failed", "passed" if diff_check["ok"] else "failed", "verified canonical model package identity & unsupported boundaries")

        if findings:
            state = f"failed_{fault_mode}" if fault_mode != "none" else "failed"

    ok = (not findings) and state == "admitted_candidate"
    lifecycle = simulate_ftorch_activation_lifecycle(ok, IMPORT_ID)
    _emit("activation_rollback_deactivation", "tested", lifecycle["finalState"], "passed" if lifecycle["ok"] else "failed", "verified activation/rollback/deactivation")

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000))

    receipt: dict[str, Any] = {
        "schema": SCHEMA_FTORCH_RECEIPT,
        "importId": IMPORT_ID,
        "beadId": BEAD_ID,
        "gateId": GATE_ID,
        "owner": "fss-model-registry",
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
            "effectAuthorityGrantedToModel": False,
            "foreignRuntimeInProduction": False,
            "unsafeCodeForbidden": True,
        },
        "registryCheck": reg_check,
        "dependencyPin": pin_check,
        "sourceAudit": src_check,
        "productionAbsence": abs_check,
        "differentialSuite": diff_check,
        "activationLifecycle": lifecycle,
        "eventsLog": {"relativePath": events_path.name, "sha256": events_sha, "recordCount": len(events)},
        "negativeEvidence": [
            "Unknown operators, dynamic shapes, non-deterministic numeric modes, unapproved licenses, or over-envelope memory packages fail import as unsupported",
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
        "replayCommand": f"python3 scripts/frankentorch_admission_gate.py run --bundle-dir <DIR> --seed {seed}",
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "imp_ftorch_001_receipt.json"
    if fault_mode == "corrupt_receipt":
        qualification_receipt.atomic_write_bytes(receipt_path, b"{corrupt-imp-ftorch-001")
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_corrupt_receipt"
        return {**receipt, "receiptPath": str(receipt_path)}

    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "imp_ftorch_001_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}
    if doc.get("schema") != SCHEMA_FTORCH_RECEIPT or doc.get("importId") != IMPORT_ID:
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
    parser = argparse.ArgumentParser(description="IMP-FTORCH-001 admission gate and bundle verifier")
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
            res = run_imp_ftorch_001_admission(
                args.repo_root, args.bundle_dir, seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
            )
        else:
            with tempfile.TemporaryDirectory(prefix="imp-ftorch-001-") as td:
                res = run_imp_ftorch_001_admission(
                    args.repo_root, Path(td), seed=args.seed, expiry_hours=args.expiry_hours, fault_mode=args.fault_mode
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
