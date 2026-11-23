#!/usr/bin/env python3
"""DEP-INV-010 (fss-x4a.30.88.15): Enforce constitutional invariant
'optimization cannot expand authority'.

Authoritative machine contract:
  - Stable ID: `DEP-INV-010` — optimization cannot expand authority
  - Exact source contract (`DEPENDENCY_CONSTITUTION.md`):
      SIMD, accelerators, shared memory, memory mapping, direct I/O, and zero-copy paths
      are admitted only behind the same semantic interface and output digest as the safe
      scalar/reference implementation. They may reduce cost; they may not change evidence,
      ordering, tie-break, precision policy, or cancellation semantics without a new
      policy epoch.
  - Authoritative machine sources:
      * `architecture/dependency_constitution.json`
      * `docs/DEPENDENCY_CONSTITUTION.md` & root `DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependency_allowlist.toml`
      * `architecture/operation_cost_registry.toml` & `registries/OPERATION_COSTS.md`
      * `Cargo.toml`, `Cargo.lock`, `cargo metadata --locked --offline --all-features`
      * `crates/*/Cargo.toml`, `crates/*/src/**/*.rs`, `crates/*/build.rs`
      * Concrete optimization-gate & isolation modules (`crates/fss-core/src/experiment.rs`,
        `crates/fss-reference/src/image_kernels_simd.rs`,
        `crates/fss-model-ir/src/accelerator.rs`, `crates/fss-tensor/src/pyramid_accel.rs`)

Fails closed on any forbidden memory-map/direct-I/O/GPU/unsafe-SIMD crate, unsafe override,
raw `std::arch`/`core::arch`/mmap/shm_open/O_DIRECT bypass, authority-expanding accelerator
or SIMD module, missing operation-cost registry prerequisite, or constitution/policy/mirror
drift. Publishes 6 secret-redacted bundle files root-last via `qualification_receipt.atomic_write_bytes`
and verifies offline via `verify-bundle` using `qualification_receipt.safe_bundle_path`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_inv_010_optimization_authority_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_010_optimization_authority_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_010_optimization_authority_event.v1"
VERIFIER_GENERATION = "fss-dep-inv-010-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-010",
    "name": "optimization cannot expand authority",
    "beadId": "fss-x4a.30.88.15",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeCostRegistry": "architecture/operation_cost_registry.toml",
    "relatedContracts": ["FSS-123", "FSS-196", "FSS-198", "MODEL-ACCEL-001", "MODEL-INV-009", "DOC-054"],
}

EXPECTED_HEADING = "### `DEP-INV-010` — optimization cannot expand authority"
EXPECTED_NORMATIVE_SNIPPETS = (
    "SIMD, accelerators, shared memory, memory mapping, direct I/O, and zero-copy paths are admitted only behind the same semantic interface and output digest as the safe scalar/reference implementation.",
    "They may reduce cost; they may not change evidence, ordering, tie-break, precision policy, or cancellation semantics without a new policy epoch.",
)

FORBIDDEN_OPT_CRATES = frozenset({
    "memmap",
    "memmap2",
    "io-uring",
    "tokio-uring",
    "monoio",
    "glommio",
    "cudarc",
    "cuda-sys",
    "cudnn-sys",
    "tensorrt-sys",
    "opencl3",
    "ocl",
    "wgpu",
    "vulkano",
    "packed_simd",
    "packed_simd_2",
    "wide",
    "pulp",
    "simdeez",
    "rayon",
    "rayon-core",
    "ndarray-linalg",
    "blas-src",
    "openblas-src",
    "intel-mkl-src",
    "ort",
    "onnxruntime",
    "tch",
    "torch-sys",
    "ncnn",
})

REQUIRED_OPTIMIZATION_MODULES: tuple[tuple[str, str], ...] = (
    ("FSS-196", "crates/fss-core/src/experiment.rs"),
    ("FSS-123", "crates/fss-reference/src/image_kernels_simd.rs"),
    ("MODEL-ACCEL-001", "crates/fss-model-ir/src/accelerator.rs"),
    ("DOC-054", "crates/fss-tensor/src/pyramid_accel.rs"),
)

# Forbidden ambient authority constructs inside pure optimization/accelerator modules.
OPT_AUTHORITY_EXPANSION_RE = re.compile(
    r"\b(?:std::process::Command|Command::new|std::net::|TcpStream|UdpSocket|TcpListener|"
    r"std::fs::OpenOptions|std::fs::File|std::env::var|TwoPhaseEffectCoordinator|"
    r"EffectCoordinator|dispatch_effect|commit_effect)\b"
)

# Workspace-wide production Rust patterns that indicate unsafe/unbounded optimization bypasses.
PROD_OPT_BYPASS_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "ERR-DEP-INV-010-UNSAFE-OPT-001",
        "raw_cpu_arch_intrinsics",
        re.compile(r"\b(?:std|core)::arch::"),
    ),
    (
        "ERR-DEP-INV-010-MMAP-DIRECTIO-001",
        "raw_mmap_shm_or_direct_io",
        re.compile(r"\b(?:nix::sys::mman|libc::mmap|libc::shm_open|O_DIRECT|memmap2::|memmap::)\b"),
    ),
    (
        "ERR-DEP-INV-010-UNSAFE-OPT-001",
        "allow_unsafe_override",
        re.compile(r"#!?\s*\[\s*allow\s*\([^)]*unsafe_code"),
    ),
    (
        "ERR-DEP-INV-010-FFI-ACCEL-001",
        "dynamic_loading_or_extern_c",
        re.compile(r'\b(?:libloading|dlopen|dlsym|LoadLibrary)\b|\bextern\s+"C"\s*\{'),
    ),
)

BUILD_NATIVE_OPT_RE = re.compile(
    r'(?:println!\s*\(\s*"cargo:(?:rustc-link-lib|rustc-link-search)|cc::Build|bindgen|pkg_config|cmake|autotools)'
)

REQUIRED_COST_VECTOR_KEYS = frozenset({"latency_ms", "cpu_millis", "bytes", "accelerator_millis"})

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_digest(hex_digest: str) -> str:
    return f"sha256:{hex_digest}"


def redact_text(value: str) -> str:
    out = value
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {redact_text(str(k)): redact_obj(v) for k, v in obj.items()}
    return obj


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*[\s\S]*?\*/", "", text)
    return re.sub(r"//[^\n]*", "", text)


def _mask_string_literals_preserve_extern(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        if 'extern "C"' in line:
            out_lines.append(line)
        else:
            out_lines.append(re.sub(r'"(?:[^"\\]|\\.)*"', '""', line))
    return "\n".join(out_lines)


def _add_finding(
    findings: list[dict[str, Any]],
    code: str,
    location: str,
    detail: str,
    remediation: str,
) -> None:
    findings.append({
        "code": code,
        "location": location,
        "detail": detail,
        "remediation": remediation,
    })


def verify_constitution_policy_and_mirrors(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    const_path = repo_root / "architecture" / "dependency_constitution.json"
    allow_path = repo_root / "architecture" / "dependency_allowlist.toml"
    docs_md = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    root_md = repo_root / "DEPENDENCY_CONSTITUTION.md"
    cargo_toml = repo_root / "Cargo.toml"

    info: dict[str, Any] = {"ok": False}

    # 1. dependency_constitution.json
    if not const_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-010-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                     "dependency_constitution.json missing", "Restore architecture/dependency_constitution.json.")
    else:
        try:
            raw = const_path.read_bytes()
            doc = json.loads(raw.decode("utf-8"))
            info["constitutionSha256"] = canonical_digest(sha256_bytes(raw))
            info["generation"] = doc.get("generation")
            info["freezeDigest"] = doc.get("freezeDigest")
            prod = doc.get("production") or {}
            if prod.get("unsafe") != "forbidden-in-all-fss-crates":
                _add_finding(
                    findings,
                    "ERR-DEP-INV-010-CONSTITUTION-DRIFT-001",
                    "architecture/dependency_constitution.json#production.unsafe",
                    f"expected 'forbidden-in-all-fss-crates', got {prod.get('unsafe')!r}",
                    "Set production.unsafe = 'forbidden-in-all-fss-crates'.",
                )
            for key in ("cCppFfi", "dynamicLoading", "foreignExecutables", "runtimeAcquisition"):
                if prod.get(key) is not False:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-010-CONSTITUTION-DRIFT-001",
                        f"architecture/dependency_constitution.json#production.{key}",
                        f"production.{key} must be false, got {prod.get(key)!r}",
                        f"Set production.{key} = false.",
                    )
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-010-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                         f"malformed JSON: {exc}", "Fix architecture/dependency_constitution.json.")

    # 2. Byte-identical root & docs DEPENDENCY_CONSTITUTION.md + exact DEP-INV-010 wording
    if not docs_md.is_file() or not root_md.is_file():
        _add_finding(findings, "ERR-DEP-INV-010-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                     "root or docs DEPENDENCY_CONSTITUTION.md missing",
                     "Maintain byte-identical root and docs DEPENDENCY_CONSTITUTION.md mirrors.")
    else:
        docs_bytes = docs_md.read_bytes()
        root_bytes = root_md.read_bytes()
        info["constitutionMdSha256"] = canonical_digest(sha256_bytes(docs_bytes))
        if docs_bytes != root_bytes:
            _add_finding(findings, "ERR-DEP-INV-010-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                         "root DEPENDENCY_CONSTITUTION.md diverged from docs/DEPENDENCY_CONSTITUTION.md",
                         "Synchronize root and docs DEPENDENCY_CONSTITUTION.md byte-for-byte.")
        md_text = docs_bytes.decode("utf-8", errors="replace")
        md_norm = " ".join(md_text.split())
        if EXPECTED_HEADING not in md_text:
            _add_finding(findings, "ERR-DEP-INV-010-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                         f"missing exact heading {EXPECTED_HEADING!r}",
                         "Restore DEP-INV-010 heading without renumbering.")
        for snip in EXPECTED_NORMATIVE_SNIPPETS:
            if snip not in md_norm:
                _add_finding(findings, "ERR-DEP-INV-010-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                             f"missing normative DEP-INV-010 prose: {snip!r}",
                             "Preserve exact DEP-INV-010 normative contract.")

    # 3. dependency_allowlist.toml
    if not allow_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-010-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                     "dependency_allowlist.toml missing", "Restore architecture/dependency_allowlist.toml.")
    else:
        try:
            ab = allow_path.read_bytes()
            info["allowlistSha256"] = canonical_digest(sha256_bytes(ab))
            allow_doc = tomllib.loads(ab.decode("utf-8"))
            pol = allow_doc.get("policy") or {}
            checks = (
                ("fss_crates_must_forbid_unsafe", True),
                ("fss_unsafe_exceptions_allowed", False),
                ("c_or_cpp_ffi_allowed", False),
                ("dynamic_loading_allowed", False),
            )
            for k, expected in checks:
                if pol.get(k) is not expected:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-010-POLICY-DRIFT-001",
                        f"architecture/dependency_allowlist.toml#policy.{k}",
                        f"[policy].{k} expected {expected!r}, got {pol.get(k)!r}",
                        f"Set [policy].{k} = {str(expected).lower()}.",
                    )
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-010-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                         f"failed to parse TOML: {exc}", "Fix architecture/dependency_allowlist.toml.")

    # 4. Root Cargo.toml [workspace.lints.rust] unsafe_code = "forbid"
    if not cargo_toml.is_file():
        _add_finding(findings, "ERR-DEP-INV-010-POLICY-DRIFT-001", "Cargo.toml",
                     "root Cargo.toml missing", "Restore Cargo.toml.")
    else:
        try:
            rc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            rust_lints = ((rc.get("workspace") or {}).get("lints") or {}).get("rust") or {}
            if rust_lints.get("unsafe_code") != "forbid":
                _add_finding(
                    findings,
                    "ERR-DEP-INV-010-UNSAFE-OPT-001",
                    "Cargo.toml#workspace.lints.rust.unsafe_code",
                    f"expected 'forbid', got {rust_lints.get('unsafe_code')!r}",
                    'Keep unsafe_code = "forbid" in [workspace.lints.rust].',
                )
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-010-POLICY-DRIFT-001", "Cargo.toml",
                         f"malformed Cargo.toml: {exc}", "Fix Cargo.toml.")

    info["ok"] = len(findings) == 0
    return info


def verify_cost_registry_and_optimization_gates(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    prereq: dict[str, Any] = {
        "costRegistrySchema": None,
        "costRegistrySha256": None,
        "costOperationCount": 0,
        "optimizationModules": [],
    }

    # 1. Operation cost registry (FSS-198): optimizations may only land where operation cost & oracle exist.
    cost_toml = repo_root / "architecture" / "operation_cost_registry.toml"
    cost_md = repo_root / "registries" / "OPERATION_COSTS.md"
    if not cost_toml.is_file():
        _add_finding(findings, "ERR-DEP-INV-010-COST-REGISTRY-001", "architecture/operation_cost_registry.toml",
                     "operation_cost_registry.toml missing (optimizing without cost rows is prohibited)",
                     "Restore architecture/operation_cost_registry.toml.")
    else:
        try:
            cb = cost_toml.read_bytes()
            prereq["costRegistrySha256"] = canonical_digest(sha256_bytes(cb))
            cdoc = tomllib.loads(cb.decode("utf-8"))
            prereq["costRegistrySchema"] = cdoc.get("schema")
            if cdoc.get("schema") != "fss.operation_cost_registry.v2":
                _add_finding(findings, "ERR-DEP-INV-010-COST-REGISTRY-001", "architecture/operation_cost_registry.toml",
                             f"unexpected cost registry schema {cdoc.get('schema')!r}",
                             "Keep schema = 'fss.operation_cost_registry.v2'.")
            ops = cdoc.get("operation") or []
            prereq["costOperationCount"] = len(ops)
            if not ops:
                _add_finding(findings, "ERR-DEP-INV-010-COST-REGISTRY-001", "architecture/operation_cost_registry.toml",
                             "operation_cost_registry.toml has zero [[operation]] rows",
                             "Maintain registered operation cost rows before optimizing any hot path.")
            seen_ids: set[str] = set()
            for row in ops:
                if not isinstance(row, dict):
                    continue
                oid = str(row.get("id", ""))
                if not oid or oid in seen_ids:
                    _add_finding(findings, "ERR-DEP-INV-010-COST-REGISTRY-001", f"architecture/operation_cost_registry.toml#{oid}",
                                 f"empty or duplicate operation cost id {oid!r}",
                                 "Keep unique stable COST-* IDs without renumbering.")
                seen_ids.add(oid)
                cv = row.get("cost_vector")
                if not isinstance(cv, dict) or not REQUIRED_COST_VECTOR_KEYS.issubset(cv.keys()):
                    _add_finding(findings, "ERR-DEP-INV-010-COST-REGISTRY-001", f"architecture/operation_cost_registry.toml#{oid}",
                                 f"operation {oid!r} missing mandatory cost_vector keys",
                                 "Record latency_ms, cpu_millis, bytes, and accelerator_millis on every cost row.")
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-010-COST-REGISTRY-001", "architecture/operation_cost_registry.toml",
                         f"malformed TOML: {exc}", "Repair architecture/operation_cost_registry.toml.")

    if not cost_md.is_file():
        _add_finding(findings, "ERR-DEP-INV-010-COST-REGISTRY-001", "registries/OPERATION_COSTS.md",
                     "registries/OPERATION_COSTS.md mirror missing",
                     "Restore registries/OPERATION_COSTS.md.")

    # 2. Concrete optimization-gate & accelerator isolation modules must exist and NOT expand authority.
    for contract_id, rel in REQUIRED_OPTIMIZATION_MODULES:
        p = repo_root / rel
        if not p.is_file():
            _add_finding(findings, "ERR-DEP-INV-010-GATE-MISSING-001", rel,
                         f"required optimization-gate module for {contract_id} missing: {rel}",
                         f"Restore {rel} ({contract_id}).")
            prereq["optimizationModules"].append({"contract": contract_id, "path": rel, "present": False, "ok": False})
            continue
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        stripped = _strip_rust_comments(text)
        masked = _mask_string_literals_preserve_extern(stripped)
        m_auth = OPT_AUTHORITY_EXPANSION_RE.search(masked)
        if m_auth is not None:
            _add_finding(
                findings,
                "ERR-DEP-INV-010-AUTHORITY-EXPANSION-001",
                rel,
                f"optimization/accelerator module ({contract_id}) expands ambient authority via {m_auth.group(0)!r}",
                "Optimization/SIMD/accelerator modules must remain pure data transforms with zero I/O, network, env, subprocess, or effect authority.",
            )
        prereq["optimizationModules"].append({
            "contract": contract_id,
            "path": rel,
            "present": True,
            "sha256": canonical_digest(sha256_bytes(raw)),
            "ok": m_auth is None,
        })

    return prereq


def verify_optimization_closure_and_sources(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata_json_path: Path | None = None,
    skip_cargo_metadata: bool = False,
) -> dict[str, Any]:
    scan: dict[str, Any] = {
        "cargoLockPackageCount": 0,
        "cargoLockSha256": None,
        "metadataExecuted": False,
        "metadataPackageCount": 0,
        "workspaceMembersScanned": 0,
        "rustProdFilesScanned": 0,
        "buildScriptsScanned": 0,
    }

    # 1. Cargo.lock check.
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-010-CRATE-LEAK-001", "Cargo.lock",
                     "Cargo.lock missing", "Restore locked Cargo.lock.")
    else:
        lb = lock_path.read_bytes()
        scan["cargoLockSha256"] = canonical_digest(sha256_bytes(lb))
        ldoc = tomllib.loads(lb.decode("utf-8"))
        pkgs = ldoc.get("package") or []
        scan["cargoLockPackageCount"] = len(pkgs)
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            pname = str(pkg.get("name", ""))
            if pname in FORBIDDEN_OPT_CRATES:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-010-CRATE-LEAK-001",
                    f"Cargo.lock:{pname}",
                    f"forbidden memory-map/direct-IO/GPU/unsafe-SIMD crate {pname!r} resolved in Cargo.lock",
                    f"Remove {pname!r}; use safe pure-Rust or admitted sibling contracts behind scalar oracles.",
                )

    # 2. Locked-offline cargo metadata --all-features (or injected fixture JSON).
    meta_doc: dict[str, Any] | None = None
    if metadata_json_path is not None:
        try:
            meta_doc = json.loads(metadata_json_path.read_text(encoding="utf-8"))
            scan["metadataExecuted"] = True
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-010-METADATA-FAILED-001", str(metadata_json_path),
                         f"failed to parse --metadata-json: {exc}", "Provide valid cargo metadata JSON.")
    elif not skip_cargo_metadata:
        env = os.environ.copy()
        env["CARGO_NET_OFFLINE"] = "true"
        env["RUSTUP_AUTO_INSTALL"] = "0"
        try:
            res = subprocess.run(
                ["cargo", "metadata", "--locked", "--offline", "--all-features", "--format-version", "1"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            if res.returncode != 0:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-010-METADATA-FAILED-001",
                    "cargo metadata",
                    f"cargo metadata --locked --offline --all-features failed (exit {res.returncode}): {redact_text(res.stderr[:256])}",
                    "Ensure workspace resolves offline.",
                )
            else:
                meta_doc = json.loads(res.stdout)
                scan["metadataExecuted"] = True
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-010-METADATA-FAILED-001", "cargo metadata",
                         f"cargo metadata execution error: {exc}",
                         "Verify pinned cargo toolchain is available offline.")

    if isinstance(meta_doc, dict):
        pkgs = meta_doc.get("packages") or []
        ws_ids = set(meta_doc.get("workspace_members") or [])
        scan["metadataPackageCount"] = len(pkgs)
        id_to_name: dict[str, str] = {}
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            pname = str(pkg.get("name", ""))
            pid = str(pkg.get("id", ""))
            if pid:
                id_to_name[pid] = pname
            if pname in FORBIDDEN_OPT_CRATES:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-010-CRATE-LEAK-001",
                    f"cargo-metadata:{pname}",
                    f"resolved cargo metadata contains forbidden optimization/GPU/mmap crate {pname!r}",
                    f"Remove {pname!r} from workspace dependency graph.",
                )
            if (pid in ws_ids) or pname.startswith("fss-"):
                for dep in (pkg.get("dependencies") or []):
                    if isinstance(dep, dict) and str(dep.get("name", "")) in FORBIDDEN_OPT_CRATES:
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-010-CRATE-LEAK-001",
                            f"cargo-metadata:{pname}->{dep.get('name')}",
                            f"workspace crate {pname!r} declares dependency on forbidden optimization crate {dep.get('name')!r}",
                            f"Remove {dep.get('name')!r} from {pname!r}.",
                        )

        for node in ((meta_doc.get("resolve") or {}).get("nodes") or []):
            if not isinstance(node, dict):
                continue
            nname = id_to_name.get(str(node.get("id", "")), str(node.get("id", "")))
            for dep_e in (node.get("deps") or []):
                if not isinstance(dep_e, dict):
                    continue
                tname = id_to_name.get(str(dep_e.get("pkg", "")), str(dep_e.get("name", "")))
                if tname in FORBIDDEN_OPT_CRATES:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-010-CRATE-LEAK-001",
                        f"cargo-metadata-resolve:{nname}->{tname}",
                        f"resolved edge {nname!r} -> {tname!r} pulls forbidden optimization crate",
                        f"Remove transitive edge to {tname!r}.",
                    )

    # 3. Workspace manifests & production Rust sources + build.rs.
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for member in sorted(crates_dir.iterdir()):
            mf = member / "Cargo.toml"
            if not mf.is_file():
                continue
            scan["workspaceMembersScanned"] += 1
            rel_mf = mf.relative_to(repo_root).as_posix()
            mdoc = tomllib.loads(mf.read_text(encoding="utf-8"))

            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                for dep_k, dep_s in (mdoc.get(sec) or {}).items():
                    pkg_n = dep_s.get("package", dep_k) if isinstance(dep_s, dict) else dep_k
                    if dep_k in FORBIDDEN_OPT_CRATES or pkg_n in FORBIDDEN_OPT_CRATES:
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-010-CRATE-LEAK-001",
                            f"{rel_mf}#{sec}.{dep_k}",
                            f"manifest declares forbidden optimization/mmap/GPU crate {dep_k!r}",
                            f"Remove {dep_k!r} from {rel_mf}.",
                        )

            for tgt_cfg, tgt_body in (mdoc.get("target") or {}).items():
                if not isinstance(tgt_body, dict):
                    continue
                for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                    for dep_k, dep_s in (tgt_body.get(sec) or {}).items():
                        pkg_n = dep_s.get("package", dep_k) if isinstance(dep_s, dict) else dep_k
                        if dep_k in FORBIDDEN_OPT_CRATES or pkg_n in FORBIDDEN_OPT_CRATES:
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-010-CRATE-LEAK-001",
                                f"{rel_mf}#target.{tgt_cfg}.{sec}.{dep_k}",
                                f"target manifest declares forbidden optimization crate {dep_k!r}",
                                f"Remove {dep_k!r} from {rel_mf}.",
                            )

            # Verify crate root carries #![forbid(unsafe_code)] or inherits [lints] workspace = true.
            lints_ws = (mdoc.get("lints") or {}).get("workspace") is True
            lib_rs = member / "src" / "lib.rs"
            main_rs = member / "src" / "main.rs"
            root_rs = lib_rs if lib_rs.is_file() else (main_rs if main_rs.is_file() else None)
            if root_rs is not None:
                rtxt = root_rs.read_text(encoding="utf-8", errors="replace")
                if "#![forbid(unsafe_code)]" not in rtxt and not lints_ws:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-010-UNSAFE-OPT-001",
                        root_rs.relative_to(repo_root).as_posix(),
                        "workspace crate root neither declares #![forbid(unsafe_code)] nor inherits [lints] workspace = true",
                        "Add #![forbid(unsafe_code)] and [lints] workspace = true.",
                    )

        for rs in sorted(crates_dir.glob("*/src/**/*.rs")):
            scan["rustProdFilesScanned"] += 1
            rel = rs.relative_to(repo_root).as_posix()
            raw = rs.read_text(encoding="utf-8", errors="replace")
            stripped = _strip_rust_comments(raw)
            masked = _mask_string_literals_preserve_extern(stripped)
            for code, kind, pat in PROD_OPT_BYPASS_PATTERNS:
                m = pat.search(masked)
                if m is not None:
                    _add_finding(
                        findings,
                        code,
                        rel,
                        f"production Rust source matched {kind}: {m.group(0)!r}",
                        "Remove unsafe optimization bypass, raw intrinsics, mmap/direct-I/O, or FFI from production source.",
                    )

        for bs in sorted(crates_dir.glob("*/build.rs")):
            scan["buildScriptsScanned"] += 1
            rel = bs.relative_to(repo_root).as_posix()
            bstrip = _strip_rust_comments(bs.read_text(encoding="utf-8", errors="replace"))
            if BUILD_NATIVE_OPT_RE.search(bstrip):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-010-FFI-ACCEL-001",
                    rel,
                    "build script compiles or links native C/C++/accelerator library",
                    "Remove native C/accelerator build logic from build.rs.",
                )

    return scan


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    prereq: dict[str, Any],
    closure_scan: dict[str, Any],
) -> dict[str, Any]:
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_prereq = redact_obj(prereq)
    clean_closure = redact_obj(closure_scan)

    summary_lines = [
        "# DEP-INV-010 (optimization cannot expand authority) Report",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Stable ID:** `DEP-INV-010`",
        f"- **Verdict:** `{clean_report['verdict']}`",
        f"- **Terminal State:** `{clean_report['terminalState']}`",
        f"- **Generation Lease:** `{clean_report['leasedGeneration']}`",
        f"- **Cost Registry Operations:** `{clean_prereq.get('costOperationCount', 0)}`",
        f"- **Workspace Members Scanned:** `{clean_closure.get('workspaceMembersScanned', 0)}`",
        f"- **Production Rust Files Scanned:** `{clean_closure.get('rustProdFilesScanned', 0)}`",
        f"- **Findings:** `{len(clean_report.get('findings', []))}`",
    ]
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events).encode("utf-8"),
        "optimization_gates.json": (json.dumps(clean_prereq, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "closure_scan.json": (json.dumps(clean_closure, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in ("report.json", "summary.md", "events.jsonl", "optimization_gates.json", "closure_scan.json"):
        data = payloads[name]
        qualification_receipt.atomic_write_bytes(bundle_dir / name, data)
        entries.append({
            "path": name,
            "bytes": len(data),
            "sha256": canonical_digest(sha256_bytes(data)),
        })

    manifest = redact_obj({
        "schema": BUNDLE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": clean_report["verdict"],
        "terminalState": clean_report["terminalState"],
        "reportDigest": canonical_digest(sha256_bytes(payloads["report.json"])),
        "files": entries,
    })
    qualification_receipt.atomic_write_bytes(
        bundle_dir / "manifest.json",
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return manifest


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    bdir = bundle_dir.resolve()
    mpath = bdir / "manifest.json"
    if not mpath.is_file():
        return False, {"schema": "fss.dep_inv_010_bundle_verification.v1", "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {"schema": "fss.dep_inv_010_bundle_verification.v1", "verdict": "fail", "errors": [f"malformed manifest JSON: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected bundle schema: {manifest.get('schema')!r}")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        errors.append("manifest.files missing or empty")
        files = []

    seen: set[str] = set()
    digests: dict[str, str] = {}
    for entry in files:
        if not isinstance(entry, dict):
            errors.append("non-object file entry")
            continue
        rel = entry.get("path")
        safe = qualification_receipt.safe_bundle_path(bdir, rel)
        if safe is None:
            errors.append(f"unsafe or escaping bundle path refused: {rel!r}")
            continue
        if (bdir / str(rel)).is_symlink():
            errors.append(f"symlink refused inside proof bundle: {rel!r}")
            continue
        if not safe.is_file():
            errors.append(f"missing bundle member: {rel!r}")
            continue
        raw = safe.read_bytes()
        sha = canonical_digest(sha256_bytes(raw))
        if sha != entry.get("sha256"):
            errors.append(f"digest mismatch for {rel}")
        if len(raw) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}")
        seen.add(str(rel))
        digests[str(rel)] = sha

    required = {"report.json", "summary.md", "events.jsonl", "optimization_gates.json", "closure_scan.json"}
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required members: {missing}")
    if "report.json" in digests and digests["report.json"] != manifest.get("reportDigest"):
        errors.append("manifest.reportDigest mismatch")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.dep_inv_010_bundle_verification.v1",
        "bundleDir": str(bdir),
        "verdict": "pass" if ok else "fail",
        "bundleVerdict": manifest.get("verdict"),
        "verifiedFiles": len(digests),
        "errors": errors,
    }


def format_surface(report: dict[str, Any], surface: str) -> str:
    clean = redact_obj(report)
    if surface == "json":
        return json.dumps(clean, indent=2, sort_keys=True)
    if surface == "mcp":
        return json.dumps({
            "schema": "fss.mcp.agent_response_envelope.v1",
            "tool": "dep_inv_010_optimization_authority_verifier",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }, indent=2, sort_keys=True)
    if surface == "cli":
        return (
            f"DEP-INV-010 optimization_authority verdict={clean['verdict']} "
            f"state={clean['terminalState']} "
            f"cost_ops={clean.get('optimizationGates', {}).get('costOperationCount', 0)} "
            f"members={clean.get('closureScan', {}).get('workspaceMembersScanned', 0)} "
            f"prod_rs={clean.get('closureScan', {}).get('rustProdFilesScanned', 0)} "
            f"findings={len(clean.get('findings', []))} code={clean.get('errorCode') or 'none'}"
        )
    return (
        f"DEP-INV-010 (optimization cannot expand authority) Verifier [{clean['verdict'].upper()}]\n"
        f"  Terminal state  : {clean['terminalState']}\n"
        f"  Generation      : {clean['leasedGeneration']}\n"
        f"  Cost ops        : {clean.get('optimizationGates', {}).get('costOperationCount', 0)}\n"
        f"  Prod Rust files : {clean.get('closureScan', {}).get('rustProdFilesScanned', 0)}\n"
        f"  Findings        : {len(clean.get('findings', []))}"
    )


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    events: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    def emit(phase: str, status: str, detail: dict[str, Any]) -> None:
        events.append({"schema": EVENT_SCHEMA, "seq": len(events), "phase": phase, "status": status, "detail": detail})

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "leasedGeneration": args.generation,
        "verdict": "pass",
        "terminalState": "completed",
        "errorCode": None,
        "recoveryGuidance": "none",
        "constitutionPolicy": {},
        "optimizationGates": {},
        "closureScan": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-INV-010-UNAUTHORIZED-001"})
        _add_finding(findings, "ERR-DEP-INV-010-UNAUTHORIZED-001", "cli", "missing non-empty --authority",
                     "Supply explicit --authority scope token.")
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-INV-010-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, prereq={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(findings, "ERR-DEP-INV-010-STALE-GENERATION-001", "generation", "stale generation lease",
                     "Re-acquire current generation lease.")
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-INV-010-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, prereq={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        ("constitution_policy_and_mirrors", lambda: report.__setitem__("constitutionPolicy", verify_constitution_policy_and_mirrors(repo_root, findings))),
        ("cost_registry_and_optimization_gates", lambda: report.__setitem__("optimizationGates", verify_cost_registry_and_optimization_gates(repo_root, findings))),
        (
            "optimization_closure_and_sources",
            lambda: report.__setitem__(
                "closureScan",
                verify_optimization_closure_and_sources(
                    repo_root,
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
    ]

    cancelled = False
    for idx, (pname, fn) in enumerate(phases):
        if args.cancel_after_phase is not None and idx >= args.cancel_after_phase:
            cancelled = True
            emit("cancellation", "cancelled", {"completedPhases": idx, "remainingPhases": len(phases) - idx})
            break
        before = len(findings)
        fn()
        added = len(findings) - before
        emit(pname, "ok" if added == 0 else "fail", {"newFindings": added})

    if cancelled:
        report.update({
            "verdict": "cancelled",
            "terminalState": "cancelled",
            "errorCode": "ERR-DEP-INV-010-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run full DEP-INV-010 verification.",
        })
        rc = 1
    elif findings:
        report.update({
            "verdict": "fail",
            "terminalState": "policy_violation",
            "errorCode": findings[0]["code"],
            "recoveryGuidance": findings[0]["remediation"],
        })
        rc = 1
    else:
        rc = 0

    if args.bundle_dir:
        publish_bundle(
            Path(args.bundle_dir),
            report=report,
            events=events,
            prereq=report["optimizationGates"],
            closure_scan=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-INV-010 (optimization cannot expand authority) constitutional verifier")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify optimization/SIMD/accelerator paths cannot expand authority")
    v.add_argument("--authority", default="")
    v.add_argument("--repo-root", default=str(REPO_ROOT))
    v.add_argument("--generation", type=int, default=1)
    v.add_argument("--expected-generation", type=int, default=None)
    v.add_argument("--metadata-json", default=None)
    v.add_argument("--skip-cargo-metadata", action="store_true")
    v.add_argument("--cancel-after-phase", type=int, default=None)
    v.add_argument("--bundle-dir", default=None)
    v.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")
    v.set_defaults(func=cmd_verify)

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-INV-010 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
