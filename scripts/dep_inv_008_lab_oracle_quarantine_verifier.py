#!/usr/bin/env python3
"""DEP-INV-008 (fss-x4a.30.88.13): Enforce constitutional invariant
'laboratory oracles cannot become hidden production paths'.

Authoritative machine contract:
  - Stable ID: `DEP-INV-008` — laboratory oracles cannot become hidden production paths
  - Exact source contract (`DEPENDENCY_CONSTITUTION.md`):
      NetworkX, PyTorch, FFmpeg libraries, OpenCV, ONNX Runtime, CUDA framework bindings,
      Python model servers, vendor SDKs, and reference implementations may be used in
      isolated conformance labs when legally and technically appropriate. Their outputs
      are oracle evidence. They are never silently selected by production fallback,
      included in the default release, or granted effect authority.
  - Authoritative machine sources:
      * `architecture/dependency_constitution.json`
      * `docs/DEPENDENCY_CONSTITUTION.md` & root `DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependency_allowlist.toml`
      * `Cargo.toml`, `Cargo.lock`, `cargo metadata --locked --offline --all-features`
      * `crates/*/Cargo.toml`, `crates/fss-runtime/src/{lib,lab}.rs`, `crates/*/src/**/*.rs`, `crates/*/build.rs`
      * Sealed conformance harnesses (`scripts/lab_media_differential_runner.py`,
        `scripts/model_differential_oracle.py`, `scripts/lab_oracle_absence.py`,
        `scripts/foreign_model_runtime_absence.py`)

Fails closed on any hidden production fallback, IPC/subprocess oracle call, default-release
leakage, opt-in feature escalation, native FFI / dynamic library loading, lab-oracle effect
authority escalation, or constitution/policy/mirror drift.
Publishes 6 secret-redacted bundle files root-last via `qualification_receipt.atomic_write_bytes`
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

import foreign_model_runtime_absence  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_inv_008_lab_oracle_quarantine_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_008_lab_oracle_quarantine_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_008_lab_oracle_quarantine_event.v1"
VERIFIER_GENERATION = "fss-dep-inv-008-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-008",
    "name": "laboratory oracles cannot become hidden production paths",
    "beadId": "fss-x4a.30.88.13",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "relatedClass": "DEP-CLASS-F4",
}

EXPECTED_HEADING = "### `DEP-INV-008` — laboratory oracles cannot become hidden production paths"
EXPECTED_NORMATIVE_SNIPPETS = (
    "Their outputs are oracle evidence.",
    "never silently selected by production fallback",
    "included in the default release, or granted effect authority.",
)

REQUIRED_FORBIDDEN_PATTERNS = frozenset({
    "in-process proprietary SDK",
    "production foreign helper process",
    "production Python runtime",
    "production FFmpeg executable",
})

REQUIRED_LAB_REQUIREMENTS = frozenset({
    "exact_identity_and_license",
    "fixture_only_inputs",
    "no_production_credentials",
    "no_effect_authority",
    "no_runtime_invocation_path_from_production",
    "bounded_output_schema",
    "tainted_provenance",
    "release_absence_proof",
})

FORBIDDEN_ORACLE_CRATES = frozenset({
    "onnxruntime",
    "ort",
    "tract-onnx",
    "tract-tensorflow",
    "tch",
    "torch-sys",
    "candle-onnx",
    "tensorflow",
    "tensorflow-sys",
    "tensorflow-lite",
    "tflite",
    "pyo3",
    "opencv",
    "ffmpeg-next",
    "ffmpeg-sys",
    "ffmpeg-sys-next",
    "gstreamer",
    "gstreamer-sys",
    "ncnn",
    "cudarc",
    "cuda-sys",
    "cudnn-sys",
    "tensorrt-sys",
})

FORBIDDEN_ORACLE_IDENTIFIERS = sorted(c.replace("-", "_") for c in FORBIDDEN_ORACLE_CRATES)
FORBIDDEN_ORACLE_IDENT_SET: frozenset[str] = frozenset(FORBIDDEN_ORACLE_IDENTIFIERS)

FOREIGN_BINDING_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?("
    + "|".join(re.escape(ident) for ident in FORBIDDEN_ORACLE_IDENTIFIERS)
    + r")\b"
)

HIDDEN_FALLBACK_PROCESS_RE = re.compile(
    r'Command\s*::\s*new\s*\(\s*(?:&\s*)?(?:r#*)?"(?:'
    r"ffmpeg|ffprobe|python|python3|pip|pip3|conda|uv|node|java|"
    r"onnxruntime|tritonserver|torchserve|gst-launch|gst-launch-1\.0|"
    r'vlc|adb|scrcpy|playwright|chromium|chrome|firefox)"'
)

DYNAMIC_LOAD_RE = re.compile(r"\b(?:libloading|dlopen|dlsym|LoadLibrary|LoadLibraryW|LoadLibraryA)\b")
EXTERN_C_FFI_RE = re.compile(r'\bextern\s+"(?:C|C-unwind|system|stdcall|cdecl|fastcall)"\s*\{')

LAB_SYMBOLS_RE = re.compile(
    r"fss_runtime::lab\b|runtime::lab\b|\blab::|\bmod lab\b|"
    r"\bLabSession\b|\bLabOracleExecutor\b|\bLabTaint\b|\bLabOutput\b"
)
LAB_GATE_LINE_RE = re.compile(r'#\[cfg\(any\(feature = "lab-oracle", test\)\)\]')

LAB_EFFECT_ESCALATION_RE = re.compile(
    r"\b(?:TwoPhaseEffectCoordinator|EffectCoordinator|effect_coordinator|EffectHandle|commit_effect|dispatch_effect|CapabilityGrant::Effect)\b"
)

BUILD_FOREIGN_RE = re.compile(
    r'(?:println!\s*\(\s*(?:r#*)?"cargo::?(?:rustc-link-lib|rustc-link-search)|bindgen|pkg_config|cmake|autotools|download|reqwest|ureq|curl)'
)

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
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=False)


def _mask_string_literals_preserve_extern(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=True, preserve_extern=True)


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
        _add_finding(findings, "ERR-DEP-INV-008-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                     "dependency_constitution.json missing", "Restore architecture/dependency_constitution.json.")
    else:
        try:
            raw = const_path.read_bytes()
            doc = json.loads(raw.decode("utf-8"))
            info["constitutionSha256"] = canonical_digest(sha256_bytes(raw))
            info["generation"] = doc.get("generation")
            info["freezeDigest"] = doc.get("freezeDigest")
            prod = doc.get("production") or {}
            for key in ("foreignExecutables", "cCppFfi", "dynamicLoading", "runtimeAcquisition"):
                if prod.get(key) is not False:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-CONSTITUTION-DRIFT-001",
                        f"architecture/dependency_constitution.json#production.{key}",
                        f"production.{key} must be false, got {prod.get(key)!r}",
                        f"Set production.{key} = false.",
                    )
            if "absence of laboratory oracle packages and executables" not in (doc.get("releaseEvidence") or []):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-CONSTITUTION-DRIFT-001",
                    "architecture/dependency_constitution.json#releaseEvidence",
                    "releaseEvidence missing 'absence of laboratory oracle packages and executables'",
                    "Keep lab-oracle release absence evidence mandatory.",
                )
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-008-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                         f"malformed JSON: {exc}", "Fix architecture/dependency_constitution.json.")

    # 2. Byte-identical root & docs DEPENDENCY_CONSTITUTION.md + verbatim DEP-INV-008 wording
    if not docs_md.is_file() or not root_md.is_file():
        _add_finding(findings, "ERR-DEP-INV-008-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                     "root or docs DEPENDENCY_CONSTITUTION.md missing",
                     "Maintain byte-identical root and docs DEPENDENCY_CONSTITUTION.md mirrors.")
    else:
        docs_bytes = docs_md.read_bytes()
        root_bytes = root_md.read_bytes()
        info["constitutionMdSha256"] = canonical_digest(sha256_bytes(docs_bytes))
        if docs_bytes != root_bytes:
            _add_finding(findings, "ERR-DEP-INV-008-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                         "root DEPENDENCY_CONSTITUTION.md diverged from docs/DEPENDENCY_CONSTITUTION.md",
                         "Synchronize root and docs DEPENDENCY_CONSTITUTION.md byte-for-byte.")
        md_text = docs_bytes.decode("utf-8", errors="replace")
        md_norm = " ".join(md_text.split())
        if EXPECTED_HEADING not in md_text:
            _add_finding(findings, "ERR-DEP-INV-008-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                         f"missing exact heading {EXPECTED_HEADING!r}",
                         "Restore DEP-INV-008 heading without renumbering.")
        for snip in EXPECTED_NORMATIVE_SNIPPETS:
            if snip not in md_norm:
                _add_finding(findings, "ERR-DEP-INV-008-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                             f"missing normative DEP-INV-008 clause: {snip!r}",
                             "Preserve exact DEP-INV-008 normative contract.")

    # 3. dependency_allowlist.toml
    if not allow_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-008-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                     "dependency_allowlist.toml missing", "Restore architecture/dependency_allowlist.toml.")
    else:
        try:
            ab = allow_path.read_bytes()
            info["allowlistSha256"] = canonical_digest(sha256_bytes(ab))
            allow_doc = tomllib.loads(ab.decode("utf-8"))
            pol = allow_doc.get("policy") or {}
            for pkey in (
                "foreign_runtime_production_boundary_allowed",
                "foreign_executables_allowed_in_production",
                "c_or_cpp_ffi_allowed",
                "dynamic_loading_allowed",
            ):
                if pol.get(pkey) is not False:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-POLICY-DRIFT-001",
                        f"architecture/dependency_allowlist.toml#policy.{pkey}",
                        f"[policy].{pkey} must be false, got {pol.get(pkey)!r}",
                        f"Set [policy].{pkey} = false.",
                    )
            forb_pats = set((allow_doc.get("forbidden") or {}).get("patterns") or [])
            missing_pats = sorted(REQUIRED_FORBIDDEN_PATTERNS - forb_pats)
            if missing_pats:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-POLICY-DRIFT-001",
                    "architecture/dependency_allowlist.toml#forbidden.patterns",
                    f"missing forbidden foreign-path pattern(s): {missing_pats}",
                    "Keep all foreign runtime/SDK/process prohibition patterns in [forbidden].patterns.",
                )
            lab_reqs = set((allow_doc.get("laboratory_oracles") or {}).get("requirements") or [])
            missing_reqs = sorted(REQUIRED_LAB_REQUIREMENTS - lab_reqs)
            if missing_reqs:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-POLICY-DRIFT-001",
                    "architecture/dependency_allowlist.toml#laboratory_oracles.requirements",
                    f"missing laboratory_oracles requirement(s): {missing_reqs}",
                    "Keep all 8 DEP-INV-008 / DEP-CLASS-F4 quarantine requirements intact.",
                )
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-008-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                         f"failed to parse TOML: {exc}", "Fix architecture/dependency_allowlist.toml.")

    # 4. Root Cargo.toml foreign_runtime_role = "sealed_laboratory_oracle_only"
    if not cargo_toml.is_file():
        _add_finding(findings, "ERR-DEP-INV-008-POLICY-DRIFT-001", "Cargo.toml",
                     "root Cargo.toml missing", "Restore Cargo.toml.")
    else:
        try:
            rc_doc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            fss_meta = ((rc_doc.get("workspace") or {}).get("metadata") or {}).get("fss") or {}
            if fss_meta.get("foreign_runtime_role") != "sealed_laboratory_oracle_only":
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-POLICY-DRIFT-001",
                    "Cargo.toml#workspace.metadata.fss.foreign_runtime_role",
                    f"expected 'sealed_laboratory_oracle_only', got {fss_meta.get('foreign_runtime_role')!r}",
                    'Keep foreign_runtime_role = "sealed_laboratory_oracle_only"; never relabel IPC as production.',
                )
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-008-POLICY-DRIFT-001", "Cargo.toml",
                         f"malformed Cargo.toml: {exc}", "Fix Cargo.toml.")

    info["ok"] = len(findings) == 0
    return info


def verify_lab_surface_quarantine_and_no_effect_authority(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    quarantine: dict[str, Any] = {
        "labOracleFeatureDefaultOff": False,
        "labModuleTaintSymbolsPresent": False,
        "labModuleZeroEffectAuthority": False,
        "workspaceMembersScanned": 0,
    }
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        _add_finding(findings, "ERR-DEP-INV-008-LAB-SURFACE-BREACH-001", "crates/",
                     "crates/ directory missing", "Restore workspace crates/.")
        return quarantine

    # 1. fss-runtime/Cargo.toml opt-in lab-oracle feature check.
    rt_mf = crates_dir / "fss-runtime" / "Cargo.toml"
    if not rt_mf.is_file():
        _add_finding(findings, "ERR-DEP-INV-008-LAB-SURFACE-BREACH-001", "crates/fss-runtime/Cargo.toml",
                     "fss-runtime/Cargo.toml missing", "Restore crates/fss-runtime/Cargo.toml.")
    else:
        rt_doc = tomllib.loads(rt_mf.read_text(encoding="utf-8"))
        feats = rt_doc.get("features") or {}
        has_opt_in = "lab-oracle" in feats
        in_default = "lab-oracle" in (feats.get("default") or [])
        if not has_opt_in:
            _add_finding(findings, "ERR-DEP-INV-008-FEATURE-ESCALATION-001", "crates/fss-runtime/Cargo.toml",
                         "fss-runtime missing quarantined 'lab-oracle' opt-in feature",
                         "Keep 'lab-oracle' strictly opt-in in crates/fss-runtime/Cargo.toml.")
        if in_default:
            _add_finding(findings, "ERR-DEP-INV-008-FEATURE-ESCALATION-001", "crates/fss-runtime/Cargo.toml",
                         "'lab-oracle' enabled in [features].default (enters default release!)",
                         "Remove 'lab-oracle' from [features].default immediately.")
        quarantine["labOracleFeatureDefaultOff"] = has_opt_in and not in_default

    # 2. Positive contract & zero-effect-authority audit of crates/fss-runtime/src/lab.rs.
    lab_rs = crates_dir / "fss-runtime" / "src" / "lab.rs"
    if not lab_rs.is_file():
        _add_finding(findings, "ERR-DEP-INV-008-LAB-SURFACE-BREACH-001", "crates/fss-runtime/src/lab.rs",
                     "quarantined lab.rs module missing", "Restore crates/fss-runtime/src/lab.rs.")
    else:
        lab_text = _strip_rust_comments(lab_rs.read_text(encoding="utf-8", errors="replace"))
        req_syms = ("LabTaint", "LabOutput", "LabOracleExecutor", "LabSession", "DRAIN_PREDICATE")
        missing_syms = [s for s in req_syms if s not in lab_text]
        if missing_syms:
            _add_finding(
                findings,
                "ERR-DEP-INV-008-TAINT-MISSING-001",
                "crates/fss-runtime/src/lab.rs",
                f"lab.rs missing mandatory taint/drain quarantine symbol(s): {missing_syms}",
                "Keep LabTaint, LabOutput, LabOracleExecutor, LabSession, and DRAIN_PREDICATE enforced.",
            )
        quarantine["labModuleTaintSymbolsPresent"] = not missing_syms

        eff_m = LAB_EFFECT_ESCALATION_RE.search(lab_text)
        if eff_m is not None:
            _add_finding(
                findings,
                "ERR-DEP-INV-008-EFFECT-AUTHORITY-001",
                "crates/fss-runtime/src/lab.rs",
                f"laboratory oracle surface references effect authority symbol {eff_m.group(0)!r}",
                "DEP-INV-008 strictly forbids granting effect authority to laboratory oracles.",
            )
        quarantine["labModuleZeroEffectAuthority"] = eff_m is None

    # 3. Every workspace crate manifest: no production enablement of lab-oracle & no forbidden oracle crate/feature.
    for member in sorted(crates_dir.iterdir()):
        mf = member / "Cargo.toml"
        if not mf.is_file():
            continue
        quarantine["workspaceMembersScanned"] += 1
        rel_mf = mf.relative_to(repo_root).as_posix()
        mdoc = tomllib.loads(mf.read_text(encoding="utf-8"))

        def _check_dep_tbl(sec_label: str, tbl: dict[str, Any], allow_lab_feature: bool) -> None:
            for dep_key, dep_spec in tbl.items():
                pkg_name = dep_spec.get("package", dep_key) if isinstance(dep_spec, dict) else dep_key
                if dep_key in FORBIDDEN_ORACLE_CRATES or pkg_name in FORBIDDEN_ORACLE_CRATES:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-RELEASE-LEAK-001",
                        f"{rel_mf}#{sec_label}.{dep_key}",
                        f"manifest declares forbidden laboratory-oracle crate {dep_key!r} (package={pkg_name!r})",
                        f"Remove {dep_key!r} from {rel_mf}; laboratory oracles cannot enter workspace manifests.",
                    )
                if not allow_lab_feature and isinstance(dep_spec, dict) and "lab-oracle" in (dep_spec.get("features") or []):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-FEATURE-ESCALATION-001",
                        f"{rel_mf}#{sec_label}.{dep_key}",
                        f"production/build dependency enables quarantined 'lab-oracle' feature on {dep_key!r}",
                        "Never enable 'lab-oracle' in production dependencies, build-dependencies, or target dependencies.",
                    )

        for sec, allow_lab in (("dependencies", False), ("build-dependencies", False), ("dev-dependencies", True)):
            tbl = mdoc.get(sec)
            if isinstance(tbl, dict):
                _check_dep_tbl(sec, tbl, allow_lab)

        for tgt_cfg, tgt_body in (mdoc.get("target") or {}).items():
            if not isinstance(tgt_body, dict):
                continue
            for sec, allow_lab in (("dependencies", False), ("build-dependencies", False), ("dev-dependencies", True)):
                tbl = tgt_body.get(sec)
                if isinstance(tbl, dict):
                    _check_dep_tbl(f"target.{tgt_cfg}.{sec}", tbl, allow_lab)

        # Check [features] for hidden fallback features activating lab-oracle or foreign crates.
        for feat_name, feat_vals in (mdoc.get("features") or {}).items():
            if not isinstance(feat_vals, list):
                continue
            for entry in feat_vals:
                s = str(entry).strip()
                target_crate = s.removeprefix("dep:").split("/")[0].rstrip("?")
                if target_crate in FORBIDDEN_ORACLE_CRATES:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-HIDDEN-FALLBACK-001",
                        f"{rel_mf}#features.{feat_name}",
                        f"feature {feat_name!r} activates forbidden laboratory-oracle crate {s!r}",
                        f"Remove {s!r} from [features].{feat_name}; hidden feature fallbacks are prohibited.",
                    )
                if s.endswith("/lab-oracle") or (feat_name == "default" and s == "lab-oracle"):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-FEATURE-ESCALATION-001",
                        f"{rel_mf}#features.{feat_name}",
                        f"feature {feat_name!r} escalates 'lab-oracle' via {s!r}",
                        f"Remove 'lab-oracle' escalation from {rel_mf}.",
                    )

    return quarantine


def verify_production_fallback_and_release_closure(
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
        "rustProdFilesScanned": 0,
        "buildScriptsScanned": 0,
    }

    # 1. Cargo.lock check.
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-008-RELEASE-LEAK-001", "Cargo.lock",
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
            if pname in FORBIDDEN_ORACLE_CRATES:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-RELEASE-LEAK-001",
                    f"Cargo.lock:{pname}",
                    f"forbidden laboratory-oracle crate {pname!r} resolved in Cargo.lock",
                    f"Remove {pname!r} from workspace dependency graph and regenerate Cargo.lock.",
                )

    # 2. Locked-offline cargo metadata --all-features (or injected metadata JSON).
    meta_doc: dict[str, Any] | None = None
    if metadata_json_path is not None:
        try:
            meta_doc = json.loads(metadata_json_path.read_text(encoding="utf-8"))
            scan["metadataExecuted"] = True
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-008-METADATA-FAILED-001", str(metadata_json_path),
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
                    "ERR-DEP-INV-008-METADATA-FAILED-001",
                    "cargo metadata",
                    f"cargo metadata --locked --offline --all-features failed (exit {res.returncode}): {redact_text(res.stderr[:256])}",
                    "Ensure workspace resolves cleanly offline.",
                )
            else:
                meta_doc = json.loads(res.stdout)
                scan["metadataExecuted"] = True
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-008-METADATA-FAILED-001", "cargo metadata",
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
            if pname in FORBIDDEN_ORACLE_CRATES:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-RELEASE-LEAK-001",
                    f"cargo-metadata:{pname}",
                    f"resolved release closure contains forbidden laboratory-oracle crate {pname!r}",
                    f"Remove {pname!r} from workspace graph.",
                )
            links = pkg.get("links")
            if isinstance(links, str) and links in FORBIDDEN_ORACLE_CRATES:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-NATIVE-FFI-001",
                    f"cargo-metadata:{pname}",
                    f"package {pname!r} links forbidden foreign oracle library {links!r}",
                    "Remove native FFI library linkage.",
                )
            if (pid in ws_ids) or pname.startswith("fss-"):
                for dep in (pkg.get("dependencies") or []):
                    if isinstance(dep, dict) and str(dep.get("name", "")) in FORBIDDEN_ORACLE_CRATES:
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-008-HIDDEN-FALLBACK-001" if dep.get("optional") else "ERR-DEP-INV-008-RELEASE-LEAK-001",
                            f"cargo-metadata:{pname}->{dep.get('name')}",
                            f"workspace crate {pname!r} declares dependency on forbidden oracle crate {dep.get('name')!r}",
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
                if tname in FORBIDDEN_ORACLE_CRATES:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-RELEASE-LEAK-001",
                        f"cargo-metadata-resolve:{nname}->{tname}",
                        f"resolved edge {nname!r} -> {tname!r} pulls forbidden oracle crate",
                        f"Remove transitive edge to {tname!r}.",
                    )

    # 3. Production Rust source scan (crates/*/src/**/*.rs) + build.rs scan.
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        rt_src = crates_dir / "fss-runtime" / "src"
        for rs in sorted(crates_dir.glob("*/src/**/*.rs")):
            scan["rustProdFilesScanned"] += 1
            rel = rs.relative_to(repo_root).as_posix()
            raw = rs.read_text(encoding="utf-8", errors="replace")
            stripped = _strip_rust_comments(raw)
            masked = _mask_string_literals_preserve_extern(stripped)

            for crate_ident in foreign_model_runtime_absence.find_crate_bindings(
                masked, FORBIDDEN_ORACLE_IDENT_SET, pre_cleaned=True
            ):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-HIDDEN-FALLBACK-001",
                    rel,
                    f"production source binds forbidden oracle crate {crate_ident!r}",
                    "Remove foreign oracle crate binding from production source.",
                )
            m_proc = HIDDEN_FALLBACK_PROCESS_RE.search(stripped)
            if m_proc is not None:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-HIDDEN-FALLBACK-001",
                    rel,
                    f"production source invokes forbidden foreign oracle/helper process: {m_proc.group(0)!r}",
                    "Never invoke FFmpeg/Python/Node/ONNX/vendor-app/browser helpers from production Rust.",
                )
            m_dyn = DYNAMIC_LOAD_RE.search(masked)
            if m_dyn is not None:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-NATIVE-FFI-001",
                    rel,
                    f"production source uses dynamic library loading ({m_dyn.group(0)!r})",
                    "Remove dynamic loading; production paths are pure safe Rust.",
                )
            if EXTERN_C_FFI_RE.search(masked):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-NATIVE-FFI-001",
                    rel,
                    'production source declares extern "C" FFI block',
                    'Remove extern "C" FFI; C/C++ FFI is constitutionally forbidden.',
                )
            if LAB_SYMBOLS_RE.search(raw):
                if rs == rt_src / "lab.rs":
                    continue
                if rs == rt_src / "lib.rs":
                    for ln, raw_line in foreign_model_runtime_absence.find_ungated_lab_lines(
                        raw, LAB_SYMBOLS_RE, LAB_GATE_LINE_RE
                    ):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-008-LAB-SURFACE-BREACH-001",
                            f"{rel}:{ln}",
                            f"ungated lab oracle reference in fss-runtime/src/lib.rs: {raw_line.strip()}",
                            'Gate behind #[cfg(any(feature = "lab-oracle", test))].',
                        )
                else:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-008-LAB-SURFACE-BREACH-001",
                        rel,
                        "production source references quarantined fss-runtime lab-oracle symbols",
                        "Laboratory oracle surfaces may never be referenced from production crates.",
                    )

        build_scripts, build_errors = foreign_model_runtime_absence.iter_workspace_build_scripts(repo_root)
        for loc, detail in build_errors:
            _add_finding(
                findings,
                "ERR-DEP-INV-008-NATIVE-FFI-001",
                loc,
                detail,
                "Fix or remove malformed/escaping custom package.build script.",
            )
        for bs in build_scripts:
            scan["buildScriptsScanned"] += 1
            rel = bs.relative_to(repo_root.resolve()).as_posix()
            bstrip = _strip_rust_comments(bs.read_text(encoding="utf-8", errors="replace"))
            if BUILD_FOREIGN_RE.search(bstrip):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-008-NATIVE-FFI-001",
                    rel,
                    "build script links native foreign library or downloads runtime artifact",
                    "Remove native link/download logic from build.rs.",
                )

    return scan


def verify_shipped_oracle_harnesses(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    specs = (
        ("scripts/lab_media_differential_runner.py", ("lab:tainted:untrusted_comparator", "oracle_unavailable", "file,pipe")),
        ("scripts/model_differential_oracle.py", ("oracle_unavailable", "unexercised")),
        ("scripts/lab_oracle_absence.py", ("LAB-ORACLE ABSENCE: proven", "sealed_laboratory_oracle_only")),
        ("scripts/foreign_model_runtime_absence.py", ("FOREIGN-MODEL-RUNTIME ABSENCE: proven", "FOREIGN_MODEL_RUNTIME_CRATES")),
    )
    harnesses: list[dict[str, Any]] = []
    for rel, tokens in specs:
        p = repo_root / rel
        if not p.is_file():
            _add_finding(findings, "ERR-DEP-INV-008-HARNESS-DRIFT-001", rel,
                         f"expected quarantined oracle/absence harness missing: {rel}",
                         f"Restore {rel}.")
            harnesses.append({"path": rel, "present": False, "ok": False})
            continue
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        missing = [t for t in tokens if t not in text]
        if missing:
            _add_finding(findings, "ERR-DEP-INV-008-HARNESS-DRIFT-001", rel,
                         f"harness missing mandatory taint/quarantine marker(s): {missing}",
                         f"Preserve taint/quarantine markers in {rel}.")
        harnesses.append({
            "path": rel,
            "present": True,
            "sha256": canonical_digest(sha256_bytes(raw)),
            "ok": not missing,
        })
    return {"harnesses": harnesses}


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    quarantine: dict[str, Any],
    closure_scan: dict[str, Any],
) -> dict[str, Any]:
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_quarantine = redact_obj(quarantine)
    clean_closure = redact_obj(closure_scan)

    summary_lines = [
        "# DEP-INV-008 (laboratory oracles cannot become hidden production paths) Report",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Stable ID:** `DEP-INV-008`",
        f"- **Verdict:** `{clean_report['verdict']}`",
        f"- **Terminal State:** `{clean_report['terminalState']}`",
        f"- **Generation Lease:** `{clean_report['leasedGeneration']}`",
        f"- **lab-oracle Feature Default Off:** `{clean_quarantine.get('labOracleFeatureDefaultOff')}`",
        f"- **lab.rs Zero Effect Authority:** `{clean_quarantine.get('labModuleZeroEffectAuthority')}`",
        f"- **Production Rust Files Scanned:** `{clean_closure.get('rustProdFilesScanned', 0)}`",
        f"- **Findings:** `{len(clean_report.get('findings', []))}`",
    ]
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events).encode("utf-8"),
        "quarantine_audit.json": (json.dumps(clean_quarantine, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "closure_scan.json": (json.dumps(clean_closure, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in ("report.json", "summary.md", "events.jsonl", "quarantine_audit.json", "closure_scan.json"):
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
        return False, {"schema": "fss.dep_inv_008_bundle_verification.v1", "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {"schema": "fss.dep_inv_008_bundle_verification.v1", "verdict": "fail", "errors": [f"malformed manifest JSON: {exc}"]}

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

    required = {"report.json", "summary.md", "events.jsonl", "quarantine_audit.json", "closure_scan.json"}
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required members: {missing}")
    if "report.json" in digests and digests["report.json"] != manifest.get("reportDigest"):
        errors.append("manifest.reportDigest mismatch")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.dep_inv_008_bundle_verification.v1",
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
            "tool": "dep_inv_008_lab_oracle_quarantine_verifier",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }, indent=2, sort_keys=True)
    if surface == "cli":
        return (
            f"DEP-INV-008 lab_oracle_quarantine verdict={clean['verdict']} "
            f"state={clean['terminalState']} "
            f"members={clean.get('quarantineAudit', {}).get('workspaceMembersScanned', 0)} "
            f"prod_rs={clean.get('closureScan', {}).get('rustProdFilesScanned', 0)} "
            f"findings={len(clean.get('findings', []))} code={clean.get('errorCode') or 'none'}"
        )
    return (
        f"DEP-INV-008 (laboratory oracles quarantine) Verifier [{clean['verdict'].upper()}]\n"
        f"  Terminal state      : {clean['terminalState']}\n"
        f"  Generation          : {clean['leasedGeneration']}\n"
        f"  Zero effect auth    : {clean.get('quarantineAudit', {}).get('labModuleZeroEffectAuthority')}\n"
        f"  Prod Rust files     : {clean.get('closureScan', {}).get('rustProdFilesScanned', 0)}\n"
        f"  Findings            : {len(clean.get('findings', []))}"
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
        "quarantineAudit": {},
        "closureScan": {},
        "shippedHarnesses": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-INV-008-UNAUTHORIZED-001"})
        _add_finding(findings, "ERR-DEP-INV-008-UNAUTHORIZED-001", "cli", "missing non-empty --authority",
                     "Supply explicit --authority scope token.")
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-INV-008-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, quarantine={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(findings, "ERR-DEP-INV-008-STALE-GENERATION-001", "generation", "stale generation lease",
                     "Re-acquire current generation lease.")
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-INV-008-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, quarantine={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        ("constitution_policy_and_mirrors", lambda: report.__setitem__("constitutionPolicy", verify_constitution_policy_and_mirrors(repo_root, findings))),
        ("lab_surface_quarantine_and_no_effect_authority", lambda: report.__setitem__("quarantineAudit", verify_lab_surface_quarantine_and_no_effect_authority(repo_root, findings))),
        (
            "production_fallback_and_release_closure",
            lambda: report.__setitem__(
                "closureScan",
                verify_production_fallback_and_release_closure(
                    repo_root,
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
        ("shipped_oracle_harnesses", lambda: report.__setitem__("shippedHarnesses", verify_shipped_oracle_harnesses(repo_root, findings))),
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
            "errorCode": "ERR-DEP-INV-008-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run full DEP-INV-008 verification.",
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
            quarantine=report["quarantineAudit"],
            closure_scan=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-INV-008 (laboratory oracles quarantine) constitutional verifier")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify laboratory oracles cannot become hidden production paths")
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

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-INV-008 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
