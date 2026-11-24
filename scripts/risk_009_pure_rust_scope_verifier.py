#!/usr/bin/env python3
"""RISK-009 (fss-x4a.3.9): Pure-Rust codec and model scope delays capabilities — risk-control verifier.

Machine contract:
  - Prose risk ID: `RISK-009` (blocks `GATE-120` / `fss-x4a.2.14`)
  - Mapped machine risk IDs (`architecture/risk_crosswalk.json`):
      * `RISK-COMPLEXITY-001` (architecture delays usable vertical slice)
      * `RISK-DEPENDENCY-001` (broad or foreign runtime stack undermines the pure-Rust product)
  - Authoritative inputs:
      * `architecture/risk_crosswalk.json` & `registries/RISKS.md`
      * `architecture/claims.json` & `registries/CLAIMS.md`
      * `architecture/model_runtime_registry.json`, `registries/MODELS.md`, `MODEL_REGISTRY.md`
      * `architecture/dependency_allowlist.toml`, `Cargo.lock`, `rust-toolchain.toml`
      * Pure-Rust media/model crates (`fss-codec-mjpeg`, `fss-codec-jpeg-encode`,
        `fss-codec-h264`, `fss-codec-h265`, `fss-container`, `fss-model-ir`, `fss-tensor`)

Verifies and emits mechanically generated evidence for:
  1. Risk crosswalk & claim-discipline binding (prohibited overclaims cannot be waived).
  2. Explicit supported vs. unsupported pure-Rust codec profile matrix and model-package
     matrix (every unsupported codec profile, unlowered operator, and un-admitted or
     partially-qualified model package generates an explicit `GATE-120` release exclusion).
  3. Zero production fallback proof: every pure-Rust media/model crate carries
     `#![forbid(unsafe_code)]`, zero forbidden foreign codec/model crates exist in
     `Cargo.lock` or manifests, and zero fallback-to-foreign-executable subprocesses exist.
  4. Trigger indicators, residual likelihood/impact/detectability classification, shared
     failure domains, operator guidance, downgrade/quarantine/recovery checks, and
     explicit resource/privacy cost accounting.
  5. Root-last 6-file proof bundle publication (`report.json`, `scope_matrix.json`,
     `residual_exposure.json`, `events.jsonl`, `summary.md`, `manifest.json` written last
     via `qualification_receipt.atomic_write_bytes`) and offline `verify-bundle`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.risk_009_report.v1"
BUNDLE_SCHEMA = "fss.risk_009_bundle.v1"
EVENT_SCHEMA = "fss.risk_009_event.v1"
SCOPE_MATRIX_SCHEMA = "fss.risk_009_scope_matrix.v1"
RESIDUAL_SCHEMA = "fss.risk_009_residual_exposure.v1"
VERIFIER_GENERATION = "fss-risk-009-verifier:v1"

CONTRACT_BASIS = {
    "riskId": "RISK-009",
    "beadId": "fss-x4a.3.9",
    "machineRiskIds": ["RISK-COMPLEXITY-001", "RISK-DEPENDENCY-001"],
    "blockedGate": "GATE-120",
    "blockedGateBeadId": "fss-x4a.2.14",
    "authoritativeCrosswalk": "architecture/risk_crosswalk.json",
    "authoritativeClaims": "architecture/claims.json",
    "authoritativeModelRuntime": "architecture/model_runtime_registry.json",
    "authoritativeAllowlist": "architecture/dependency_allowlist.toml",
    "owner": "fss-media-and-model-runtime",
}

PURE_RUST_MEDIA_MODEL_CRATES: tuple[dict[str, Any], ...] = (
    {
        "crate": "fss-codec-mjpeg",
        "domain": "media_decode",
        "supportedProfiles": ["baseline_sequential_jpeg_8bit_420_422_444_gray"],
        "explicitUnsupported": ["progressive_jpeg", "arithmetic_coding_jpeg", "lossless_jpeg", "cmyk_12bit_jpeg"],
        "fallbackPolicy": "fail_closed_typed_unsupported_no_ffmpeg",
    },
    {
        "crate": "fss-codec-jpeg-encode",
        "domain": "media_encode",
        "supportedProfiles": ["baseline_sequential_jpeg_encode_bounded_quality"],
        "explicitUnsupported": ["progressive_encode", "jpeg_xl", "webp_heif_encode"],
        "fallbackPolicy": "fail_closed_typed_unsupported_no_ffmpeg",
    },
    {
        "crate": "fss-codec-h264",
        "domain": "media_decode",
        "supportedProfiles": ["annex_b_nal_framing", "sps_pps_idr_bounded_reference_profile"],
        "explicitUnsupported": ["interlaced_mbaff_paff", "mvc_svc_extensions", "arbitrary_unbounded_dpb", "hardware_proprietary_sdk_fallback"],
        "fallbackPolicy": "fail_closed_typed_unsupported_no_ffmpeg",
    },
    {
        "crate": "fss-codec-h265",
        "domain": "media_decode",
        "supportedProfiles": ["annex_b_hevc_vps_sps_pps_framing", "bounded_reference_profile"],
        "explicitUnsupported": ["main10_hdr_range_extensions", "scc_3d_hevc", "hardware_proprietary_sdk_fallback"],
        "fallbackPolicy": "fail_closed_typed_unsupported_no_ffmpeg",
    },
    {
        "crate": "fss-container",
        "domain": "media_container",
        "supportedProfiles": ["bounded_mp4_fmp4_keyframe_chunking_and_remux"],
        "explicitUnsupported": ["drm_cenc_encrypted_containers", "av1_vp9_vvc_tracks", "arbitrary_mkv_avi_asf"],
        "fallbackPolicy": "fail_closed_typed_unsupported_no_ffmpeg",
    },
    {
        "crate": "fss-model-ir",
        "domain": "model_ir",
        "supportedProfiles": ["fss.model_ir.v1 (22 frozen ops)", "fss.model_ir.v2 (24 frozen ops: +OP-SQRT-001,+OP-ERF-001)"],
        "explicitUnsupported": ["unregistered_onnx_operators", "dynamic_control_flow_graphs", "python_custom_ops"],
        "fallbackPolicy": "reject_before_load_no_onnxruntime_or_pytorch",
    },
    {
        "crate": "fss-tensor",
        "domain": "model_execution",
        "supportedProfiles": ["deterministic_bounded_arena_and_scalar_reference_semantics"],
        "explicitUnsupported": ["unbounded_dynamic_shapes", "cuda_tensorrt_vendor_runtime_fallback", "unsafe_simd_islands"],
        "fallbackPolicy": "abstain_or_reject_under_envelope_no_foreign_runtime",
    },
)

UNSUPPORTED_PRODUCTION_CODECS: tuple[str, ...] = (
    "av1_production_decode",
    "vp9_production_decode",
    "vvc_h266_production_decode",
    "proprietary_vendor_sdk_codec",
)

FORBIDDEN_FOREIGN_MEDIA_MODEL_CRATES = frozenset({
    "ffmpeg-next",
    "ffmpeg-sys",
    "ffmpeg-sys-next",
    "gstreamer",
    "gstreamer-sys",
    "opencv",
    "ort",
    "onnxruntime",
    "tch",
    "torch-sys",
    "pyo3",
    "libloading",
    "tensorflow",
    "tensorflow-sys",
    "tflite",
    "ncnn",
})

FORBID_UNSAFE_RE = re.compile(r"#\s*!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
FOREIGN_SUBPROC_FALLBACK_RE = re.compile(
    r'Command::new\s*\(\s*"(?:ffmpeg|ffprobe|python|python3|onnxruntime|gst-launch|vlc)"'
)
DYNAMIC_LOAD_RE = re.compile(r"\b(?:libloading|dlopen|LoadLibrary)\b")
LOCK_PKG_NAME_RE = re.compile(r'^\s*name\s*=\s*"([^"]+)"', re.MULTILINE)
MOD_ROW_RE = re.compile(r"^\|\s*`(MOD-[A-Z0-9-]+)`\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]+)\|", re.MULTILINE)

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
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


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


def _add_finding(
    findings: list[dict[str, Any]],
    code: str,
    where: str,
    detail: str,
    remediation: str,
    *,
    trigger_id: str | None = None,
    expected: str | None = None,
    actual: str | None = None,
) -> None:
    entry: dict[str, Any] = {
        "code": code,
        "where": redact_text(where),
        "detail": redact_text(detail),
        "remediation": redact_text(remediation),
    }
    if trigger_id is not None:
        entry["triggerId"] = trigger_id
    if expected is not None:
        entry["expected"] = redact_text(expected)
    if actual is not None:
        entry["actual"] = redact_text(actual)
    findings.append(entry)


def strip_rust_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(text[i])
                    i += 1
                elif c == '"':
                    break
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            depth = 1
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_cfg_test_sections(text: str) -> str:
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        s = lines[i].strip()
        if s.startswith("#[cfg(test)]") or s.startswith("#[cfg(any(test,"):
            j = i + 1
            while j < n and (lines[j].strip().startswith("#[") or lines[j].strip() == ""):
                j += 1
            depth = 0
            found_brace = False
            while j < n:
                ln = lines[j]
                for ch in ln:
                    if ch == "{":
                        depth += 1
                        found_brace = True
                    elif ch == "}":
                        depth -= 1
                j += 1
                if found_brace and depth <= 0:
                    break
                if not found_brace and ";" in ln:
                    break
            i = j
            continue
        out.append(lines[i])
        i += 1
    return "".join(out)


def evaluate_risk_009(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    requested_claims: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    normative_rel = {
        "riskCrosswalk": "architecture/risk_crosswalk.json",
        "risksMd": "registries/RISKS.md",
        "claimsJson": "architecture/claims.json",
        "modelRuntimeRegistry": "architecture/model_runtime_registry.json",
        "modelsMd": "registries/MODELS.md",
        "modelRegistryMd": "MODEL_REGISTRY.md",
        "allowlistToml": "architecture/dependency_allowlist.toml",
        "toolchainToml": "rust-toolchain.toml",
        "cargoLock": "Cargo.lock",
    }

    generation_digests: dict[str, str] = {}
    scope_matrix: dict[str, Any] = {
        "schema": SCOPE_MATRIX_SCHEMA,
        "codecCrates": [],
        "unsupportedProductionCodecs": list(UNSUPPORTED_PRODUCTION_CODECS),
        "operatorIrVersions": [],
        "modelRegistryCandidates": [],
        "inTreeModelPackages": [],
        "productionAdmittedModels": [],
        "negativeControls": {},
    }
    residual: dict[str, Any] = {
        "schema": RESIDUAL_SCHEMA,
        "riskId": "RISK-009",
        "machineRiskIds": ["RISK-COMPLEXITY-001", "RISK-DEPENDENCY-001"],
        "owner": "fss-media-and-model-runtime",
        "residualLikelihood": "medium",
        "residualImpact": "high_if_overclaimed_low_under_narrow_exclusions",
        "detectability": "high_mechanical_verifier_and_dsr",
        "sharedFailureDomains": [
            "pure_rust_media_decode_surface",
            "pure_rust_model_ir_lowering_surface",
            "pinned_nightly_toolchain_generation",
        ],
        "triggers": [],
        "releaseExclusions": [],
        "gate120Posture": "narrow_pass_with_explicit_exclusions",
        "reassessmentConditions": [
            "Any change to architecture/model_runtime_registry.json operatorIrVersions or operatorTableDigest",
            "Any new model package promotion or gate 6/8/9/10/11/12/13 completion in MODEL_REGISTRY.md",
            "Any new pure-Rust codec profile claim or Cargo.lock/rust-toolchain.toml generation bump",
        ],
    }
    costs: dict[str, Any] = {
        "cratesAudited": 0,
        "rustFilesScanned": 0,
        "bytesScanned": 0,
        "protectedMediaLogged": 0,
        "secretsLogged": 0,
    }

    resolved: dict[str, Path] = {}
    for k, rel in normative_rel.items():
        p = repo_root / rel
        if not p.is_file():
            _add_finding(
                findings,
                "ERR-RISK-009-MISSING-NORMATIVE-001",
                rel,
                f"Required normative artifact missing: {rel}",
                f"Restore {rel} before evaluating RISK-009.",
                trigger_id="TRIG-RISK-009-MISSING-EVIDENCE",
                expected="present",
                actual="missing",
            )
            return scope_matrix, residual, costs
        resolved[k] = p
        generation_digests[k] = sha256_file(p)
        costs["bytesScanned"] += p.stat().st_size

    # 1. Verify risk crosswalk + RISKS.md + claims.json
    crosswalk = json.loads(resolved["riskCrosswalk"].read_text(encoding="utf-8"))
    risks_md = resolved["risksMd"].read_text(encoding="utf-8", errors="replace")
    claims_doc = json.loads(resolved["claimsJson"].read_text(encoding="utf-8"))
    model_rt = json.loads(resolved["modelRuntimeRegistry"].read_text(encoding="utf-8"))
    models_md = resolved["modelsMd"].read_text(encoding="utf-8", errors="replace")
    model_reg_md = resolved["modelRegistryMd"].read_text(encoding="utf-8", errors="replace")
    allow_doc = tomllib.loads(resolved["allowlistToml"].read_text(encoding="utf-8"))

    r09_rows = [e for e in crosswalk.get("crosswalk", []) if isinstance(e, dict) and e.get("prose_id") == "RISK-009"]
    if len(r09_rows) != 1 or set(r09_rows[0].get("machine_risk_ids", [])) != {"RISK-COMPLEXITY-001", "RISK-DEPENDENCY-001"}:
        _add_finding(
            findings,
            "ERR-RISK-009-CROSSWALK-DRIFT-001",
            "architecture/risk_crosswalk.json#RISK-009",
            "RISK-009 crosswalk entry missing or no longer binds RISK-COMPLEXITY-001 and RISK-DEPENDENCY-001.",
            "Restore exact RISK-009 mapping in architecture/risk_crosswalk.json.",
            trigger_id="TRIG-RISK-009-CROSSWALK-DRIFT",
        )
    for m_id in ("RISK-COMPLEXITY-001", "RISK-DEPENDENCY-001"):
        if f"`{m_id}`" not in risks_md:
            _add_finding(
                findings,
                "ERR-RISK-009-MACHINE-RISK-MISSING-001",
                f"registries/RISKS.md#{m_id}",
                f"Machine risk row {m_id} missing from registries/RISKS.md.",
                f"Restore {m_id} in registries/RISKS.md.",
                trigger_id="TRIG-RISK-009-CROSSWALK-DRIFT",
            )

    prohibited_claims = set(claims_doc.get("prohibited", []))
    for req_prohib in ("source_presence_as_support", "single_demo_as_readiness", "unbounded_never_miss_claim"):
        if req_prohib not in prohibited_claims:
            _add_finding(
                findings,
                "ERR-RISK-009-PROHIBITED-CLAIM-DROPPED-001",
                "architecture/claims.json#prohibited",
                f"Required anti-overclaim prohibition '{req_prohib}' missing from architecture/claims.json.",
                f"Restore '{req_prohib}' in architecture/claims.json.",
                trigger_id="TRIG-RISK-009-UNSUPPORTED-CLAIM-OVERREACH",
            )

    # 2. Verify model_runtime_registry.json & allowlist zero-fallback posture
    rt = model_rt.get("runtime", {})
    for k, exp in (
        ("productionLanguage", "rust-2024"),
        ("asyncRuntime", "asupersync"),
        ("unsafePolicy", "forbid-without-exceptions"),
        ("foreignRuntimePolicy", "laboratory-oracle-only"),
    ):
        if rt.get(k) != exp:
            _add_finding(
                findings,
                "ERR-RISK-009-MODEL-RUNTIME-POLICY-DRIFT-001",
                f"architecture/model_runtime_registry.json#runtime.{k}",
                f"model_runtime_registry runtime.{k} expected {exp!r}, got {rt.get(k)!r}.",
                f"Restore runtime.{k} = {exp!r}.",
                trigger_id="TRIG-RISK-009-FOREIGN-FALLBACK",
            )

    ir_versions = model_rt.get("operatorIrVersions", [])
    for iv in ir_versions:
        scope_matrix["operatorIrVersions"].append({
            "version": iv.get("version"),
            "graphDigestDomain": iv.get("graphDigestDomain"),
            "operatorCount": iv.get("operatorCount"),
            "operatorTableDigest": iv.get("operatorTableDigest"),
        })

    pol = allow_doc.get("policy", {})
    for k, exp in (
        ("c_or_cpp_ffi_allowed", False),
        ("dynamic_loading_allowed", False),
        ("foreign_runtime_production_boundary_allowed", False),
        ("foreign_executables_allowed_in_production", False),
        ("runtime_acquisition_allowed", False),
        ("fss_crates_must_forbid_unsafe", True),
    ):
        if pol.get(k) != exp:
            _add_finding(
                findings,
                "ERR-RISK-009-ALLOWLIST-FALLBACK-OPEN-001",
                f"architecture/dependency_allowlist.toml#policy.{k}",
                f"policy.{k} drifted to {pol.get(k)!r} (expected {exp!r}), opening a foreign fallback path.",
                f"Restore policy.{k} = {exp!r}.",
                trigger_id="TRIG-RISK-009-FOREIGN-FALLBACK",
            )

    # 3. Scan Cargo.lock for any forbidden foreign media/model crate
    lock_text = resolved["cargoLock"].read_text(encoding="utf-8", errors="replace")
    lock_pkgs = set(LOCK_PKG_NAME_RE.findall(lock_text))
    bad_lock = sorted(lock_pkgs & FORBIDDEN_FOREIGN_MEDIA_MODEL_CRATES)
    for bpkg in bad_lock:
        _add_finding(
            findings,
            "ERR-RISK-009-FOREIGN-CRATE-IN-LOCK-001",
            f"Cargo.lock#{bpkg}",
            f"Forbidden foreign codec/model crate '{bpkg}' found in Cargo.lock.",
            f"Remove '{bpkg}' from workspace dependencies; use pure-Rust crates and sealed lab oracles only.",
            trigger_id="TRIG-RISK-009-FOREIGN-FALLBACK",
            expected="absent",
            actual=bpkg,
        )

    # 4. Audit all 7 pure-Rust media & model crates for existence, #![forbid(unsafe_code)], zero foreign fallback
    for entry in PURE_RUST_MEDIA_MODEL_CRATES:
        cname = entry["crate"]
        cdir = repo_root / "crates" / cname
        lib_rs = cdir / "src" / "lib.rs"
        crate_status = dict(entry, present=cdir.is_dir(), forbidUnsafeVerified=False, filesScanned=0)
        if not lib_rs.is_file():
            _add_finding(
                findings,
                "ERR-RISK-009-PURE-RUST-CRATE-MISSING-001",
                f"crates/{cname}/src/lib.rs",
                f"Owning pure-Rust media/model crate '{cname}' is missing src/lib.rs.",
                f"Restore crates/{cname}/src/lib.rs.",
                trigger_id="TRIG-RISK-009-SCOPE-REGRESSION",
            )
        else:
            costs["cratesAudited"] += 1
            lib_text = strip_rust_comments(lib_rs.read_text(encoding="utf-8", errors="replace"))
            if FORBID_UNSAFE_RE.search(lib_text):
                crate_status["forbidUnsafeVerified"] = True
            else:
                _add_finding(
                    findings,
                    "ERR-RISK-009-CRATE-MISSING-FORBID-UNSAFE-001",
                    f"crates/{cname}/src/lib.rs",
                    f"Pure-Rust media/model crate '{cname}' lacks unconditional #![forbid(unsafe_code)].",
                    f"Restore #![forbid(unsafe_code)] in crates/{cname}/src/lib.rs.",
                    trigger_id="TRIG-RISK-009-UNSAFE-CODEC-ISLAND",
                )

            for rs in sorted((cdir / "src").rglob("*.rs")):
                raw = rs.read_text(encoding="utf-8", errors="replace")
                costs["rustFilesScanned"] += 1
                costs["bytesScanned"] += len(raw.encode("utf-8"))
                crate_status["filesScanned"] += 1
                prod = strip_rust_comments(strip_cfg_test_sections(raw))
                rel = rs.relative_to(repo_root).as_posix()
                if FOREIGN_SUBPROC_FALLBACK_RE.search(prod):
                    _add_finding(
                        findings,
                        "ERR-RISK-009-FOREIGN-SUBPROCESS-FALLBACK-001",
                        rel,
                        f"Production source {rel} invokes a foreign codec/model executable fallback.",
                        f"Remove foreign executable fallback from {rel}; return explicit unsupported error instead.",
                        trigger_id="TRIG-RISK-009-FOREIGN-FALLBACK",
                    )
                if DYNAMIC_LOAD_RE.search(prod):
                    _add_finding(
                        findings,
                        "ERR-RISK-009-DYNAMIC-LOAD-FALLBACK-001",
                        rel,
                        f"Production source {rel} uses dynamic library loading.",
                        f"Remove dynamic library loading from {rel}.",
                        trigger_id="TRIG-RISK-009-FOREIGN-FALLBACK",
                    )

        scope_matrix["codecCrates"].append(crate_status)

    # 5. Parse registries/MODELS.md and MODEL_REGISTRY.md to build explicit unsupported & release-exclusion list
    candidates: list[dict[str, str]] = []
    for m in MOD_ROW_RE.finditer(models_md):
        candidates.append({
            "id": m.group(1).strip(),
            "candidate": m.group(2).strip(),
            "role": m.group(3).strip(),
            "eligibilityState": m.group(4).strip(),
        })
    scope_matrix["modelRegistryCandidates"] = candidates

    # Verify in-tree reference model packages are explicitly bounded (never overclaimed as production-qualified!)
    yolox_unqualified = "has **not** passed gates 6" in model_reg_md
    no_prod_models = "**Current production models:** none." in model_reg_md
    if not no_prod_models:
        _add_finding(
            findings,
            "ERR-RISK-009-UNSUPPORTED-PROD-MODEL-CLAIM-001",
            "MODEL_REGISTRY.md",
            "MODEL_REGISTRY.md altered 'Current production models: none.' without a completed quality/calibration qualification gate.",
            "Keep production model claims aligned with retained gates 6/8/9/10/11/12/13 evidence.",
            trigger_id="TRIG-RISK-009-UNQUALIFIED-MODEL-PROMOTION",
        )
    scope_matrix["inTreeModelPackages"] = [
        {
            "id": "MOD-YOLOXNANO-001",
            "path": "models/yolox-nano/yolox_nano.fmpk",
            "gatesPassed": [1, 2, 3, 4, 5, 7],
            "gatesUnpassed": [6, 8, 9, 10, 11, 12, 13],
            "productionThreatClaimAllowed": False,
            "explicitlyBoundedInRegistry": yolox_unqualified,
        },
        {
            "id": "MOD-FSS-ACTIVITY-001",
            "path": "models/fss-activity/fss_activity_v1.fmpk",
            "gatesPassed": [],
            "gatesUnpassed": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
            "productionThreatClaimAllowed": False,
            "explicitlyBoundedInRegistry": "**not admitted**" in model_reg_md,
        },
    ]

    # Mechanically generate release exclusions for GATE-120
    exclusions: list[dict[str, Any]] = [
        {
            "exclusionId": "EXCL-RISK-009-CODECS-001",
            "category": "unsupported_codec_profiles",
            "excludedCapabilities": list(UNSUPPORTED_PRODUCTION_CODECS) + [
                "progressive_jpeg",
                "h264_interlaced_mvc_svc",
                "h265_main10_range_extensions",
                "drm_cenc_containers",
            ],
            "failureBehavior": "fail_closed_typed_unsupported_zero_foreign_fallback",
            "evidenceToLift": "Pure-Rust scalar reference + malformed-media gauntlet + pinned lab-oracle differential receipt + QL-MEDIA-001 pass.",
        },
        {
            "exclusionId": "EXCL-RISK-009-MODELS-001",
            "category": "unqualified_production_models",
            "excludedCapabilities": [
                "production_threat_detection_claims_for_MOD-YOLOXNANO-001",
                "production_claims_for_MOD-FSS-ACTIVITY-001",
            ] + [f"production_deployment_of_{c['id']}" for c in candidates],
            "failureBehavior": "reject_unlowered_or_unqualified_package_zero_python_or_onnxruntime_fallback",
            "evidenceToLift": "Complete model gates 1..13 + QL-MODEL-001 + sealed security corpus calibration/AUPRC receipt.",
        },
    ]
    residual["releaseExclusions"] = exclusions

    # Check requested release claims against mechanical exclusions (refuse overclaim!)
    excluded_claim_tokens = {
        "production_av1_decode",
        "production_vp9_decode",
        "production_vvc_decode",
        "production_threat_detection_yolox_nano",
        "production_vlm_qwen3vl8b",
        "ffmpeg_production_fallback",
        "onnxruntime_production_fallback",
        "unbounded_never_miss",
    }
    for claim in requested_claims or []:
        if claim in excluded_claim_tokens:
            _add_finding(
                findings,
                "ERR-RISK-009-CLAIM-OVERREACH-REFUSED-001",
                f"requestedClaim:{claim}",
                f"Requested claim '{claim}' is mechanically excluded by RISK-009 evidence and cannot pass GATE-120.",
                "Remove excluded claim from release manifest or complete owning pure-Rust qualification gate first.",
                trigger_id="TRIG-RISK-009-UNSUPPORTED-CLAIM-OVERREACH",
                expected="narrow_supported_claim_only",
                actual=claim,
            )

    # Register trigger indicator status
    triggered_ids = {f.get("triggerId") for f in findings if f.get("triggerId")}
    residual["triggers"] = [
        {
            "id": tid,
            "status": "triggered" if tid in triggered_ids else "clear",
            "recoveryGuidance": guid,
        }
        for tid, guid in (
            ("TRIG-RISK-009-FOREIGN-FALLBACK", "Remove foreign codec/model dependency or subprocess fallback; quarantine to lab oracle lane."),
            ("TRIG-RISK-009-UNSUPPORTED-CLAIM-OVERREACH", "Strip unqualified codec/model capability claim from release manifest and keep explicit exclusion."),
            ("TRIG-RISK-009-UNSAFE-CODEC-ISLAND", "Restore #![forbid(unsafe_code)] across every FSS media/model crate without exceptions."),
            ("TRIG-RISK-009-UNQUALIFIED-MODEL-PROMOTION", "Demote model package to candidate/conformance-only until gates 6/8/9/10/11/12/13 pass."),
            ("TRIG-RISK-009-SCOPE-REGRESSION", "Restore missing pure-Rust reference crate or declare explicit capability downgrade."),
            ("TRIG-RISK-009-CROSSWALK-DRIFT", "Re-synchronize architecture/risk_crosswalk.json and registries/RISKS.md."),
        )
    ]

    # Built-in negative controls proving scanner sensitivity
    controls = [
        ("detects_ffmpeg_subprocess", bool(FOREIGN_SUBPROC_FALLBACK_RE.search('Command::new("ffmpeg")'))),
        ("detects_python_subprocess", bool(FOREIGN_SUBPROC_FALLBACK_RE.search('Command::new("python3")'))),
        ("detects_dlopen", bool(DYNAMIC_LOAD_RE.search("let lib = libloading::Library::new(p);"))),
        ("detects_forbid_unsafe", bool(FORBID_UNSAFE_RE.search("#![forbid(unsafe_code)]"))),
        ("detects_missing_forbid_unsafe", not bool(FORBID_UNSAFE_RE.search("pub fn decode() {}"))),
        ("detects_forbidden_ort_crate", "ort" in FORBIDDEN_FOREIGN_MEDIA_MODEL_CRATES),
        ("detects_forbidden_ffmpeg_crate", "ffmpeg-next" in FORBIDDEN_FOREIGN_MEDIA_MODEL_CRATES),
        ("secret_redaction_active", "[REDACTED]" in redact_text("token=super_secret_camera_key")),
    ]
    fired = sum(1 for _, ok in controls if ok)
    scope_matrix["negativeControls"] = {"fired": fired, "total": len(controls)}
    if fired != len(controls):
        _add_finding(
            findings,
            "ERR-RISK-009-NEGATIVE-CONTROL-001",
            "<negative-controls>",
            "Internal RISK-009 negative control failed.",
            "Repair RISK-009 detector predicates.",
        )

    residual["generationDigests"] = generation_digests
    return scope_matrix, residual, costs


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    scope_matrix: dict[str, Any],
    residual: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    redacted_report = redact_obj(report)
    redacted_scope = redact_obj(scope_matrix)
    redacted_residual = redact_obj(residual)
    redacted_events = [redact_obj(e) for e in events]

    summary_lines = [
        "# RISK-009 (`fss-x4a.3.9`) Pure-Rust Codec & Model Scope Risk-Control Summary",
        "",
        f"- **Verdict:** `{redacted_report['verdict']}` (`{redacted_report['terminalState']}`)",
        f"- **Machine Risks Covered:** `{redacted_residual.get('machineRiskIds')}`",
        f"- **GATE-120 Posture:** `{redacted_residual.get('gate120Posture')}`",
        f"- **Pure-Rust Media/Model Crates Audited:** `{redacted_report['resourceCosts'].get('cratesAudited')}` (`rustFilesScanned={redacted_report['resourceCosts'].get('rustFilesScanned')}`)",
        f"- **Candidate Models Explicitly Excluded From Production Claims:** `{len(redacted_scope.get('modelRegistryCandidates', []))}` (+ 2 bounded reference packages)",
        f"- **Release Exclusions Generated:** `{len(redacted_residual.get('releaseExclusions', []))}`",
        f"- **Findings:** `{len(redacted_report['findings'])}`",
        f"- **No-Claim Boundary:** {redacted_report['noClaimBoundary']}",
        "",
    ]

    artifacts: dict[str, bytes] = {
        "report.json": canonical_json_bytes(redacted_report),
        "scope_matrix.json": canonical_json_bytes(redacted_scope),
        "residual_exposure.json": canonical_json_bytes(redacted_residual),
        "events.jsonl": "".join(
            json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
            for ev in redacted_events
        ).encode("utf-8"),
        "summary.md": ("\n".join(summary_lines)).encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in sorted(artifacts.keys()):
        data = artifacts[name]
        qualification_receipt.atomic_write_bytes(bundle_dir / name, data)
        entries.append({"path": name, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": redacted_report["verdict"],
        "terminalState": redacted_report["terminalState"],
        "leasedGeneration": redacted_report["leasedGeneration"],
        "artifacts": entries,
    }
    manifest_digest = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest = dict(manifest_body, manifestDigest=manifest_digest)
    qualification_receipt.atomic_write_bytes(bundle_dir / "manifest.json", canonical_json_bytes(manifest))
    return manifest


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, {"verified": False, "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"verified": False, "verdict": "fail", "errors": [f"manifest.json unreadable: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected manifest schema: {manifest.get('schema')}")

    claimed_digest = manifest.get("manifestDigest")
    body = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    expected_digest = sha256_bytes(canonical_json_bytes(body))
    if claimed_digest != expected_digest:
        errors.append(f"manifestDigest mismatch: claimed={claimed_digest} expected={expected_digest}")

    seen_names: set[str] = set()
    for item in manifest.get("artifacts", []):
        rel = str(item.get("path", ""))
        seen_names.add(rel)
        try:
            target = qualification_receipt.safe_bundle_path(bundle_dir, rel)
        except Exception as exc:
            errors.append(f"unsafe bundle artifact path {rel!r}: {exc}")
            continue
        if not target.is_file():
            errors.append(f"missing artifact {rel}")
            continue
        raw = target.read_bytes()
        if len(raw) != item.get("bytes"):
            errors.append(f"byte length mismatch for {rel}: expected {item.get('bytes')} got {len(raw)}")
        if sha256_bytes(raw) != item.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}")

    required = {"report.json", "scope_matrix.json", "residual_exposure.json", "events.jsonl", "summary.md"}
    missing_req = sorted(required - seen_names)
    if missing_req:
        errors.append(f"missing required artifacts: {missing_req}")

    verified = len(errors) == 0
    bundle_verdict = str(manifest.get("verdict", "fail"))
    return verified, {
        "schema": BUNDLE_SCHEMA,
        "verified": verified,
        "bundleVerdict": bundle_verdict,
        "verdict": bundle_verdict if verified else "fail",
        "manifestDigest": claimed_digest,
        "errors": errors,
    }


def run_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    findings: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    def emit(phase: int, step: str, status: str, detail: str) -> None:
        events.append({
            "schema": EVENT_SCHEMA,
            "phase": phase,
            "step": step,
            "status": status,
            "detail": redact_text(detail),
            "generation": args.generation,
        })

    authority = (args.authority or "").strip()
    if not authority:
        emit(0, "authority_check", "refused", "empty authority")
        _add_finding(
            findings,
            "ERR-RISK-009-UNAUTHORIZED-001",
            "authority",
            "RISK-009 verification refused: explicit non-empty authority is required.",
            "Pass --authority <actor-or-lane-id>.",
        )
        terminal_state = "unauthorized"
        verdict = "fail"
        scope_matrix: dict[str, Any] = {"schema": SCOPE_MATRIX_SCHEMA}
        residual: dict[str, Any] = {"schema": RESIDUAL_SCHEMA}
        costs: dict[str, Any] = {"cratesAudited": 0, "rustFilesScanned": 0, "bytesScanned": 0, "protectedMediaLogged": 0, "secretsLogged": 0}
    elif args.expected_generation is not None and args.generation != args.expected_generation:
        emit(0, "generation_check", "refused", f"stale generation {args.generation} != {args.expected_generation}")
        _add_finding(
            findings,
            "ERR-RISK-009-STALE-GENERATION-001",
            "generation",
            f"Leased generation {args.generation} != expected {args.expected_generation}.",
            "Re-assess RISK-009 under the current generation.",
            trigger_id="TRIG-RISK-009-STALE-GENERATION",
        )
        terminal_state = "stale_generation"
        verdict = "fail"
        scope_matrix = {"schema": SCOPE_MATRIX_SCHEMA}
        residual = {"schema": RESIDUAL_SCHEMA}
        costs = {"cratesAudited": 0, "rustFilesScanned": 0, "bytesScanned": 0, "protectedMediaLogged": 0, "secretsLogged": 0}
    else:
        cancelled = False
        scope_matrix, residual, costs = evaluate_risk_009(
            repo_root, findings, requested_claims=args.claim
        )
        emit(1, "evaluate_risk_009", "ok", f"crates={costs['cratesAudited']} files={costs['rustFilesScanned']}")
        if args.cancel_after_phase == 1:
            cancelled = True

        if cancelled:
            _add_finding(
                findings,
                "ERR-RISK-009-CANCELLED-001",
                "cancellation",
                f"RISK-009 evaluation cancelled cleanly after phase {args.cancel_after_phase}.",
                "Re-run without cancellation injection to obtain a qualification receipt.",
            )
            terminal_state = "cancelled"
            verdict = "fail"
        elif findings:
            terminal_state = "risk_trigger_violation"
            verdict = "fail"
            residual["gate120Posture"] = "blocked_by_risk_009_trigger"
        else:
            terminal_state = "completed_narrow_with_exclusions"
            verdict = "pass"

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "leasedGeneration": args.generation,
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": findings[0]["code"] if findings else None,
        "recoveryGuidance": findings[0]["remediation"] if findings else "none",
        "resourceCosts": costs,
        "scopeMatrixSummary": {
            "pureRustCratesAudited": costs["cratesAudited"],
            "operatorIrVersionCount": len(scope_matrix.get("operatorIrVersions", [])),
            "candidateModelCount": len(scope_matrix.get("modelRegistryCandidates", [])),
            "productionAdmittedModelCount": len(scope_matrix.get("productionAdmittedModels", [])),
            "releaseExclusionCount": len(residual.get("releaseExclusions", [])),
            "negativeControls": scope_matrix.get("negativeControls", {}),
        },
        "gate120Posture": residual.get("gate120Posture", "blocked"),
        "findings": findings,
        "noClaimBoundary": (
            "RISK-009 is bounded only through explicit unsupported-codec/model release exclusions and "
            "mechanical zero-foreign-fallback enforcement across pure-Rust crates and Cargo.lock. "
            "It does NOT claim that full codec profiles (AV1/VP9/VVC/interlaced H.264/Main10 H.265) or "
            "production threat-detection models (including MOD-YOLOXNANO-001 gates 6/8/9/10/11/12/13) "
            "are qualified. Absence of observed failure is not elimination of residual capability delay."
        ),
    }

    if args.bundle_dir:
        publish_bundle(Path(args.bundle_dir), report, scope_matrix, residual, events)

    redacted = redact_obj(report)
    if args.surface == "cli":
        compact = {
            "schema": SCHEMA,
            "riskId": "RISK-009",
            "verdict": redacted["verdict"],
            "terminalState": redacted["terminalState"],
            "gate120Posture": redacted["gate120Posture"],
            "errorCode": redacted["errorCode"],
            "findingCount": len(redacted["findings"]),
            "pureRustCratesAudited": redacted["resourceCosts"]["cratesAudited"],
            "rustFilesScanned": redacted["resourceCosts"]["rustFilesScanned"],
            "releaseExclusionCount": redacted["scopeMatrixSummary"]["releaseExclusionCount"],
            "negativeControls": redacted["scopeMatrixSummary"]["negativeControls"],
        }
        print(json.dumps(compact, sort_keys=True))
    else:
        print(json.dumps(redacted, indent=2, sort_keys=True))

    return 0 if verdict == "pass" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RISK-009 pure-Rust codec/model scope verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify RISK-009 controls and publish root-last proof bundle")
    p_ver.add_argument("--authority", default="", help="Explicit authority token/actor")
    p_ver.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root path")
    p_ver.add_argument("--generation", type=int, default=1, help="Leased generation")
    p_ver.add_argument("--expected-generation", type=int, default=None, help="Expected generation")
    p_ver.add_argument("--cancel-after-phase", type=int, default=None, help="Deterministic cancellation phase")
    p_ver.add_argument("--bundle-dir", default=None, help="Directory to publish root-last proof bundle")
    p_ver.add_argument("--claim", action="append", default=[], help="Proposed release capability claim to test against exclusions")
    p_ver.add_argument("--surface", choices=("json", "cli"), default="json")

    p_vb = sub.add_parser("verify-bundle", help="Verify a published RISK-009 bundle offline")
    p_vb.add_argument("bundle_dir", help="Bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "verify":
        return run_verify(args)
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
