#!/usr/bin/env python3
"""DEP-INV-002 (fss-x4a.30.88.7): Enforce DEP-INV-002 — one shipping language.

Authoritative machine contract:
  - Stable ID: `DEP-INV-002`
  - Title: `one shipping language`
  - Source: `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md`
    (SHA-256 `b63bca7ed8e027b0a1d3d779b0c39af186e850629fdfbda8fbf4f27bef29446d`)
  - Exact source contract:
      "All production FSS services, CLIs, model execution kernels, protocol implementations,
       state machines, and release qualification binaries are Rust. Python, JavaScript/TypeScript,
       Java, Go, C++, and shell are not production runtime dependencies.
       Bash remains permissible for DSR/bootstrap orchestration because it starts Rust tools and
       executes workflow specifications; it does not own surveillance semantics. The current
       Python policy checker is a bootstrap artifact and has an explicit replacement work item:
       `fss-qualify` must subsume it before the first operational release."

Verification phases:
  1. `constitution_and_mirrors`: verifies mirror byte-identity and the pinned DEP-INV-002 section,
     `architecture/dependency_constitution.json`, `architecture/dependency_allowlist.toml`,
     root `Cargo.toml` (`edition = "2024"`, `production_language = "rust"`), and pinned nightly
     `rust-toolchain.toml`.
  2. `cargo_closure_and_crates`: verifies `Cargo.lock` and real `cargo metadata --locked --offline
     --all-features` transitive closure contain zero foreign language-runtime/binding/FFI/dynamic-
     loading crates (Python/JS/TS/Java/Go/C/C++/ML/media), every FSS workspace crate uses Rust 2024
     with zero `package.links` to foreign native libraries, zero C/C++/network `build.rs` scripts,
     and zero foreign language manifests (`package.json`, `pyproject.toml`, `go.mod`, `CMakeLists.txt`,
     etc.) inside `crates/**`. Reports pending decisions separately from resolved drifts.
  3. `production_source_and_controls`: scans `crates/*/src/**` for forbidden non-Rust source files
     (explicitly distinguishing static browser-UI presentation assets under declared `web/` or
     `preview/` directories and inert `fixtures/` data files), forbidden `extern "C"` / `#[link(...)]`,
     foreign language-runtime bindings, dynamic loading, and foreign interpreter/runtime `Command::new`
     spawns; runs deterministic negative controls proving every rule actually fires.
  4. `bootstrap_orchestration_boundary`: binds the RC-18 DSR entrypoint and checks
     `fss-qualify` replacement tracking in `architecture/dependencies.json`
     and `registries/DEPENDENCIES.md`, and emits an explicit honest No-Claim boundary.

Publishes 6 secret-redacted bundle files root-last via `qualification_receipt.atomic_write_bytes`
and verifies offline via `verify-bundle` using `qualification_receipt.safe_bundle_path`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import foreign_model_runtime_absence  # noqa: E402
import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_inv_002_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_002_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_002_event.v1"
CENSUS_SCHEMA = "fss.dep_inv_002_language_census.v1"
VERIFIER_GENERATION = "fss-dep-inv-002-verifier:v2"

EXPECTED_CONSTITUTION_SHA256 = (
    "b63bca7ed8e027b0a1d3d779b0c39af186e850629fdfbda8fbf4f27bef29446d"
)
# The original document (6738178c0) predates the expanded machine mirror.
# The bytes from the invariant heading up to the next heading are unchanged.
SECTION_SHA256 = "9032a04ec51af03e4b1a9e974d7262425acfa1323894e730afcc8aa3e502a6ba"
QUALIFY_BOOTSTRAP = {
    "source": "crates/fss-cli/src/fss_cmd.rs",
    "entrypoint": "scripts/qualify.sh",
    "functionSha256": "sha256:fe6c00ce081f1f99ad886010ceb445110fab74497b22bf11a2bd3f2c236113f0",
}

CONTRACT_BASIS = {
    "stableId": "DEP-INV-002",
    "title": "one shipping language",
    "beadId": "fss-x4a.30.88.7",
    "sourceDocument": "DEPENDENCY_CONSTITUTION.md",
    "sourceDocumentSha256": EXPECTED_CONSTITUTION_SHA256,
    "invariantSectionSha256": SECTION_SHA256,
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
}

NO_CLAIM_BOUNDARY = (
    "Static Rust source and dependency checks only. Skipped and injected metadata are fixture "
    "evidence. Bash is limited to the reviewed DSR bootstrap. Python policy checks still require "
    "fss-qualify subsumption before the first operational release. No release authority."
)

# Foreign language runtime, FFI, C/C++ build, and dynamic-loading crates forbidden in production.
FORBIDDEN_FOREIGN_LANGUAGE_CRATES: dict[str, str] = {
    # Python
    "pyo3": "python_runtime_binding",
    "pyo3-ffi": "python_runtime_binding",
    "cpython": "python_runtime_binding",
    "rustpython": "python_runtime_embedding",
    "rustpython-vm": "python_runtime_embedding",
    "inline-python": "python_runtime_binding",
    "maturin": "python_packaging_bridge",
    # JavaScript / TypeScript
    "deno_core": "js_ts_runtime_embedding",
    "v8": "js_ts_runtime_embedding",
    "rusty_v8": "js_ts_runtime_embedding",
    "boa_engine": "js_ts_runtime_embedding",
    "rquickjs": "js_ts_runtime_embedding",
    "quick-js": "js_ts_runtime_embedding",
    "napi": "js_ts_native_bridge",
    "napi-sys": "js_ts_native_bridge",
    "neon": "js_ts_native_bridge",
    "node-bindgen": "js_ts_native_bridge",
    # Java / JVM
    "jni": "jvm_ffi_binding",
    "jni-sys": "jvm_ffi_binding",
    "j4rs": "jvm_ffi_binding",
    "robusta_jni": "jvm_ffi_binding",
    # Go
    "go-sys": "go_ffi_binding",
    # C / C++ FFI & native compilers
    "cxx": "cpp_ffi_bridge",
    "cxx-build": "cpp_build_bridge",
    "autocxx": "cpp_ffi_bridge",
    "bindgen": "c_cpp_ffi_generator",
    "cc": "c_cpp_compiler_bridge",
    "cmake": "c_cpp_build_system",
    "pkg-config": "native_syslib_discovery",
    "cpp": "inline_cpp_bridge",
    # Dynamic native library loading
    "libloading": "dynamic_library_loading",
    "dlopen": "dynamic_library_loading",
    "dlopen2": "dynamic_library_loading",
    # Foreign C/C++/Python ML & media runtime stacks
    "opencv": "foreign_cpp_cv_runtime",
    "ffmpeg-next": "foreign_c_media_runtime",
    "ffmpeg-sys": "foreign_c_media_runtime",
    "ffmpeg-sys-next": "foreign_c_media_runtime",
    "gstreamer": "foreign_c_media_runtime",
    "gstreamer-sys": "foreign_c_media_runtime",
    "ort": "foreign_onnx_runtime",
    "onnxruntime": "foreign_onnx_runtime",
    "tract-onnx": "foreign_onnx_runtime",
    "tract-tensorflow": "foreign_tf_runtime",
    "tch": "foreign_torch_runtime",
    "torch-sys": "foreign_torch_runtime",
    "candle-onnx": "foreign_onnx_runtime",
    "tensorflow": "foreign_tf_runtime",
    "tensorflow-sys": "foreign_tf_runtime",
    "tensorflow-lite": "foreign_tf_runtime",
    "tflite": "foreign_tf_runtime",
    "ncnn": "foreign_cpp_ml_runtime",
}

FORBIDDEN_NON_RUST_EXTENSIONS = frozenset({
    ".py", ".pyw", ".pyx", ".pxd",
    ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".kt", ".kts", ".scala",
    ".go",
    ".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".m", ".mm",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".rb", ".pl", ".php", ".lua",
})

FORBIDDEN_FOREIGN_MANIFESTS = frozenset({
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "tsconfig.json",
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "poetry.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "CMakeLists.txt",
    "Makefile",
    "meson.build",
})

# Static client-side browser presentation asset directories served verbatim over HTTP by Rust UIs.
ALLOWED_STATIC_BROWSER_UI_PREFIXES = (
    "crates/fss-cli/src/bin/fss-dashboard/web/",
    "crates/fss-cli/src/bin/fss-capture-rtsp/preview/",
)
ALLOWED_STATIC_BROWSER_UI_EXTENSIONS = frozenset({".html", ".css", ".js", ".json", ".svg", ".png", ".ico"})

# Inert test/schema/weight fixture files strictly confined under a `fixtures/` directory segment.
ALLOWED_FIXTURE_EXTENSIONS = frozenset({".http", ".json", ".toml", ".txt", ".safetensors", ".bin", ".h264", ".h265", ".jpg", ".mjpeg"})

FORBIDDEN_FOREIGN_LANGUAGE_IDENTS: frozenset[str] = frozenset(
    c.replace("-", "_") for c in FORBIDDEN_FOREIGN_LANGUAGE_CRATES
)
FOREIGN_BINDING_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?("
    + "|".join(re.escape(c) for c in sorted(FORBIDDEN_FOREIGN_LANGUAGE_IDENTS))
    + r")\b"
)

EXTERN_C_FFI_RE = re.compile(r'\bextern\s+"(?:C|C-unwind|system|stdcall|cdecl|fastcall)"')
LINK_ATTR_RE = re.compile(r"#\s*\[\s*link\s*\(")
DYNAMIC_LOAD_RE = re.compile(r"\b(?:libloading|dlopen|dlopen2|LoadLibrary[AW]?|GetProcAddress)\b")
FOREIGN_INTERPRETER_CMD_RE = re.compile(
    r'\bCommand\s*::\s*new\s*\(\s*(?:&\s*)?(?:r#*)?"(?:[^"\n]*[/\\])?(?P<program>python(?:\d+(?:\.\d+)*)?|py|pip|pip3|node|nodejs|npm|npx|yarn|pnpm|bun|deno|'
    r'java|javac|go|gcc|g\+\+|clang|clang\+\+|cc|c\+\+|cmake|make|sh|bash|zsh|dash|powershell|pwsh|cmd|'
    r'ffmpeg|ffprobe|onnxruntime|ruby|perl|php|lua)(?:\.exe)?"', re.IGNORECASE
)
BUILD_SCRIPT_FOREIGN_RE = re.compile(
    r'(?:println!\s*\(\s*(?:r#*)?"cargo::?(?:rustc-link-lib|rustc-link-search)'
    r'|\bcc\s*::\s*Build\b|\bcmake\s*::|\bbindgen\s*::|\bpkg_config\s*::|\bcxx_build\s*::|\bautocxx_build\s*::'
    r'|\bautotools\s*::|\breqwest\s*::|\bureq\s*::|\bcurl\b|\bdownload\b)'
)

PINNED_NIGHTLY_RE = re.compile(r"^nightly-\d{4}-\d{2}-\d{2}$")

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(password|passwd|secret|api_key|token)\s*[:=]\s*[^\s\"',;]{6,}"), r"\1=[REDACTED]"),
)

FORBIDDEN_BUNDLE_LEAK_MARKERS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "Authorization: Bearer",
    "SECRET_TOKEN_",
    "API_KEY_LIVE_",
    "RAW_PRIVATE_MEDIA_BYTES:",
    "VENDOR_CLOUD_TOKEN=",
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def redact_secrets(text: str) -> str:
    out = text
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj


def _add_finding(
    findings: list[dict[str, Any]],
    code: str,
    where: str,
    detail: str,
    remediation: str,
    *,
    expected: str = "compliant",
    actual: str = "violation",
) -> None:
    findings.append({
        "code": code,
        "where": redact_secrets(where),
        "detail": redact_secrets(detail),
        "expected": expected,
        "actual": actual,
        "remediation": remediation,
    })


def strip_rust_comments(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=False)


def mask_string_literals(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=True)


def strip_cfg_test_sections(text: str) -> str:
    """Remove only items that strictly require cfg(test)."""
    return foreign_model_runtime_absence.strip_cfg_test_sections(text)


def verify_constitution_and_mirrors(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    root_doc = repo_root / "DEPENDENCY_CONSTITUTION.md"
    docs_doc = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    const_json_path = repo_root / "architecture" / "dependency_constitution.json"
    allow_toml_path = repo_root / "architecture" / "dependency_allowlist.toml"
    cargo_toml_path = repo_root / "Cargo.toml"
    toolchain_path = repo_root / "rust-toolchain.toml"

    summary: dict[str, Any] = {
        "digests": {},
        "pinnedToolchainChannel": None,
        "workspaceEdition": None,
        "productionLanguage": None,
    }

    for label, p in (
        ("rootConstitutionMd", root_doc),
        ("docsConstitutionMd", docs_doc),
        ("dependencyConstitutionJson", const_json_path),
        ("dependencyAllowlistToml", allow_toml_path),
        ("rootCargoToml", cargo_toml_path),
        ("rustToolchainToml", toolchain_path),
    ):
        if not p.is_file():
            _add_finding(
                findings,
                "ERR-DEP-INV-002-MISSING-NORMATIVE-001",
                str(p.relative_to(repo_root)),
                f"Required normative artifact missing: {p.name}",
                f"Restore {p.relative_to(repo_root)} from canonical truth hierarchy.",
                expected="present",
                actual="missing",
            )
            return summary
        summary["digests"][label] = sha256_file(p)

    root_bytes = root_doc.read_bytes()
    docs_bytes = docs_doc.read_bytes()
    if root_bytes != docs_bytes:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-MIRROR-DRIFT-001",
            "DEPENDENCY_CONSTITUTION.md",
            "Root and docs/DEPENDENCY_CONSTITUTION.md mirrors diverge.",
            "Keep DEPENDENCY_CONSTITUTION.md and docs/DEPENDENCY_CONSTITUTION.md byte-identical.",
            expected="byte_identical",
            actual="diverged",
        )

    actual_sha = hashlib.sha256(root_bytes).hexdigest()
    summary["constitutionSha256"] = actual_sha
    heading = b"### `DEP-INV-002`"
    start = root_bytes.find(heading)
    end = root_bytes.find(b"### `DEP-INV-003`", start)
    section_sha = hashlib.sha256(root_bytes[start:end]).hexdigest()
    summary["invariantSectionSha256"] = section_sha
    if root_bytes.count(heading) != 1 or end < 0 or section_sha != SECTION_SHA256:
        _add_finding(
            findings, "ERR-DEP-INV-002-CONTRACT-CLAUSE-001", "DEPENDENCY_CONSTITUTION.md",
            "DEP-INV-002 is missing, duplicated or changed.",
            "Restore the exact DEP-INV-002 section including its bootstrap limits.",
            expected=SECTION_SHA256, actual=section_sha,
        )

    try:
        const_doc = json.loads(const_json_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-CONSTITUTION-PARSE-001",
            "architecture/dependency_constitution.json",
            f"Malformed JSON: {exc}",
            "Repair architecture/dependency_constitution.json.",
        )
        return summary

    prod = const_doc.get("production", {})
    summary["productionLanguage"] = prod.get("language")
    expected_prod = {
        "language": "rust-2024",
        "toolchain": "latest-accepted-pinned-nightly",
        "unsafe": "forbidden-in-all-fss-crates",
        "closedUniverse": True,
        "lockedOfflineReleaseResolution": True,
        "cCppFfi": False,
        "dynamicLoading": False,
        "foreignExecutables": False,
    }
    for k, exp in expected_prod.items():
        if prod.get(k) != exp:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-CONSTITUTION-FIELD-001",
                f"architecture/dependency_constitution.json#production.{k}",
                f"production.{k} drifted: expected {exp!r}, got {prod.get(k)!r}",
                f"Set production.{k} = {exp!r} in architecture/dependency_constitution.json.",
                expected=repr(exp),
                actual=repr(prod.get(k)),
            )

    try:
        allow_doc = tomllib.loads(allow_toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-ALLOWLIST-PARSE-001",
            "architecture/dependency_allowlist.toml",
            f"Malformed TOML: {exc}",
            "Repair architecture/dependency_allowlist.toml.",
        )
        return summary

    pol = allow_doc.get("policy", {})
    expected_pol = {
        "closed_universe": True,
        "c_or_cpp_ffi_allowed": False,
        "dynamic_loading_allowed": False,
        "foreign_runtime_production_boundary_allowed": False,
        "foreign_executables_allowed_in_production": False,
        "release_resolution_must_be_locked_and_offline": True,
    }
    for k, exp in expected_pol.items():
        if pol.get(k) != exp:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-POLICY-FIELD-001",
                f"architecture/dependency_allowlist.toml#policy.{k}",
                f"policy.{k} drifted: expected {exp!r}, got {pol.get(k)!r}",
                f"Set policy.{k} = {exp!r} in architecture/dependency_allowlist.toml.",
                expected=repr(exp),
                actual=repr(pol.get(k)),
            )

    forbidden_patterns = set(allow_doc.get("forbidden", {}).get("patterns", []))
    for req_pat in (
        "production foreign helper process",
        "production Python runtime",
        "C or C++ FFI",
        "dynamic library discovery",
    ):
        if req_pat not in forbidden_patterns:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-FORBIDDEN-PATTERN-001",
                "architecture/dependency_allowlist.toml#forbidden.patterns",
                f"Missing required forbidden language pattern: {req_pat!r}",
                f"Add {req_pat!r} to forbidden.patterns in architecture/dependency_allowlist.toml.",
                expected="present",
                actual="missing",
            )

    try:
        cargo_doc = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-CARGO-PARSE-001",
            "Cargo.toml",
            f"Malformed root Cargo.toml: {exc}",
            "Repair root Cargo.toml.",
        )
        return summary

    ws = cargo_doc.get("workspace", {})
    ws_edition = ws.get("package", {}).get("edition")
    summary["workspaceEdition"] = ws_edition
    if ws_edition != "2024":
        _add_finding(
            findings,
            "ERR-DEP-INV-002-EDITION-001",
            "Cargo.toml#workspace.package.edition",
            f"Workspace edition must be '2024', found {ws_edition!r}",
            "Pin [workspace.package].edition = '2024' in Cargo.toml.",
            expected="2024",
            actual=str(ws_edition),
        )

    fss_meta = ws.get("metadata", {}).get("fss", {})
    if fss_meta.get("production_language") != "rust":
        _add_finding(
            findings,
            "ERR-DEP-INV-002-WORKSPACE-META-001",
            "Cargo.toml#workspace.metadata.fss.production_language",
            f"Expected production_language = 'rust', got {fss_meta.get('production_language')!r}",
            "Set [workspace.metadata.fss].production_language = 'rust'.",
            expected="rust",
            actual=str(fss_meta.get("production_language")),
        )
    if fss_meta.get("foreign_runtime_role") != "sealed_laboratory_oracle_only":
        _add_finding(
            findings,
            "ERR-DEP-INV-002-WORKSPACE-META-002",
            "Cargo.toml#workspace.metadata.fss.foreign_runtime_role",
            f"Expected foreign_runtime_role = 'sealed_laboratory_oracle_only', got {fss_meta.get('foreign_runtime_role')!r}",
            "Set [workspace.metadata.fss].foreign_runtime_role = 'sealed_laboratory_oracle_only'.",
            expected="sealed_laboratory_oracle_only",
            actual=str(fss_meta.get("foreign_runtime_role")),
        )

    try:
        tc_doc = tomllib.loads(toolchain_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-TOOLCHAIN-PARSE-001",
            "rust-toolchain.toml",
            f"Malformed rust-toolchain.toml: {exc}",
            "Repair rust-toolchain.toml.",
        )
        return summary

    channel = tc_doc.get("toolchain", {}).get("channel", "")
    summary["pinnedToolchainChannel"] = channel
    if not isinstance(channel, str) or not PINNED_NIGHTLY_RE.fullmatch(channel):
        _add_finding(
            findings,
            "ERR-DEP-INV-002-TOOLCHAIN-PIN-001",
            "rust-toolchain.toml#toolchain.channel",
            f"Toolchain channel must be a dated pinned nightly (nightly-YYYY-MM-DD), got {channel!r}",
            "Pin rust-toolchain.toml channel to an exact dated nightly toolchain.",
            expected="nightly-YYYY-MM-DD",
            actual=str(channel),
        )

    return summary


def _load_cargo_metadata(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata_json_path: Path | None,
    skip_cargo_metadata: bool,
) -> dict[str, Any] | None:
    if metadata_json_path is not None:
        try:
            return json.loads(metadata_json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-METADATA-READ-001",
                str(metadata_json_path),
                f"Failed to parse injected metadata JSON: {exc}",
                "Supply valid `cargo metadata --format-version 1` JSON.",
            )
            return None
    if skip_cargo_metadata:
        return None
    try:
        proc = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"],
            cwd=str(repo_root), capture_output=True, text=True, check=False, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        _add_finding(
            findings, "ERR-DEP-INV-002-METADATA-EXEC-001", "cargo metadata",
            f"Offline cargo metadata unavailable ({type(exc).__name__}).",
            "Restore the pinned toolchain and locked offline dependencies.",
        )
        return None
    if proc.returncode != 0:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-METADATA-EXEC-001",
            "cargo metadata --locked --offline --all-features",
            f"cargo metadata failed with exit {proc.returncode}.",
            "Ensure Cargo.lock is synchronized and offline cargo metadata succeeds.",
            expected="exit_0",
            actual=f"exit_{proc.returncode}",
        )
        return None
    try:
        return json.loads(proc.stdout)
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-METADATA-PARSE-001",
            "cargo metadata stdout",
            f"Failed to parse cargo metadata JSON: {exc}",
            "Inspect cargo metadata output.",
        )
        return None


def _metadata_shape(meta: Any) -> bool:
    def strings(items: Any) -> bool:
        return isinstance(items, list) and all(isinstance(i, str) and i for i in items)

    if not isinstance(meta, dict) or not isinstance(meta.get("resolve"), dict):
        return False
    packages, members = meta.get("packages"), meta.get("workspace_members")
    nodes = meta["resolve"].get("nodes")
    if not (isinstance(packages, list) and packages and strings(members) and members and isinstance(nodes, list)):
        return False
    return all(
        isinstance(pkg, dict) and strings([pkg.get(k) for k in ("name", "version", "id")])
        and isinstance(pkg.get("targets"), list)
        and all(isinstance(t, dict) and strings(t.get("kind")) for t in pkg["targets"])
        for pkg in packages
    ) and all(
        isinstance(node, dict) and strings([node.get("id")]) and strings(node.get("features"))
        for node in nodes
    )


def verify_cargo_closure_and_crates(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata_json_path: Path | None = None,
    skip_cargo_metadata: bool = False,
) -> dict[str, Any]:
    lock_path = repo_root / "Cargo.lock"
    allow_path = repo_root / "architecture" / "dependency_allowlist.toml"
    summary: dict[str, Any] = {
        "cargoLockDigest": None,
        "cargoMetadataDigest": None,
        "metadataMode": "skipped" if skip_cargo_metadata and metadata_json_path is None else ("injected" if metadata_json_path else "live_locked_offline"),
        "workspaceCrateCount": 0,
        "workspaceCrates": [],
        "lockPackageCount": 0,
        "resolvedPackageCount": 0,
        "featureClosureDigest": None,
        "targetClosureDigest": None,
        "targetKinds": [],
        "buildScriptCount": 0,
        "procMacroCrateCount": 0,
        "pendingOwnerDecisions": {},
        "resolvedDrifts": {},
        "foreignManifestsInCrates": [],
    }

    allow_doc: dict[str, Any] = {}
    if allow_path.is_file():
        try:
            allow_doc = tomllib.loads(allow_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _add_finding(findings, "ERR-DEP-INV-002-ALLOWLIST-PARSE-001", "architecture/dependency_allowlist.toml",
                         "Cannot read the dependency policy.", "Restore the normative policy.")
            return summary
        summary["resolvedDrifts"] = allow_doc.get("resolved_drifts", {})
        for dec_id, info in allow_doc.get("pending_owner_decisions", {}).items():
            summary["pendingOwnerDecisions"][dec_id] = {
                "registryRow": info.get("registry_row"),
                "crates": list(info.get("crates", [])),
                "status": "pending_owner_decision",
            }

    locked = Counter()
    if not lock_path.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-002-LOCKFILE-MISSING-001",
            "Cargo.lock",
            "Cargo.lock is missing.",
            "Commit deterministic Cargo.lock for locked-offline release resolution.",
            expected="present",
            actual="missing",
        )
    else:
        lock_bytes = lock_path.read_bytes()
        summary["cargoLockDigest"] = sha256_bytes(lock_bytes)
        try:
            packages = tomllib.loads(lock_bytes.decode("utf-8"))["package"]
            if not isinstance(packages, list) or not packages or not all(
                isinstance(p, dict) and all(isinstance(p.get(k), str) and p[k] for k in ("name", "version"))
                for p in packages
            ):
                raise ValueError
            locked = Counter((p["name"], p["version"]) for p in packages)
        except (ValueError, KeyError, TypeError):
            _add_finding(findings, "ERR-DEP-INV-002-LOCKFILE-MISSING-001", "Cargo.lock",
                         "Missing or malformed package list.", "Restore the locked package graph.")
        summary["lockPackageCount"] = locked.total()
        for pkg in sorted({name for name, _ in locked}):
            if pkg in FORBIDDEN_FOREIGN_LANGUAGE_CRATES:
                role = FORBIDDEN_FOREIGN_LANGUAGE_CRATES[pkg]
                _add_finding(
                    findings,
                    "ERR-DEP-INV-002-LOCK-FOREIGN-CRATE-001",
                    f"Cargo.lock#{pkg}",
                    f"Forbidden foreign language/FFI/runtime crate '{pkg}' ({role}) in Cargo.lock.",
                    f"Remove '{pkg}' from the production dependency closure; implement semantics in pure Rust.",
                    expected="pure_rust_closure",
                    actual=f"foreign_crate:{pkg}:{role}",
                )

    # Scan every crate manifest, build script, and forbidden foreign manifest under crates/.
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for mf in sorted(crates_dir.glob("*/Cargo.toml")):
            rel_mf = mf.relative_to(repo_root).as_posix()
            try:
                cdoc = tomllib.loads(mf.read_text(encoding="utf-8"))
            except Exception as exc:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-002-CRATE-TOML-001",
                    rel_mf,
                    f"Malformed crate Cargo.toml: {exc}",
                    f"Repair {rel_mf}.",
                )
                continue
            pkg = cdoc.get("package", {})
            cname = pkg.get("name", mf.parent.name)
            edition = pkg.get("edition")
            edition_ok = edition == "2024" or (isinstance(edition, dict) and edition.get("workspace") is True)
            if not edition_ok:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-002-CRATE-EDITION-001",
                    rel_mf,
                    f"Crate '{cname}' edition is {edition!r}, expected '2024' or workspace = true.",
                    f"Set edition.workspace = true or edition = '2024' in {rel_mf}.",
                    expected="2024",
                    actual=repr(edition),
                )
            links = pkg.get("links")
            if links is not None:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-002-CRATE-LINKS-001",
                    rel_mf,
                    f"FSS workspace crate '{cname}' declares native package.links = {links!r}.",
                    f"Remove native library linkage from {rel_mf}; FSS crates must be pure Rust.",
                    expected="no_native_links",
                    actual=str(links),
                )
            for dep_sec in ("dependencies", "build-dependencies", "dev-dependencies"):
                deps = cdoc.get(dep_sec, {})
                if isinstance(deps, dict):
                    for dep_name in sorted(deps.keys()):
                        if dep_name in FORBIDDEN_FOREIGN_LANGUAGE_CRATES:
                            role = FORBIDDEN_FOREIGN_LANGUAGE_CRATES[dep_name]
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-002-MANIFEST-FOREIGN-DEP-001",
                                f"{rel_mf}#{dep_sec}.{dep_name}",
                                f"Crate '{cname}' declares forbidden foreign language/FFI dependency '{dep_name}' ({role}) in {dep_sec}.",
                                f"Remove '{dep_name}' from {rel_mf}.",
                                expected="pure_rust_dependency",
                                actual=f"{dep_name}:{role}",
                            )
            summary["workspaceCrates"].append(cname)

        summary["workspaceCrateCount"] = len(summary["workspaceCrates"])

        for bs in sorted(crates_dir.glob("*/build.rs")):
            summary["buildScriptCount"] += 1
            rel_bs = bs.relative_to(repo_root).as_posix()
            raw = strip_rust_comments(bs.read_text(encoding="utf-8", errors="replace"))
            if BUILD_SCRIPT_FOREIGN_RE.search(raw):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-002-BUILD-SCRIPT-FOREIGN-001",
                    rel_bs,
                    "build.rs invokes C/C++ compilation, native linking, FFI generation, or network download.",
                    f"Remove foreign build/link/download logic from {rel_bs}.",
                    expected="pure_rust_build_script",
                    actual="foreign_native_or_network_build_script",
                )

        for p in sorted(crates_dir.rglob("*")):
            if not p.is_file():
                continue
            if any(part in {"target", ".git", ".claude"} for part in p.relative_to(crates_dir).parts):
                continue
            if p.name in FORBIDDEN_FOREIGN_MANIFESTS:
                rel_p = p.relative_to(repo_root).as_posix()
                summary["foreignManifestsInCrates"].append(rel_p)
                _add_finding(
                    findings,
                    "ERR-DEP-INV-002-FOREIGN-MANIFEST-001",
                    rel_p,
                    f"Non-Rust language/build manifest '{p.name}' found inside workspace crate tree.",
                    f"Remove {rel_p} from crates/; production crates must be Rust-only.",
                    expected="no_foreign_manifests",
                    actual=rel_p,
                )

    meta = _load_cargo_metadata(
        repo_root,
        findings,
        metadata_json_path=metadata_json_path,
        skip_cargo_metadata=skip_cargo_metadata,
    )
    if not summary["workspaceCrateCount"]:
        _add_finding(findings, "ERR-DEP-INV-002-CRATE-TOML-001", "crates",
                     "No workspace crate manifests found.", "Restore the workspace sources.")
    if meta is None and skip_cargo_metadata and metadata_json_path is None:
        return summary
    if not _metadata_shape(meta):
        _add_finding(findings, "ERR-DEP-INV-002-METADATA-PARSE-001", "cargo metadata",
                     "Missing or malformed metadata records.", "Supply complete Cargo format 1 metadata.")
    else:
        pkgs = meta.get("packages", [])
        resolve_nodes = meta.get("resolve", {}).get("nodes", [])
        ws_members = set(meta.get("workspace_members", []))
        package_ids = {p["id"] for p in pkgs}
        resolved = Counter((p["name"], p["version"]) for p in pkgs)
        if not resolved <= locked:
            _add_finding(findings, "ERR-DEP-INV-002-METADATA-PARSE-001", "cargo metadata",
                         "Resolved package versions disagree with Cargo.lock.",
                         "Rebuild locked offline metadata for this exact source tree.")
        member_names = sorted(p["name"] for p in pkgs if p["id"] in ws_members)
        if (len(package_ids) != len(pkgs) or len(ws_members) != len(meta["workspace_members"])
                or not ws_members <= package_ids or member_names != sorted(summary["workspaceCrates"])
                or len(resolve_nodes) != len(pkgs) or {node["id"] for node in resolve_nodes} != package_ids
                or any(not p["targets"] or any(not t["kind"] for t in p["targets"]) for p in pkgs)):
            _add_finding(findings, "ERR-DEP-INV-002-METADATA-PARSE-001", "cargo metadata",
                         "Workspace, packages, targets and resolved nodes disagree.",
                         "Rebuild locked offline metadata for this exact source tree.")
        summary["resolvedPackageCount"] = len(pkgs)

        canonical_closure: list[dict[str, Any]] = []
        target_kinds: set[str] = set()
        proc_macros: list[str] = []

        for pkg in sorted(pkgs, key=lambda x: (x.get("name", ""), x.get("version", ""), x.get("id", ""))):
            pname = pkg.get("name", "")
            pver = pkg.get("version", "")
            pid = pkg.get("id", "")
            links = pkg.get("links")
            targets = pkg.get("targets", [])
            kinds = sorted({k for t in targets for k in t.get("kind", [])})
            target_kinds.update(kinds)
            if "proc-macro" in kinds:
                proc_macros.append(f"{pname}@{pver}")
            canonical_closure.append({
                "name": pname,
                "version": pver,
                "edition": pkg.get("edition"),
                "links": links,
                "kinds": kinds,
                "workspace": pid in ws_members,
            })

            if pname in FORBIDDEN_FOREIGN_LANGUAGE_CRATES:
                role = FORBIDDEN_FOREIGN_LANGUAGE_CRATES[pname]
                _add_finding(
                    findings,
                    "ERR-DEP-INV-002-METADATA-FOREIGN-CRATE-001",
                    f"cargo-metadata#{pname}@{pver}",
                    f"Resolved closure contains forbidden foreign language/FFI/runtime crate '{pname}@{pver}' ({role}).",
                    f"Eliminate dependency path pulling '{pname}' into the workspace closure.",
                    expected="pure_rust_closure",
                    actual=f"{pname}@{pver}:{role}",
                )

            if pid in ws_members:
                if pkg.get("edition") != "2024":
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-002-METADATA-EDITION-001",
                        f"cargo-metadata#{pname}",
                        f"Workspace member '{pname}' resolved edition {pkg.get('edition')!r}, expected '2024'.",
                        f"Set edition = '2024' for '{pname}'.",
                        expected="2024",
                        actual=str(pkg.get("edition")),
                    )
                if links is not None:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-002-METADATA-LINKS-001",
                        f"cargo-metadata#{pname}",
                        f"Workspace member '{pname}' declares native links = {links!r}.",
                        f"Remove native library linkage from '{pname}'.",
                        expected="none",
                        actual=str(links),
                    )
                for tgt in targets:
                    for k in tgt.get("kind", []):
                        if k in {"cdylib", "staticlib"}:
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-002-METADATA-FFI-TARGET-001",
                                f"cargo-metadata#{pname}:{tgt.get('name')}",
                                f"Workspace member '{pname}' exports C-ABI target kind '{k}'.",
                                f"Remove '{k}' C-ABI target from '{pname}' unless constitutionally admitted.",
                                expected="rust_native_target_kind",
                                actual=k,
                            )

        # Cargo embeds checkout and registry-cache paths in IDs and target paths.
        # Bind the package identity and target path within that package instead.
        identities = {
            p["id"]: f"workspace:{p['name']}@{p['version']}" if p["id"] in ws_members else p["id"]
            for p in pkgs
        }
        targets = []
        for pkg in sorted(pkgs, key=lambda p: identities[p["id"]]):
            records = []
            for target in pkg["targets"]:
                record = dict(target)
                if "src_path" in target:
                    try:
                        base = Path(pkg["manifest_path"]).parent
                        record["src_path"] = Path(target["src_path"]).relative_to(base).as_posix()
                    except (KeyError, TypeError, ValueError):
                        _add_finding(findings, "ERR-DEP-INV-002-METADATA-PARSE-001", "cargo metadata",
                                     "Invalid target source path.", "Check the package source closure.")
                records.append(record)
            targets.append({"id": identities[pkg["id"]], "targets": records})
        feature_nodes = sorted(
            (
                {
                    "id": identities.get(n["id"], n["id"]),
                    "features": sorted(n.get("features", [])),
                }
                for n in resolve_nodes
            ),
            key=lambda x: str(x.get("id", "")),
        )
        summary["targetKinds"] = sorted(target_kinds)
        summary["targetClosureDigest"] = sha256_bytes(canonical_json_bytes(targets))
        summary["procMacroCrateCount"] = len(proc_macros)
        summary["cargoMetadataDigest"] = sha256_bytes(canonical_json_bytes(canonical_closure))
        summary["featureClosureDigest"] = sha256_bytes(canonical_json_bytes(feature_nodes))

    return summary


def run_negative_controls(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Prove every static language/FFI/process/build rule fires on adversarial samples."""
    controls = [
        ("python_binding", "use pyo3::prelude::*;"),
        ("js_binding", "use deno_core::JsRuntime;"),
        ("java_binding", "use jni::JNIEnv;"),
        ("cpp_binding", "use cxx::UniquePtr;"),
        ("extern_c_ffi", 'extern "C" { fn foreign_decode(x: i32) -> i32; }'),
        ("link_attribute", '#[link(name = "avcodec")]'),
        ("dynamic_load", 'let lib = libloading::Library::new("libfoo.so");'),
        ("python_process", 'std::process::Command::new("python3")'),
        ("node_process", 'std::process::Command::new("node")'),
        ("shell_process", 'std::process::Command::new("bash")'),
        ("java_process", 'std::process::Command::new("java")'),
        ("go_process", 'std::process::Command::new("go")'),
        ("build_rs_cc", 'cc::Build::new().file("foo.c").compile("foo");'),
        ("build_rs_link", 'println!("cargo:rustc-link-lib=opencv_core");'),
    ]
    fired = 0
    for name, sample in controls:
        masked = mask_string_literals(sample)
        hit = bool(
            foreign_model_runtime_absence.find_crate_bindings(
                masked, FORBIDDEN_FOREIGN_LANGUAGE_IDENTS, pre_cleaned=True
            )
            or EXTERN_C_FFI_RE.search(sample)
            or LINK_ATTR_RE.search(sample)
            or DYNAMIC_LOAD_RE.search(masked)
            or FOREIGN_INTERPRETER_CMD_RE.search(sample)
            or BUILD_SCRIPT_FOREIGN_RE.search(sample)
        )
        if hit:
            fired += 1
        else:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-NEGATIVE-CONTROL-001",
                f"<negative-control:{name}>",
                f"Adversarial sample '{sample}' failed to trip any DEP-INV-002 scanner rule.",
                "Fix scanner regex coverage so this violation family cannot evade detection.",
                expected="rule_fired",
                actual="rule_blind",
            )
    return {"fired": fired, "total": len(controls)}


def _bootstrap_offset(rel: str, source: str, masked: str) -> int | None:
    """Identify one reviewed command, never exempt an entire file or a program name."""
    if rel != QUALIFY_BOOTSTRAP["source"]:
        return None
    name = "run_qualification_bootstrap"
    if masked.count(name) != 2 or "let output = match run_qualification_bootstrap(&repo_root, args) {" not in masked:
        return None
    helper = re.search(r"^fn run_qualification_bootstrap\(.*?^}\n", source, re.M | re.S)
    if not helper or sha256_bytes(helper.group().encode()) != QUALIFY_BOOTSTRAP["functionSha256"]:
        return None
    return source.index('Command::new("bash")', helper.start(), helper.end())


def verify_production_source_and_controls(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    crates_dir = repo_root / "crates"
    rust_files_scanned = 0
    source_hashes: dict[str, str] = {}
    bootstrap_processes: list[dict[str, str]] = []
    static_browser_assets: list[str] = []
    inert_fixtures: list[str] = []
    unexpected_non_rust: list[str] = []

    if crates_dir.is_dir():
        for src_dir in sorted(crates_dir.glob("*/src")):
            for p in sorted(src_dir.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(repo_root).as_posix()
                content = p.read_bytes()
                source_hashes[rel] = sha256_bytes(content)
                suffix = p.suffix.lower()
                if suffix == ".rs":
                    rust_files_scanned += 1
                    try:
                        raw_full = content.decode("utf-8").replace("\r\n", "\n")
                    except UnicodeDecodeError:
                        _add_finding(findings, "ERR-DEP-INV-002-NON-RUST-SRC-001", rel,
                                     "Rust source is not UTF-8.", "Restore valid Rust source.")
                        continue
                    prod_only = strip_rust_comments(strip_cfg_test_sections(raw_full))
                    masked = mask_string_literals(prod_only)
                    extern_masked = foreign_model_runtime_absence.lex_rust(
                        prod_only, mask_strings=True, preserve_extern=True
                    )

                    for crate_ident in foreign_model_runtime_absence.find_crate_bindings(
                        masked, FORBIDDEN_FOREIGN_LANGUAGE_IDENTS, pre_cleaned=True
                    ):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-002-SRC-FOREIGN-BINDING-001",
                            rel,
                            f"Production Rust source imports foreign language/FFI crate '{crate_ident}'.",
                            f"Remove foreign crate binding '{crate_ident}' from {rel}.",
                            expected="pure_rust_imports",
                            actual=crate_ident,
                        )
                    if EXTERN_C_FFI_RE.search(extern_masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-002-SRC-EXTERN-FFI-001",
                            rel,
                            "Production Rust source declares C/C++/system FFI extern ABI block.",
                            f"Remove extern C/system FFI from {rel}; FSS crates are pure safe Rust.",
                            expected="no_extern_c_ffi",
                            actual="extern_ffi_present",
                        )
                    if LINK_ATTR_RE.search(prod_only):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-002-SRC-LINK-ATTR-001",
                            rel,
                            "Production Rust source contains #[link(...)] native library attribute.",
                            f"Remove #[link(...)] from {rel}.",
                            expected="no_native_link_attr",
                            actual="link_attr_present",
                        )
                    if DYNAMIC_LOAD_RE.search(masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-002-SRC-DYNAMIC-LOAD-001",
                            rel,
                            "Production Rust source references dynamic native library loading.",
                            f"Remove dynamic library loading from {rel}.",
                            expected="no_dynamic_loading",
                            actual="dynamic_load_present",
                        )
                    bootstrap = _bootstrap_offset(rel, prod_only, masked)
                    for m in FOREIGN_INTERPRETER_CMD_RE.finditer(prod_only):
                        if m.start() == bootstrap:
                            bootstrap_processes.append(QUALIFY_BOOTSTRAP)
                            continue
                        program = m.group("program")
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-002-SRC-FOREIGN-PROCESS-001",
                            rel,
                            f"Production Rust source spawns a foreign interpreter ({program}).",
                            f"Remove foreign runtime/interpreter subprocess spawn from {rel}.",
                            expected="no_foreign_runtime_subprocess",
                            actual=program,
                        )
                    continue

                # Non-.rs file inside crates/*/src: classify strictly and fail closed on foreign code!
                if rel.startswith(ALLOWED_STATIC_BROWSER_UI_PREFIXES) and suffix in ALLOWED_STATIC_BROWSER_UI_EXTENSIONS:
                    static_browser_assets.append(rel)
                elif "/fixtures/" in rel and suffix in ALLOWED_FIXTURE_EXTENSIONS:
                    inert_fixtures.append(rel)
                elif suffix in FORBIDDEN_NON_RUST_EXTENSIONS or suffix == ".js":
                    unexpected_non_rust.append(rel)
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-002-NON-RUST-SRC-001",
                        rel,
                        f"Forbidden non-Rust source file '{rel}' ({suffix}) inside production crate tree.",
                        f"Remove {rel} from crates/*/src/; all production services/kernels/CLIs must be Rust.",
                        expected="rust_only_crate_src",
                        actual=rel,
                    )
                else:
                    unexpected_non_rust.append(rel)
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-002-UNCLASSIFIED-ASSET-001",
                        rel,
                        f"Unclassified non-Rust file '{rel}' inside production crate src tree.",
                        f"Move {rel} out of crates/*/src/ or classify as explicit inert fixture.",
                        expected="rust_or_declared_asset",
                        actual=rel,
                    )

    if not rust_files_scanned:
        _add_finding(findings, "ERR-DEP-INV-002-NON-RUST-SRC-001", "crates",
                     "Missing production Rust sources.", "Restore the workspace sources.")
    controls = run_negative_controls(findings)
    return {
        "schema": CENSUS_SCHEMA,
        "sourceDigest": sha256_bytes(canonical_json_bytes(source_hashes)),
        "bootstrapProcesses": bootstrap_processes,
        "productionRustFilesScanned": rust_files_scanned,
        "staticBrowserUiAssets": static_browser_assets,
        "inertFixtureFiles": inert_fixtures,
        "unexpectedNonRustFiles": unexpected_non_rust,
        "negativeControls": controls,
    }


def verify_bootstrap_orchestration_boundary(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    deps_json_path = repo_root / "architecture" / "dependencies.json"
    deps_md_path = repo_root / "registries" / "DEPENDENCIES.md"
    qualify_sh = repo_root / "scripts" / "qualify.sh"
    check_policy_py = repo_root / "scripts" / "check-policy.py"

    summary: dict[str, Any] = {
        "qualifyShPresent": qualify_sh.is_file(),
        "qualifyShDigest": sha256_file(qualify_sh) if qualify_sh.is_file() else None,
        "bootstrapPolicyCheckerPresent": check_policy_py.is_file(),
        "futureOwnerTracked": None,
        "bootstrapScriptsNote": (
            "Bash DSR/bootstrap orchestration (scripts/qualify.sh) and bootstrap Python checkers "
            "(scripts/check-policy.py) are outside Rust production binaries and tracked for "
            "fss-qualify subsumption per DEP-INV-002."
        ),
    }

    if not qualify_sh.is_file() or qualify_sh.resolve() != qualify_sh:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-QUALIFY-SH-001",
            "scripts/qualify.sh",
            "Canonical Bash DSR/bootstrap orchestration entrypoint scripts/qualify.sh is missing.",
            "Restore scripts/qualify.sh.",
            expected="present",
            actual="missing",
        )

    if deps_json_path.is_file():
        try:
            deps_doc = json.loads(deps_json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-DEPS-JSON-001",
                "architecture/dependencies.json",
                f"Malformed architecture/dependencies.json: {exc}",
                "Repair architecture/dependencies.json.",
            )
            deps_doc = {}
        future_owner = deps_doc.get("futureOwner")
        summary["futureOwnerTracked"] = future_owner
        if future_owner != "fss-qualify":
            _add_finding(
                findings,
                "ERR-DEP-INV-002-FSS-QUALIFY-TRACKING-001",
                "architecture/dependencies.json#futureOwner",
                f"Expected futureOwner == 'fss-qualify' for Python policy checker replacement, got {future_owner!r}",
                "Track futureOwner = 'fss-qualify' in architecture/dependencies.json per DEP-INV-002.",
                expected="fss-qualify",
                actual=str(future_owner),
            )
        rationale = str(deps_doc.get("ownerRationale", ""))
        if "DEP-INV-002" not in rationale or "fss-qualify" not in rationale:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-FSS-QUALIFY-RATIONALE-001",
                "architecture/dependencies.json#ownerRationale",
                "ownerRationale does not explicitly bind DEP-INV-002 to fss-qualify replacement.",
                "Record DEP-INV-002 fss-qualify replacement rationale in architecture/dependencies.json.",
                expected="mentions_DEP-INV-002_and_fss-qualify",
                actual="missing_binding",
            )
    else:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-DEPS-JSON-MISSING-001",
            "architecture/dependencies.json",
            "architecture/dependencies.json missing.",
            "Restore architecture/dependencies.json.",
        )

    if deps_md_path.is_file():
        md_text = deps_md_path.read_text(encoding="utf-8", errors="replace")
        if "fss-qualify" not in md_text:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-DEPS-MD-001",
                "registries/DEPENDENCIES.md",
                "registries/DEPENDENCIES.md does not mirror futureOwner `fss-qualify`.",
                "Keep registries/DEPENDENCIES.md synchronized with architecture/dependencies.json.",
            )

    else:
        _add_finding(findings, "ERR-DEP-INV-002-DEPS-MD-001", "registries/DEPENDENCIES.md",
                     "Missing dependency registry mirror.", "Restore registries/DEPENDENCIES.md.")
    return summary


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    census: dict[str, Any],
    closure_summary: dict[str, Any],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    redacted_report = redact_obj(report)
    redacted_events = [redact_obj(e) for e in events]
    redacted_census = redact_obj(census)
    redacted_closure = redact_obj(closure_summary)
    redacted_findings = redact_obj(report.get("findings", []))

    payloads: list[tuple[str, bytes]] = [
        ("report.json", canonical_json_bytes(redacted_report)),
        (
            "events.jsonl",
            "".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in redacted_events).encode("utf-8"),
        ),
        ("language_census.json", canonical_json_bytes(redacted_census)),
        ("closure_summary.json", canonical_json_bytes(redacted_closure)),
        ("findings.json", canonical_json_bytes(redacted_findings)),
    ]

    artifacts: dict[str, dict[str, Any]] = {}
    for rel_name, data in payloads:
        target = bundle_dir / rel_name
        qualification_receipt.atomic_write_bytes(target, data)
        artifacts[rel_name] = {
            "path": rel_name,
            "bytes": len(data),
            "sha256": sha256_bytes(data),
        }

    manifest = {
        "schema": BUNDLE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": redacted_report.get("verdict"),
        "terminalState": redacted_report.get("terminalState"),
        "errorCode": redacted_report.get("errorCode"),
        "noClaimBoundary": NO_CLAIM_BOUNDARY,
        "artifacts": artifacts,
    }
    manifest["manifestDigest"] = sha256_bytes(canonical_json_bytes(manifest))
    qualification_receipt.atomic_write_bytes(bundle_dir / "manifest.json", canonical_json_bytes(manifest))
    return manifest


def _check_proof(manifest: dict, payloads: dict, require_live: bool) -> list[str]:
    report = payloads["report.json"]
    events = payloads["events.jsonl"]
    closure = payloads["closure_summary.json"]
    census = payloads["language_census.json"]
    findings = payloads["findings.json"]
    if not all(isinstance(item, dict) for item in (report, closure, census, *events)) or not isinstance(findings, list):
        return ["invalid proof record type"]
    if (report.get("schema") != SCHEMA or report.get("contractBasis") != CONTRACT_BASIS
            or report.get("verifierGeneration") != VERIFIER_GENERATION
            or report.get("noClaimBoundary") != NO_CLAIM_BOUNDARY
            or report.get("closureScan") != closure or report.get("languageCensus") != census
            or report.get("findings") != findings or not events
            or any(e.get("schema") != EVENT_SCHEMA or e.get("seq") != i for i, e in enumerate(events))):
        return ["inconsistent report, events or supporting records"]
    for key in ("verdict", "terminalState", "errorCode", "contractBasis", "verifierGeneration", "noClaimBoundary"):
        if key not in report or manifest.get(key) != report[key]:
            return [f"manifest and report disagree on {key}"]
    if report["verdict"] != "pass":
        if require_live:
            return ["live qualification requires a passing report"]
        # A verified negative bundle is evidence of a refusal, never a pass.
        valid = {"fail": ("policy_violation", "unauthorized", "stale_generation"), "cancelled": ("cancelled",)}
        if not any(report["verdict"] == v and report["terminalState"] in states for v, states in valid.items()):
            return ["invalid negative outcome"]
        return []
    phases = ["constitution_and_mirrors", "cargo_closure_and_crates",
              "production_source_and_controls", "bootstrap_orchestration_boundary"]
    if (report["terminalState"] != "completed" or report["errorCode"] is not None or findings
            or type(report.get("leasedGeneration")) is not int or report["leasedGeneration"] < 1
            or [e.get("phase") for e in events] != phases
            or any(e.get("status") != "ok" or e.get("detail") != {"newFindings": 0} for e in events)):
        return ["incomplete or contradictory passing evidence"]
    controls = census.get("negativeControls")
    if (census.get("schema") != CENSUS_SCHEMA or controls != run_negative_controls([])
            or type(controls.get("total")) is not int or controls["total"] <= 0
            or controls.get("fired") != controls["total"] or census.get("unexpectedNonRustFiles") != []
            or census.get("bootstrapProcesses") not in ([], [QUALIFY_BOOTSTRAP])
            or closure.get("foreignManifestsInCrates") != []):
        return ["invalid language census or negative controls"]
    if require_live:
        constitution = report.get("constitution")
        boundary = report.get("bootstrapBoundary")
        if (not isinstance(constitution, dict) or not isinstance(boundary, dict)
                or not isinstance(constitution.get("digests"), dict)
                or not isinstance(constitution.get("pinnedToolchainChannel"), str)
                or not PINNED_NIGHTLY_RE.fullmatch(constitution["pinnedToolchainChannel"])
                or constitution.get("invariantSectionSha256") != SECTION_SHA256
                or constitution.get("productionLanguage") != "rust-2024"
                or constitution.get("workspaceEdition") != "2024"
                or boundary.get("qualifyShPresent") is not True
                or boundary.get("futureOwnerTracked") != "fss-qualify"):
            return ["missing constitution or bootstrap proof"]
        counts = (closure.get("workspaceCrateCount"), closure.get("resolvedPackageCount"),
                  closure.get("lockPackageCount"), census.get("productionRustFilesScanned"))
        digests = (constitution["digests"].get("rustToolchainToml"),
                   census.get("sourceDigest"), closure.get("cargoMetadataDigest"),
                   closure.get("cargoLockDigest"), closure.get("featureClosureDigest"),
                   closure.get("targetClosureDigest"), boundary.get("qualifyShDigest"))
        if (closure.get("metadataMode") != "live_locked_offline"
                or not all(type(n) is int and n > 0 for n in counts)
                or not closure["workspaceCrateCount"] <= closure["resolvedPackageCount"] <= closure["lockPackageCount"]
                or not isinstance(closure.get("workspaceCrates"), list)
                or len(closure["workspaceCrates"]) != closure["workspaceCrateCount"]
                or not all(isinstance(d, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", d) for d in digests)):
            return ["live qualification requires locked offline metadata and source evidence"]
    return []


def verify_bundle(bundle_dir: Path, *, require_live: bool = False) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    try:
        data = qualification_receipt.read_bundle_bytes(bundle_dir, Path("manifest.json"))
        manifest = json.loads(data)
        if not isinstance(manifest, dict):
            raise ValueError
        if canonical_json_bytes(manifest) != data:
            errors.append("noncanonical manifest.json")
        claimed = manifest.pop("manifestDigest", None)
        if claimed != sha256_bytes(canonical_json_bytes(manifest)):
            errors.append("manifestDigest mismatch")
        if manifest.get("schema") != BUNDLE_SCHEMA:
            errors.append("unexpected manifest schema")
        names = ("report.json", "events.jsonl", "language_census.json", "closure_summary.json", "findings.json")
        artifacts = manifest.get("artifacts")
        if not isinstance(artifacts, dict) or set(artifacts) != set(names):
            raise ValueError
        payloads = {}
        for name in names:
            entry = artifacts[name]
            if not isinstance(entry, dict) or entry.get("path") != name:
                errors.append(f"unsafe bundle path rejected for {name}")
                continue
            raw = qualification_receipt.read_bundle_bytes(bundle_dir, Path(name))
            if len(raw) != entry.get("bytes") or sha256_bytes(raw) != entry.get("sha256"):
                errors.append(f"byte length or sha256 mismatch for {name}")
                continue
            text = raw.decode("utf-8")
            if any(marker in text for marker in FORBIDDEN_BUNDLE_LEAK_MARKERS):
                errors.append(f"forbidden secret/media leak marker in {name}")
            if name == "events.jsonl":
                payloads[name] = [json.loads(line) for line in text.splitlines()]
            else:
                payloads[name] = json.loads(text)
                if canonical_json_bytes(payloads[name]) != raw:
                    errors.append(f"noncanonical JSON in {name}")
        if not errors:
            errors.extend(_check_proof(manifest, payloads, require_live))
    except (OSError, ValueError, RecursionError):
        errors.append("missing, unsafe, oversized or malformed bundle artifact")
    if errors:
        return False, {"schema": BUNDLE_SCHEMA, "verified": False, "verdict": "fail", "errors": errors}
    return True, {
        "schema": BUNDLE_SCHEMA,
        "verified": True,
        "bundleVerdict": manifest["verdict"],
        "verdict": "pass" if manifest["verdict"] == "pass" else "fail",
        "manifestDigest": claimed,
        "errors": [],
    }


def format_surface(report: dict[str, Any], surface: str) -> str:
    redacted = redact_obj(report)
    if surface == "json":
        return json.dumps(redacted, indent=2, sort_keys=True)
    if surface == "mcp":
        return json.dumps(
            {
                "envelope": "fss.agent_response_envelope.v1",
                "contractBasis": redacted["contractBasis"],
                "verdict": redacted["verdict"],
                "terminalState": redacted["terminalState"],
                "errorCode": redacted["errorCode"],
                "findingCount": len(redacted["findings"]),
                "noClaimBoundary": redacted["noClaimBoundary"],
                "recoveryGuidance": redacted["recoveryGuidance"],
            },
            indent=2,
            sort_keys=True,
        )
    if surface == "human":
        return (
            f"DEP-INV-002 (one shipping language): verdict={redacted['verdict']} "
            f"state={redacted['terminalState']} findings={len(redacted['findings'])} "
            f"crates={redacted['closureScan'].get('workspaceCrateCount', 0)} "
            f"rustFiles={redacted['languageCensus'].get('productionRustFilesScanned', 0)}"
        )
    # cli
    return json.dumps(
        {
            "schema": redacted["schema"],
            "invariant": "DEP-INV-002",
            "verdict": redacted["verdict"],
            "terminalState": redacted["terminalState"],
            "errorCode": redacted["errorCode"],
            "findingCount": len(redacted["findings"]),
            "workspaceCrateCount": redacted["closureScan"].get("workspaceCrateCount", 0),
            "productionRustFilesScanned": redacted["languageCensus"].get("productionRustFilesScanned", 0),
            "negativeControls": redacted["languageCensus"].get("negativeControls", {}),
        },
        sort_keys=True,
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
        "noClaimBoundary": NO_CLAIM_BOUNDARY,
        "constitution": {},
        "closureScan": {},
        "languageCensus": {},
        "bootstrapBoundary": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-INV-002-UNAUTHORIZED-001"})
        _add_finding(
            findings,
            "ERR-DEP-INV-002-UNAUTHORIZED-001",
            "cli",
            "Missing non-empty --authority scope token.",
            "Supply explicit non-empty --authority.",
            expected="non_empty_authority",
            actual="empty",
        )
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-INV-002-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, census={}, closure_summary={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(
            findings,
            "ERR-DEP-INV-002-STALE-GENERATION-001",
            "generation",
            f"Stale or invalid generation lease: leased={args.generation}, expected={args.expected_generation}.",
            "Re-acquire active generation lease and re-run verification.",
            expected=str(args.expected_generation),
            actual=str(args.generation),
        )
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-INV-002-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, census={}, closure_summary={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        (
            "constitution_and_mirrors",
            lambda: report.__setitem__("constitution", verify_constitution_and_mirrors(repo_root, findings)),
        ),
        (
            "cargo_closure_and_crates",
            lambda: report.__setitem__(
                "closureScan",
                verify_cargo_closure_and_crates(
                    repo_root,
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
        (
            "production_source_and_controls",
            lambda: report.__setitem__("languageCensus", verify_production_source_and_controls(repo_root, findings)),
        ),
        (
            "bootstrap_orchestration_boundary",
            lambda: report.__setitem__("bootstrapBoundary", verify_bootstrap_orchestration_boundary(repo_root, findings)),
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
            "errorCode": "ERR-DEP-INV-002-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run complete DEP-INV-002 verification.",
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
            census=report["languageCensus"],
            closure_summary=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir), require_live=args.require_live)
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-INV-002 (one shipping language) verifier and proof-bundle publisher")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify DEP-INV-002 Rust-only shipping language invariant")
    v.add_argument("--authority", default="")
    v.add_argument("--repo-root", default=str(REPO_ROOT))
    v.add_argument("--generation", type=int, default=1)
    v.add_argument("--expected-generation", type=int, default=None)
    v.add_argument("--metadata-json", default=None, help="Inject pre-captured or adversarial cargo metadata JSON")
    v.add_argument("--skip-cargo-metadata", action="store_true", help="Skip spawning cargo metadata (fixture tests only)")
    v.add_argument("--cancel-after-phase", type=int, default=None)
    v.add_argument("--bundle-dir", default=None)
    v.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")
    v.set_defaults(func=cmd_verify)

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-INV-002 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.add_argument("--require-live", action="store_true", help="Require passing locked offline qualification evidence")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
