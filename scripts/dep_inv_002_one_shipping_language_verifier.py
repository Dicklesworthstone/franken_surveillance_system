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
  1. `constitution_and_mirrors`: verifies root + `docs/` mirror byte-identity and pinned SHA-256,
     `architecture/dependency_constitution.json`, `architecture/dependency_allowlist.toml`,
     root `Cargo.toml` (`edition = "2024"`, `production_language = "rust"`), and pinned nightly
     `rust-toolchain.toml`.
  2. `cargo_closure_and_crates`: verifies `Cargo.lock` and real `cargo metadata --locked --offline
     --all-features` transitive closure contain zero foreign language-runtime/binding/FFI/dynamic-
     loading crates (Python/JS/TS/Java/Go/C/C++/ML/media), every FSS workspace crate uses Rust 2024
     with zero `package.links` to foreign native libraries, zero C/C++/network `build.rs` scripts,
     and zero foreign language manifests (`package.json`, `pyproject.toml`, `go.mod`, `CMakeLists.txt`,
     etc.) inside `crates/**`. Preserves open owner decisions (`fss-ndxis`) as `pending_owner_decision`
     without resolving them silently.
  3. `production_source_and_controls`: scans `crates/*/src/**` for forbidden non-Rust source files
     (explicitly distinguishing static browser-UI presentation assets under declared `web/` or
     `preview/` directories and inert `fixtures/` data files), forbidden `extern "C"` / `#[link(...)]`,
     foreign language-runtime bindings, dynamic loading, and foreign interpreter/runtime `Command::new`
     spawns; runs deterministic negative controls proving every rule actually fires.
  4. `bootstrap_orchestration_boundary`: verifies Bash DSR/bootstrap scripts remain outside Rust
     production binaries, verifies `fss-qualify` replacement tracking in `architecture/dependencies.json`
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
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_inv_002_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_002_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_002_event.v1"
CENSUS_SCHEMA = "fss.dep_inv_002_language_census.v1"
VERIFIER_GENERATION = "fss-dep-inv-002-verifier:v1"

EXPECTED_CONSTITUTION_SHA256 = (
    "b63bca7ed8e027b0a1d3d779b0c39af186e850629fdfbda8fbf4f27bef29446d"
)

CONTRACT_BASIS = {
    "stableId": "DEP-INV-002",
    "title": "one shipping language",
    "beadId": "fss-x4a.30.88.7",
    "sourceDocument": "DEPENDENCY_CONSTITUTION.md",
    "sourceDocumentSha256": EXPECTED_CONSTITUTION_SHA256,
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
}

NO_CLAIM_BOUNDARY = (
    "Verifies Rust-2024-only production language closure across workspace crates, Cargo.lock, "
    "locked-offline cargo metadata, production Rust sources, build scripts, and constitution/policy "
    "mirrors. Explicitly records that scripts/check-policy.py and Python verification scripts remain "
    "bootstrap artifacts slated for fss-qualify subsumption before the first operational release, "
    "that Bash scripts under scripts/ are DSR/bootstrap orchestration only, and that pending owner "
    "decision fss-ndxis (serde/serde_json/zmij) is reported verbatim without silent resolution."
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

FOREIGN_BINDING_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::)?(?:\w+::)*("
    + "|".join(re.escape(c.replace("-", "_")) for c in sorted(FORBIDDEN_FOREIGN_LANGUAGE_CRATES))
    + r")\b"
)

EXTERN_C_FFI_RE = re.compile(r'\bextern\s+"(?:C|C-unwind|system|stdcall|cdecl|fastcall)"')
LINK_ATTR_RE = re.compile(r"#\s*\[\s*link\s*\(")
DYNAMIC_LOAD_RE = re.compile(r"\b(?:libloading|dlopen|dlopen2|LoadLibrary[AW]?|GetProcAddress)\b")
FOREIGN_INTERPRETER_CMD_RE = re.compile(
    r'Command::new\s*\(\s*"(?:python|python3|py|pip|pip3|node|nodejs|npm|npx|yarn|pnpm|bun|deno|'
    r'java|javac|go|gcc|g\+\+|clang|clang\+\+|cc|c\+\+|cmake|make|sh|bash|zsh|dash|powershell|pwsh|cmd|'
    r'ffmpeg|ffprobe|onnxruntime|ruby|perl|php|lua)"'
)
BUILD_SCRIPT_FOREIGN_RE = re.compile(
    r'(?:println!\s*\(\s*"cargo:(?:rustc-link-lib|rustc-link-search)'
    r'|\bcc::Build\b|\bcmake::|\bbindgen::|\bpkg_config::|\bcxx_build::|\bautocxx_build::'
    r'|\bautotools::|\breqwest::|\bureq::|\bcurl\b|\bdownload\b)'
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
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", text)
    return re.sub(r"//[^\n]*", "", no_block)


def mask_string_literals(text: str) -> str:
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)


def strip_cfg_test_sections(text: str) -> str:
    """Remove trailing `#[cfg(test)] mod ... { ... }` blocks from production-surface scans.

    Production Rust files often include inline `#[cfg(test)] mod tests { ... }` blocks at the end
    of the file; those test modules are never compiled into production binaries.
    """
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        if stripped.startswith("#[cfg(test)]") or stripped.startswith('#[cfg(any(test,'):
            # Advance across attributes and opening brace of the test item/module.
            j = i + 1
            while j < n and (lines[j].strip().startswith("#[") or lines[j].strip() == ""):
                j += 1
            depth = 0
            found_brace = False
            while j < n:
                line = lines[j]
                if "{" in line or "}" in line:
                    for ch in line:
                        if ch == "{":
                            depth += 1
                            found_brace = True
                        elif ch == "}":
                            depth -= 1
                j += 1
                if found_brace and depth <= 0:
                    break
                if not found_brace and ";" in line:
                    break
            i = j
            continue
        out.append(lines[i])
        i += 1
    return "".join(out)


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
    root_text = root_bytes.decode("utf-8", errors="replace")
    required_clauses = (
        "### `DEP-INV-002` — one shipping language",
        "All production FSS services, CLIs, model execution kernels, protocol implementations",
        "Python, JavaScript/TypeScript, Java, Go,",
        "C++, and shell are not production runtime dependencies.",
        "`fss-qualify` must subsume it",
    )
    for clause in required_clauses:
        if clause not in root_text:
            _add_finding(
                findings,
                "ERR-DEP-INV-002-CONTRACT-CLAUSE-001",
                "DEPENDENCY_CONSTITUTION.md",
                f"Missing normative DEP-INV-002 clause: {clause!r}",
                "Restore exact DEP-INV-002 text from DEPENDENCY_CONSTITUTION.md.",
                expected="clause_present",
                actual="clause_missing",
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
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        _add_finding(
            findings,
            "ERR-DEP-INV-002-METADATA-EXEC-001",
            "cargo metadata --locked --offline --all-features",
            f"cargo metadata failed with exit {proc.returncode}: {proc.stderr.strip()[:240]}",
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
        "targetKinds": [],
        "buildScriptCount": 0,
        "procMacroCrateCount": 0,
        "pendingOwnerDecisions": {},
        "foreignManifestsInCrates": [],
    }

    allow_doc: dict[str, Any] = {}
    if allow_path.is_file():
        allow_doc = tomllib.loads(allow_path.read_text(encoding="utf-8"))
        for dec_id, info in allow_doc.get("pending_owner_decisions", {}).items():
            summary["pendingOwnerDecisions"][dec_id] = {
                "registryRow": info.get("registry_row"),
                "crates": list(info.get("crates", [])),
                "status": "pending_owner_decision",
            }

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
        lock_text = lock_path.read_text(encoding="utf-8")
        summary["cargoLockDigest"] = sha256_bytes(lock_text.encode("utf-8"))
        lock_names = sorted(set(re.findall(r'^\s*name = "([^"]+)"', lock_text, re.M)))
        summary["lockPackageCount"] = len(lock_names)
        for pkg in lock_names:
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
            if any(part in {"target", ".git", ".claude"} for part in p.parts):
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
    if meta is not None:
        pkgs = meta.get("packages", [])
        resolve_nodes = meta.get("resolve", {}).get("nodes", [])
        ws_members = set(meta.get("workspace_members", []))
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

        feature_nodes = sorted(
            (
                {
                    "id": n.get("id"),
                    "features": sorted(n.get("features", [])),
                }
                for n in resolve_nodes
            ),
            key=lambda x: str(x.get("id", "")),
        )
        summary["targetKinds"] = sorted(target_kinds)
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
            FOREIGN_BINDING_RE.search(masked)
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


def verify_production_source_and_controls(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    crates_dir = repo_root / "crates"
    rust_files_scanned = 0
    static_browser_assets: list[str] = []
    inert_fixtures: list[str] = []
    unexpected_non_rust: list[str] = []

    if crates_dir.is_dir():
        for src_dir in sorted(crates_dir.glob("*/src")):
            for p in sorted(src_dir.rglob("*")):
                if not p.is_file():
                    continue
                if any(part in {"target", ".git", ".claude"} for part in p.parts):
                    continue
                rel = p.relative_to(repo_root).as_posix()
                suffix = p.suffix.lower()
                if suffix == ".rs":
                    rust_files_scanned += 1
                    raw_full = p.read_text(encoding="utf-8", errors="replace")
                    prod_only = strip_rust_comments(strip_cfg_test_sections(raw_full))
                    masked = mask_string_literals(prod_only)

                    for m in FOREIGN_BINDING_RE.finditer(masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-002-SRC-FOREIGN-BINDING-001",
                            rel,
                            f"Production Rust source imports foreign language/FFI crate '{m.group(1)}'.",
                            f"Remove foreign crate binding '{m.group(1)}' from {rel}.",
                            expected="pure_rust_imports",
                            actual=m.group(1),
                        )
                    if EXTERN_C_FFI_RE.search(prod_only):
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
                    for m in FOREIGN_INTERPRETER_CMD_RE.finditer(prod_only):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-002-SRC-FOREIGN-PROCESS-001",
                            rel,
                            f"Production Rust source spawns foreign runtime/interpreter process: {m.group(0)}",
                            f"Remove foreign runtime/interpreter subprocess spawn from {rel}.",
                            expected="no_foreign_runtime_subprocess",
                            actual=m.group(0),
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

    controls = run_negative_controls(findings)
    return {
        "schema": CENSUS_SCHEMA,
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
        "bootstrapPolicyCheckerPresent": check_policy_py.is_file(),
        "futureOwnerTracked": None,
        "bootstrapScriptsNote": (
            "Bash DSR/bootstrap orchestration (scripts/qualify.sh) and bootstrap Python checkers "
            "(scripts/check-policy.py) are outside Rust production binaries and tracked for "
            "fss-qualify subsumption per DEP-INV-002."
        ),
    }

    if not qualify_sh.is_file():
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


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    manifest_path = qualification_receipt.safe_bundle_path(bundle_dir, "manifest.json")
    if manifest_path is None or not manifest_path.is_file():
        return False, {"schema": BUNDLE_SCHEMA, "verdict": "fail", "errors": ["manifest.json missing or unsafe path"]}

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"schema": BUNDLE_SCHEMA, "verdict": "fail", "errors": [f"manifest.json parse error: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected manifest schema: {manifest.get('schema')!r}")

    claimed_digest = manifest.get("manifestDigest")
    manifest_without_digest = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    recomputed = sha256_bytes(canonical_json_bytes(manifest_without_digest))
    if claimed_digest != recomputed:
        errors.append(f"manifestDigest mismatch: claimed={claimed_digest} recomputed={recomputed}")

    required_files = ("report.json", "events.jsonl", "language_census.json", "closure_summary.json", "findings.json")
    artifacts = manifest.get("artifacts", {})
    if not isinstance(artifacts, dict):
        errors.append("manifest.artifacts must be an object")
        artifacts = {}

    for req in required_files:
        if req not in artifacts:
            errors.append(f"missing required artifact entry: {req}")

    for key, entry in artifacts.items():
        if not isinstance(entry, dict):
            errors.append(f"artifact entry '{key}' must be an object")
            continue
        rel = entry.get("path")
        resolved = qualification_receipt.safe_bundle_path(bundle_dir, rel)
        if resolved is None:
            errors.append(f"unsafe bundle path rejected: {rel!r}")
            continue
        if not resolved.is_file():
            errors.append(f"missing bundle artifact file: {rel}")
            continue
        raw = resolved.read_bytes()
        if len(raw) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}: expected {entry.get('bytes')}, got {len(raw)}")
        actual_sha = sha256_bytes(raw)
        if actual_sha != entry.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}: expected {entry.get('sha256')}, got {actual_sha}")
        text = raw.decode("utf-8", errors="replace")
        for marker in FORBIDDEN_BUNDLE_LEAK_MARKERS:
            if marker in text:
                errors.append(f"forbidden secret/media leak marker '{marker}' found in {rel}")

    verdict = "pass" if not errors and manifest.get("verdict") == "pass" else "fail"
    return (not errors), {
        "schema": BUNDLE_SCHEMA,
        "verified": not errors,
        "bundleVerdict": manifest.get("verdict"),
        "verdict": verdict,
        "manifestDigest": claimed_digest,
        "errors": errors,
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
    ok, doc = verify_bundle(Path(args.bundle_dir))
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
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
