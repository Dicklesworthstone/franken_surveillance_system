#!/usr/bin/env python3
"""DEP-INV-004 (fss-x4a.30.88.9): Enforce DEP-INV-004 — no runtime acquisition.

Authoritative machine contract:
  - Stable ID: `DEP-INV-004`
  - Title: `no runtime acquisition`
  - Source: `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md`
  - Exact source contract:
      "A production process never downloads model weights, native libraries, schemas, code
       generators, firmware tools, or package-manager artifacts. Every executable, model,
       registry, and helper is named by a release manifest and verified before activation."

Verification phases:
  1. `constitution_and_policy`: verifies root + `docs/` mirror parity & `DEP-INV-004` clauses,
     `architecture/dependency_constitution.json` (`runtimeAcquisition == false`,
     `lockedOfflineReleaseResolution == true`, `closedUniverse == true`),
     `architecture/dependency_allowlist.toml` (`runtime_acquisition_allowed == false`,
     `build_scripts_may_not_use_network == true`, forbidden patterns `"unversioned model download"`
     and `"runtime network install"`), and dated pinned `rust-toolchain.toml`.
  2. `cargo_closure_and_build_scripts`: verifies `Cargo.lock` + real locked-offline
     `cargo metadata --format-version 1 --locked --offline --all-features` contain ZERO runtime
     downloader / HTTP acquisition / package-manager / model-hub / self-update crates, ZERO
     unpinned git dependencies (branch/floating without `rev`), and ZERO `build.rs` network or
     artifact-download paths. Preserves open owner decisions (`fss-ndxis`) without silent resolution.
  3. `production_source_and_controls`: scans all production Rust files under `crates/*/src/**/*.rs`
     (stripping comments and `#[cfg(test)]` blocks) for acquisition crate imports, downloader /
     package-manager `Command::new(...)` invocations (`curl`, `wget`, `pip`, `npm`, `cargo`,
     `rustup`, `git`, `apt-get`, `brew`, `huggingface-cli`, etc.), hardcoded model-hub/package-
     registry download URLs (`huggingface.co`, `pypi.org`, `registry.npmjs.org`, `crates.io/api`,
     `sh.rustup.rs`, `raw.githubusercontent.com`), and `trust_remote_code` / runtime `"latest"`
     weight-fetch code; executes 14 negative controls proving every rule fires.
  4. `release_manifest_and_custody`: verifies release qualification manifest (`architecture/
     release_qualification.json`), `MODEL_REGISTRY.md` offline/digest-pinned custody posture, and
     `scripts/qualify.sh` presence, emitting an explicit No-Claim boundary.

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

SCHEMA = "fss.dep_inv_004_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_004_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_004_event.v1"
SCAN_SCHEMA = "fss.dep_inv_004_acquisition_scan.v1"
VERIFIER_GENERATION = "fss-dep-inv-004-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-004",
    "title": "no runtime acquisition",
    "beadId": "fss-x4a.30.88.9",
    "sourceDocument": "DEPENDENCY_CONSTITUTION.md",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeReleaseQualification": "architecture/release_qualification.json",
    "authoritativeModelRegistry": "MODEL_REGISTRY.md",
}

NO_CLAIM_BOUNDARY = (
    "Verifies static and locked-offline dependency/source/build-script absence of runtime "
    "acquisition paths across the repository workspace, Cargo.lock, cargo metadata, production "
    "Rust sources, and release/model custody registries. Does not claim OS kernel firewall / "
    "seccomp / network-namespace runtime enforcement on physical host deployments; runtime "
    "network isolation remains separately verified by deployment security lanes."
)

# Crates whose primary role is runtime HTTP fetching, model-hub downloads, or self-updating.
FORBIDDEN_ACQUISITION_CRATES: dict[str, str] = {
    "reqwest": "runtime_http_downloader_client",
    "reqwest-middleware": "runtime_http_downloader_client",
    "ureq": "runtime_http_downloader_client",
    "hyper": "runtime_http_client_stack",
    "hyper-util": "runtime_http_client_stack",
    "surf": "runtime_http_downloader_client",
    "isahc": "runtime_http_downloader_client",
    "attohttpc": "runtime_http_downloader_client",
    "minreq": "runtime_http_downloader_client",
    "curl": "runtime_curl_downloader",
    "curl-sys": "runtime_curl_downloader",
    "hf-hub": "runtime_model_weight_downloader",
    "huggingface-hub": "runtime_model_weight_downloader",
    "ort-download-binaries": "runtime_native_library_downloader",
    "self_update": "runtime_binary_self_updater",
    "self-replace": "runtime_binary_self_updater",
    "cargo_fetch": "runtime_package_fetcher",
    "rustup": "runtime_toolchain_fetcher",
}

ACQUISITION_BINDING_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::)?(?:\w+::)*("
    + "|".join(re.escape(c.replace("-", "_")) for c in sorted(FORBIDDEN_ACQUISITION_CRATES))
    + r")\b"
)

ACQUISITION_SUBPROCESS_RE = re.compile(
    r'Command::new\s*\(\s*"(?:curl|wget|aria2c|fetch|http|xh|'
    r'pip|pip3|pipx|uv|conda|mamba|poetry|'
    r'npm|npx|yarn|pnpm|bun|deno|'
    r'cargo|rustup|git|gh|svn|hg|'
    r'apt|apt-get|dpkg|yum|dnf|apk|pacman|brew|choco|winget|scoop|'
    r'huggingface-cli|hf|ollama|docker|podman|helm)"'
)

RUNTIME_DOWNLOAD_URL_RE = re.compile(
    r"https?://(?:[\w.-]+\.)?(?:"
    r"huggingface\.co|cdn-lfs\.huggingface\.co|"
    r"pypi\.org|files\.pythonhosted\.org|"
    r"registry\.npmjs\.org|"
    r"crates\.io/api|static\.crates\.io|"
    r"sh\.rustup\.rs|static\.rust-lang\.org|"
    r"raw\.githubusercontent\.com|objects\.githubusercontent\.com|"
    r"download\.pytorch\.org"
    r")\b",
    re.IGNORECASE,
)

TRUST_REMOTE_OR_LATEST_FETCH_RE = re.compile(
    r'(?:\btrust_remote_code\s*[:=]\s*true\b'
    r'|\b(?:download_latest_weights|fetch_latest_model|auto_download_weights|download_native_library)\s*\()'
)

BUILD_SCRIPT_NETWORK_RE = re.compile(
    r'(?:\breqwest::|\bureq::|\bhyper::|\bcurl::|\bTcpStream::connect\b|\bUdpSocket::bind\b'
    r'|Command::new\s*\(\s*"(?:curl|wget|git|pip|pip3|npm|cargo|rustup|huggingface-cli)"'
    r'|https?://)'
)

PINNED_NIGHTLY_RE = re.compile(r"^nightly-\d{4}-\d{2}-\d{2}$")

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk|hf)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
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
    """Strip Rust `//` and `/* ... */` comments while preserving string literals intact."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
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


def mask_string_literals(text: str) -> str:
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)


def strip_cfg_test_sections(text: str) -> str:
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        if stripped.startswith("#[cfg(test)]") or stripped.startswith('#[cfg(any(test,'):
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


def verify_constitution_and_policy(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    root_doc = repo_root / "DEPENDENCY_CONSTITUTION.md"
    docs_doc = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    const_json_path = repo_root / "architecture" / "dependency_constitution.json"
    allow_toml_path = repo_root / "architecture" / "dependency_allowlist.toml"
    toolchain_path = repo_root / "rust-toolchain.toml"

    summary: dict[str, Any] = {
        "digests": {},
        "runtimeAcquisition": None,
        "lockedOfflineReleaseResolution": None,
        "pinnedToolchainChannel": None,
    }

    for label, p in (
        ("rootConstitutionMd", root_doc),
        ("docsConstitutionMd", docs_doc),
        ("dependencyConstitutionJson", const_json_path),
        ("dependencyAllowlistToml", allow_toml_path),
        ("rustToolchainToml", toolchain_path),
    ):
        if not p.is_file():
            _add_finding(
                findings,
                "ERR-DEP-INV-004-MISSING-NORMATIVE-001",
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
            "ERR-DEP-INV-004-MIRROR-DRIFT-001",
            "DEPENDENCY_CONSTITUTION.md",
            "Root and docs/DEPENDENCY_CONSTITUTION.md mirrors diverge.",
            "Keep DEPENDENCY_CONSTITUTION.md and docs/DEPENDENCY_CONSTITUTION.md byte-identical.",
            expected="byte_identical",
            actual="diverged",
        )

    root_text = root_bytes.decode("utf-8", errors="replace")
    for clause in (
        "### `DEP-INV-004` — no runtime acquisition",
        "A production process never downloads model weights, native libraries, schemas, code generators,",
        "firmware tools, or package-manager artifacts.",
        "named by a release manifest and verified before activation.",
    ):
        if clause not in root_text:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-CONTRACT-CLAUSE-001",
                "DEPENDENCY_CONSTITUTION.md",
                f"Missing normative DEP-INV-004 clause: {clause!r}",
                "Restore exact DEP-INV-004 text in DEPENDENCY_CONSTITUTION.md.",
                expected="clause_present",
                actual="clause_missing",
            )

    try:
        const_doc = json.loads(const_json_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-004-CONSTITUTION-PARSE-001",
            "architecture/dependency_constitution.json",
            f"Malformed JSON: {exc}",
            "Repair architecture/dependency_constitution.json.",
        )
        return summary

    prod = const_doc.get("production", {})
    summary["runtimeAcquisition"] = prod.get("runtimeAcquisition")
    summary["lockedOfflineReleaseResolution"] = prod.get("lockedOfflineReleaseResolution")
    for k, exp in (
        ("runtimeAcquisition", False),
        ("lockedOfflineReleaseResolution", True),
        ("closedUniverse", True),
    ):
        if prod.get(k) != exp:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-CONSTITUTION-FIELD-001",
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
            "ERR-DEP-INV-004-ALLOWLIST-PARSE-001",
            "architecture/dependency_allowlist.toml",
            f"Malformed TOML: {exc}",
            "Repair architecture/dependency_allowlist.toml.",
        )
        return summary

    pol = allow_doc.get("policy", {})
    for k, exp in (
        ("runtime_acquisition_allowed", False),
        ("build_scripts_may_not_use_network", True),
        ("release_resolution_must_be_locked_and_offline", True),
        ("closed_universe", True),
    ):
        if pol.get(k) != exp:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-POLICY-FIELD-001",
                f"architecture/dependency_allowlist.toml#policy.{k}",
                f"policy.{k} drifted: expected {exp!r}, got {pol.get(k)!r}",
                f"Set policy.{k} = {exp!r} in architecture/dependency_allowlist.toml.",
                expected=repr(exp),
                actual=repr(pol.get(k)),
            )

    forbidden_patterns = set(allow_doc.get("forbidden", {}).get("patterns", []))
    for req_pat in ("unversioned model download", "runtime network install"):
        if req_pat not in forbidden_patterns:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-FORBIDDEN-PATTERN-001",
                "architecture/dependency_allowlist.toml#forbidden.patterns",
                f"Missing required forbidden acquisition pattern: {req_pat!r}",
                f"Add {req_pat!r} to forbidden.patterns.",
                expected="present",
                actual="missing",
            )

    try:
        tc_doc = tomllib.loads(toolchain_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-004-TOOLCHAIN-PARSE-001",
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
            "ERR-DEP-INV-004-TOOLCHAIN-PIN-001",
            "rust-toolchain.toml#toolchain.channel",
            f"Toolchain channel must be an exact dated nightly (nightly-YYYY-MM-DD), got {channel!r}",
            "Pin rust-toolchain.toml channel to an immutable dated nightly release.",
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
                "ERR-DEP-INV-004-METADATA-READ-001",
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
            "ERR-DEP-INV-004-METADATA-EXEC-001",
            "cargo metadata --locked --offline --all-features",
            f"Locked-offline cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()[:240]}",
            "Ensure Cargo.lock resolves cleanly with --locked --offline and zero network fetches.",
            expected="exit_0",
            actual=f"exit_{proc.returncode}",
        )
        return None
    try:
        return json.loads(proc.stdout)
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-004-METADATA-PARSE-001",
            "cargo metadata stdout",
            f"Failed to parse cargo metadata JSON: {exc}",
            "Inspect cargo metadata output.",
        )
        return None


def verify_cargo_closure_and_build_scripts(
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
        "featureClosureDigest": None,
        "metadataMode": "skipped" if skip_cargo_metadata and metadata_json_path is None else ("injected" if metadata_json_path else "live_locked_offline"),
        "workspaceCrateCount": 0,
        "lockPackageCount": 0,
        "resolvedPackageCount": 0,
        "buildScriptCount": 0,
        "unpinnedGitDeps": [],
        "pendingOwnerDecisions": {},
    }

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
            "ERR-DEP-INV-004-LOCKFILE-MISSING-001",
            "Cargo.lock",
            "Cargo.lock is missing; locked-offline resolution cannot be verified.",
            "Commit Cargo.lock.",
            expected="present",
            actual="missing",
        )
    else:
        lock_text = lock_path.read_text(encoding="utf-8")
        summary["cargoLockDigest"] = sha256_bytes(lock_text.encode("utf-8"))
        lock_names = sorted(set(re.findall(r'^\s*name = "([^"]+)"', lock_text, re.M)))
        summary["lockPackageCount"] = len(lock_names)
        for pkg in lock_names:
            if pkg in FORBIDDEN_ACQUISITION_CRATES:
                role = FORBIDDEN_ACQUISITION_CRATES[pkg]
                _add_finding(
                    findings,
                    "ERR-DEP-INV-004-LOCK-ACQ-CRATE-001",
                    f"Cargo.lock#{pkg}",
                    f"Forbidden runtime-acquisition crate '{pkg}' ({role}) in Cargo.lock.",
                    f"Remove '{pkg}' from the production dependency closure.",
                    expected="no_runtime_acquisition_crates",
                    actual=f"{pkg}:{role}",
                )

    crates_dir = repo_root / "crates"
    manifests: list[Path] = []
    if (repo_root / "Cargo.toml").is_file():
        manifests.append(repo_root / "Cargo.toml")
    if crates_dir.is_dir():
        crate_mfs = sorted(crates_dir.glob("*/Cargo.toml"))
        summary["workspaceCrateCount"] = len(crate_mfs)
        manifests.extend(crate_mfs)

    for mf in manifests:
        rel_mf = mf.relative_to(repo_root).as_posix()
        try:
            doc = tomllib.loads(mf.read_text(encoding="utf-8"))
        except Exception as exc:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-MANIFEST-PARSE-001",
                rel_mf,
                f"Malformed TOML: {exc}",
                f"Repair {rel_mf}.",
            )
            continue
        dep_tables: list[tuple[str, dict[str, Any]]] = []
        for sec in ("dependencies", "build-dependencies", "dev-dependencies"):
            if isinstance(doc.get(sec), dict):
                dep_tables.append((sec, doc[sec]))
        ws_deps = doc.get("workspace", {}).get("dependencies")
        if isinstance(ws_deps, dict):
            dep_tables.append(("workspace.dependencies", ws_deps))

        for sec, deps in dep_tables:
            for dep_name, spec in sorted(deps.items()):
                if dep_name in FORBIDDEN_ACQUISITION_CRATES:
                    role = FORBIDDEN_ACQUISITION_CRATES[dep_name]
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-004-MANIFEST-ACQ-DEP-001",
                        f"{rel_mf}#{sec}.{dep_name}",
                        f"Manifest declares forbidden runtime-acquisition crate '{dep_name}' ({role}).",
                        f"Remove '{dep_name}' from {rel_mf}.",
                        expected="no_runtime_acquisition_dep",
                        actual=f"{dep_name}:{role}",
                    )
                if isinstance(spec, dict) and "git" in spec and not spec.get("rev"):
                    loc = f"{rel_mf}#{sec}.{dep_name}"
                    summary["unpinnedGitDeps"].append(loc)
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-004-UNPINNED-GIT-DEP-001",
                        loc,
                        f"Floating git dependency '{dep_name}' lacks an exact immutable 'rev' pin.",
                        f"Pin exact commit SHA via rev = '...' or use an offline sibling closure in {rel_mf}.",
                        expected="exact_rev_pin",
                        actual="floating_git_ref",
                    )

    if crates_dir.is_dir():
        for bs in sorted(crates_dir.glob("*/build.rs")):
            summary["buildScriptCount"] += 1
            rel_bs = bs.relative_to(repo_root).as_posix()
            raw = strip_rust_comments(bs.read_text(encoding="utf-8", errors="replace"))
            if BUILD_SCRIPT_NETWORK_RE.search(raw):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-004-BUILD-SCRIPT-NET-001",
                    rel_bs,
                    "build.rs contains network acquisition, HTTP client, URL, or downloader invocation.",
                    f"Remove all network/download activity from {rel_bs}.",
                    expected="offline_hermetic_build_script",
                    actual="network_or_download_detected",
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
        summary["resolvedPackageCount"] = len(pkgs)
        canonical_closure: list[dict[str, Any]] = []
        for pkg in sorted(pkgs, key=lambda x: (x.get("name", ""), x.get("version", ""), x.get("id", ""))):
            pname = pkg.get("name", "")
            pver = pkg.get("version", "")
            src = pkg.get("source")
            canonical_closure.append({"name": pname, "version": pver, "source": src})
            if pname in FORBIDDEN_ACQUISITION_CRATES:
                role = FORBIDDEN_ACQUISITION_CRATES[pname]
                _add_finding(
                    findings,
                    "ERR-DEP-INV-004-METADATA-ACQ-CRATE-001",
                    f"cargo-metadata#{pname}@{pver}",
                    f"Resolved closure pulls forbidden runtime-acquisition crate '{pname}@{pver}' ({role}).",
                    f"Remove transitive path to '{pname}'.",
                    expected="no_runtime_acquisition_crates",
                    actual=f"{pname}@{pver}:{role}",
                )
        feature_nodes = sorted(
            ({"id": n.get("id"), "features": sorted(n.get("features", []))} for n in resolve_nodes),
            key=lambda x: str(x.get("id", "")),
        )
        summary["cargoMetadataDigest"] = sha256_bytes(canonical_json_bytes(canonical_closure))
        summary["featureClosureDigest"] = sha256_bytes(canonical_json_bytes(feature_nodes))

    return summary


def run_negative_controls(findings: list[dict[str, Any]]) -> dict[str, Any]:
    controls = [
        ("reqwest_binding", "use reqwest::blocking::get;"),
        ("ureq_binding", "use ureq::Agent;"),
        ("hf_hub_binding", "use hf_hub::api::sync::Api;"),
        ("self_update_binding", "use self_update::backends::github::Update;"),
        ("curl_subprocess", 'std::process::Command::new("curl")'),
        ("wget_subprocess", 'std::process::Command::new("wget")'),
        ("pip_subprocess", 'std::process::Command::new("pip3")'),
        ("npm_subprocess", 'std::process::Command::new("npm")'),
        ("cargo_subprocess", 'std::process::Command::new("cargo")'),
        ("rustup_subprocess", 'std::process::Command::new("rustup")'),
        ("hf_url", 'let url = "https://huggingface.co/org/model/resolve/main/model.safetensors";'),
        ("pypi_url", 'let url = "https://pypi.org/simple/torch/";'),
        ("trust_remote_code", "let trust_remote_code = true;"),
        ("download_latest_call", "download_latest_weights(&cache_dir);"),
    ]
    fired = 0
    for name, sample in controls:
        masked = mask_string_literals(sample)
        hit = bool(
            ACQUISITION_BINDING_RE.search(masked)
            or ACQUISITION_SUBPROCESS_RE.search(sample)
            or RUNTIME_DOWNLOAD_URL_RE.search(sample)
            or TRUST_REMOTE_OR_LATEST_FETCH_RE.search(sample)
            or BUILD_SCRIPT_NETWORK_RE.search(sample)
        )
        if hit:
            fired += 1
        else:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-NEGATIVE-CONTROL-001",
                f"<negative-control:{name}>",
                f"Adversarial sample '{sample}' failed to trip any DEP-INV-004 rule.",
                "Fix scanner regex coverage so this acquisition family cannot evade detection.",
                expected="rule_fired",
                actual="rule_blind",
            )
    return {"fired": fired, "total": len(controls)}


def verify_production_source_and_controls(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    crates_dir = repo_root / "crates"
    rust_files_scanned = 0

    if crates_dir.is_dir():
        for src_dir in sorted(crates_dir.glob("*/src")):
            for p in sorted(src_dir.rglob("*.rs")):
                if any(part in {"target", ".git", ".claude"} for part in p.parts):
                    continue
                rust_files_scanned += 1
                rel = p.relative_to(repo_root).as_posix()
                raw_full = p.read_text(encoding="utf-8", errors="replace")
                prod_only = strip_rust_comments(strip_cfg_test_sections(raw_full))
                masked = mask_string_literals(prod_only)

                for m in ACQUISITION_BINDING_RE.finditer(masked):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-004-SRC-ACQ-BINDING-001",
                        rel,
                        f"Production Rust source imports runtime-acquisition crate '{m.group(1)}'.",
                        f"Remove '{m.group(1)}' import from {rel}.",
                        expected="no_runtime_acquisition_import",
                        actual=m.group(1),
                    )
                for m in ACQUISITION_SUBPROCESS_RE.finditer(prod_only):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-004-SRC-ACQ-SUBPROCESS-001",
                        rel,
                        f"Production Rust source spawns downloader or package-manager process: {m.group(0)}",
                        f"Remove runtime downloader/package-manager subprocess from {rel}.",
                        expected="no_acquisition_subprocess",
                        actual=m.group(0),
                    )
                for m in RUNTIME_DOWNLOAD_URL_RE.finditer(prod_only):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-004-SRC-DOWNLOAD-URL-001",
                        rel,
                        f"Production Rust source embeds runtime model-hub/package-registry URL: {m.group(0)}",
                        f"Import and seal artifacts offline in a release manifest; remove URL from {rel}.",
                        expected="no_runtime_download_url",
                        actual=m.group(0),
                    )
                for m in TRUST_REMOTE_OR_LATEST_FETCH_RE.finditer(prod_only):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-004-SRC-REMOTE-CODE-OR-LATEST-001",
                        rel,
                        f"Production Rust source enables remote code or unversioned latest-weight fetch: {m.group(0)}",
                        f"Reject trust_remote_code and unversioned runtime downloads in {rel}.",
                        expected="sealed_manifest_only",
                        actual=m.group(0),
                    )

    controls = run_negative_controls(findings)
    return {
        "schema": SCAN_SCHEMA,
        "productionRustFilesScanned": rust_files_scanned,
        "negativeControls": controls,
    }


def verify_release_manifest_and_custody(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    rel_qual_path = repo_root / "architecture" / "release_qualification.json"
    model_reg_path = repo_root / "MODEL_REGISTRY.md"
    qualify_sh = repo_root / "scripts" / "qualify.sh"

    summary: dict[str, Any] = {
        "releaseQualificationDigest": None,
        "modelRegistryDigest": None,
        "qualifyShPresent": qualify_sh.is_file(),
    }

    if not rel_qual_path.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-004-RELEASE-MANIFEST-MISSING-001",
            "architecture/release_qualification.json",
            "Release qualification manifest architecture/release_qualification.json is missing.",
            "Restore architecture/release_qualification.json.",
            expected="present",
            actual="missing",
        )
    else:
        summary["releaseQualificationDigest"] = sha256_file(rel_qual_path)
        try:
            json.loads(rel_qual_path.read_text(encoding="utf-8"))
        except Exception as exc:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-RELEASE-MANIFEST-PARSE-001",
                "architecture/release_qualification.json",
                f"Malformed release_qualification.json: {exc}",
                "Repair architecture/release_qualification.json.",
            )

    if not model_reg_path.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-004-MODEL-REGISTRY-MISSING-001",
            "MODEL_REGISTRY.md",
            "MODEL_REGISTRY.md missing; offline model-weight custody cannot be verified.",
            "Restore MODEL_REGISTRY.md.",
            expected="present",
            actual="missing",
        )
    else:
        summary["modelRegistryDigest"] = sha256_file(model_reg_path)
        mtxt = model_reg_path.read_text(encoding="utf-8", errors="replace").lower()
        if "download" not in mtxt and "offline" not in mtxt and "digest" not in mtxt and "sha" not in mtxt:
            _add_finding(
                findings,
                "ERR-DEP-INV-004-MODEL-REGISTRY-CUSTODY-001",
                "MODEL_REGISTRY.md",
                "MODEL_REGISTRY.md lacks explicit offline/digest/no-download custody terms.",
                "Ensure MODEL_REGISTRY.md binds sealed offline digests and forbids runtime downloads.",
            )

    return summary


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    acquisition_scan: dict[str, Any],
    closure_summary: dict[str, Any],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    redacted_report = redact_obj(report)
    redacted_events = [redact_obj(e) for e in events]
    redacted_scan = redact_obj(acquisition_scan)
    redacted_closure = redact_obj(closure_summary)
    redacted_findings = redact_obj(report.get("findings", []))

    payloads: list[tuple[str, bytes]] = [
        ("report.json", canonical_json_bytes(redacted_report)),
        (
            "events.jsonl",
            "".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in redacted_events).encode("utf-8"),
        ),
        ("acquisition_scan.json", canonical_json_bytes(redacted_scan)),
        ("closure_summary.json", canonical_json_bytes(redacted_closure)),
        ("findings.json", canonical_json_bytes(redacted_findings)),
    ]

    artifacts: dict[str, dict[str, Any]] = {}
    for rel_name, data in payloads:
        qualification_receipt.atomic_write_bytes(bundle_dir / rel_name, data)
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

    required_files = ("report.json", "events.jsonl", "acquisition_scan.json", "closure_summary.json", "findings.json")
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
            f"DEP-INV-004 (no runtime acquisition): verdict={redacted['verdict']} "
            f"state={redacted['terminalState']} findings={len(redacted['findings'])} "
            f"crates={redacted['closureScan'].get('workspaceCrateCount', 0)} "
            f"rustFiles={redacted['acquisitionScan'].get('productionRustFilesScanned', 0)}"
        )
    return json.dumps(
        {
            "schema": redacted["schema"],
            "invariant": "DEP-INV-004",
            "verdict": redacted["verdict"],
            "terminalState": redacted["terminalState"],
            "errorCode": redacted["errorCode"],
            "findingCount": len(redacted["findings"]),
            "workspaceCrateCount": redacted["closureScan"].get("workspaceCrateCount", 0),
            "productionRustFilesScanned": redacted["acquisitionScan"].get("productionRustFilesScanned", 0),
            "negativeControls": redacted["acquisitionScan"].get("negativeControls", {}),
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
        "acquisitionScan": {},
        "releaseCustody": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-INV-004-UNAUTHORIZED-001"})
        _add_finding(
            findings,
            "ERR-DEP-INV-004-UNAUTHORIZED-001",
            "cli",
            "Missing non-empty --authority scope token.",
            "Supply explicit non-empty --authority.",
            expected="non_empty_authority",
            actual="empty",
        )
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-INV-004-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, acquisition_scan={}, closure_summary={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(
            findings,
            "ERR-DEP-INV-004-STALE-GENERATION-001",
            "generation",
            f"Stale or invalid generation lease: leased={args.generation}, expected={args.expected_generation}.",
            "Re-acquire active generation lease and re-run verification.",
            expected=str(args.expected_generation),
            actual=str(args.generation),
        )
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-INV-004-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, acquisition_scan={}, closure_summary={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        (
            "constitution_and_policy",
            lambda: report.__setitem__("constitution", verify_constitution_and_policy(repo_root, findings)),
        ),
        (
            "cargo_closure_and_build_scripts",
            lambda: report.__setitem__(
                "closureScan",
                verify_cargo_closure_and_build_scripts(
                    repo_root,
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
        (
            "production_source_and_controls",
            lambda: report.__setitem__("acquisitionScan", verify_production_source_and_controls(repo_root, findings)),
        ),
        (
            "release_manifest_and_custody",
            lambda: report.__setitem__("releaseCustody", verify_release_manifest_and_custody(repo_root, findings)),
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
            "errorCode": "ERR-DEP-INV-004-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run complete DEP-INV-004 verification.",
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
            acquisition_scan=report["acquisitionScan"],
            closure_summary=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-INV-004 (no runtime acquisition) verifier and proof-bundle publisher")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify DEP-INV-004 no runtime acquisition invariant")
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

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-INV-004 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
