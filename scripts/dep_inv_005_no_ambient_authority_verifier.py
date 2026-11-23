#!/usr/bin/env python3
"""DEP-INV-005 (fss-x4a.30.88.10): Enforce DEP-INV-005 — no ambient authority.

Authoritative machine contract:
  - Stable ID: `DEP-INV-005`
  - Title: `no ambient authority`
  - Source: `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md`
  - Exact source contract:
      "A crate cannot gain filesystem, network, clock, entropy, secret, subprocess, camera-control,
       or alert authority merely because a transitive dependency exposes it. Authority is passed
       through owned interfaces and Asupersync capability contexts. Build scripts and proc macros
       have no network access."

Verification phases:
  1. `constitution_and_topology`: verifies root + `docs/` mirror byte-identity & `DEP-INV-005`
     normative clauses, `architecture/crate_topology.json` ambient-authority prohibition rule,
     and `architecture/dependency_allowlist.toml` (`build_scripts_may_not_use_network == true`,
     `"ambient credential access"`, `"hidden detached thread"`).
  2. `cargo_closure_proc_macros_and_build_scripts`: verifies `Cargo.lock` + real locked-offline
     `cargo metadata --format-version 1 --locked --offline --all-features` contain ZERO forbidden
     ambient-authority/credential/network/global-runtime crates, ZERO proc-macro crates with
     direct or transitive network/HTTP/TLS/socket dependencies, and ZERO workspace `build.rs`
     network or ambient-secret reads. Preserves open owner decisions (`fss-ndxis`) cleanly.
  3. `crate_capability_fences_and_controls`: enforces strict per-layer capability fences across
     all 22 FSS workspace crates (17 pure zero-ambient-I/O crates, 3 storage-only boundary crates,
     2 host/CLI boundary crates) using string-aware Rust comment stripping + `#[cfg(test)]`
     isolation, plus 14 deterministic negative controls proving every detector rule fires.
  4. `capability_context_boundary`: verifies `fss-runtime` exposes explicit `Cx` capability
     scoping and emits an explicit honest No-Claim boundary.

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

SCHEMA = "fss.dep_inv_005_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_005_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_005_event.v1"
CENSUS_SCHEMA = "fss.dep_inv_005_authority_census.v1"
VERIFIER_GENERATION = "fss-dep-inv-005-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-005",
    "title": "no ambient authority",
    "beadId": "fss-x4a.30.88.10",
    "sourceDocument": "DEPENDENCY_CONSTITUTION.md",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeTopology": "architecture/crate_topology.json",
}

NO_CLAIM_BOUNDARY = (
    "Verifies static per-crate capability fences across all 22 workspace crates, locked-offline "
    "Cargo.lock/cargo-metadata ambient-authority crate absence, proc-macro network-dependency "
    "isolation, and build-script network/secret absence. Does not claim OS kernel sandboxing "
    "(seccomp/landlock/AppArmor) at runtime, and explicitly preserves CLI/reference host I/O "
    "boundaries in fss-cli/fss-reference and storage I/O boundaries in fss-ledger/fss-object/"
    "fss-publication while recording open owner decision fss-ndxis without silent resolution."
)

# Crates that expose ambient credentials, ambient env/home discovery, hidden thread pools,
# ambient HTTP networking, or mutable global singletons.
FORBIDDEN_AMBIENT_AUTHORITY_CRATES: dict[str, str] = {
    "dotenv": "ambient_env_secret_loader",
    "dotenvy": "ambient_env_secret_loader",
    "keyring": "ambient_os_credential_store",
    "secret-service": "ambient_os_credential_store",
    "aws-config": "ambient_cloud_credential_chain",
    "aws-sdk-s3": "ambient_cloud_sdk",
    "dirs": "ambient_filesystem_root_discovery",
    "directories": "ambient_filesystem_root_discovery",
    "home": "ambient_home_dir_discovery",
    "shellexpand": "ambient_env_path_expansion",
    "lazy_static": "ambient_global_singleton",
    "reqwest": "ambient_http_network_client",
    "ureq": "ambient_http_network_client",
    "hyper": "ambient_http_network_stack",
    "surf": "ambient_http_network_client",
    "isahc": "ambient_http_network_client",
    "curl": "ambient_curl_network_client",
    "rayon": "ambient_global_thread_pool",
    "tokio": "ambient_second_async_runtime",
    "async-std": "ambient_second_async_runtime",
    "smol": "ambient_second_async_runtime",
}

PROC_MACRO_FORBIDDEN_NET_DEPS = frozenset({
    "reqwest", "ureq", "hyper", "hyper-util", "surf", "isahc", "curl", "curl-sys",
    "socket2", "mio", "rustls", "native-tls", "openssl", "tokio", "async-std", "smol",
})

# Explicit crate capability classes grounded in architecture/crate_topology.json.
STORAGE_BOUNDARY_CRATES = frozenset({"fss-ledger", "fss-object", "fss-publication"})
HOST_BOUNDARY_CRATES = frozenset({"fss-cli", "fss-reference"})

# Ambient authority source patterns.
STD_FS_RE = re.compile(r"\bstd::fs\b")
STD_NET_RE = re.compile(r"\bstd::net::(?:TcpStream|TcpListener|UdpSocket|ToSocketAddrs)\b|\buse\s+std::net\b")
STD_PROCESS_CMD_RE = re.compile(r"\bstd::process::Command\b|\bCommand::new\s*\(")
STD_ENV_RE = re.compile(r"\bstd::env::(?:var|vars|var_os|vars_os|set_var|remove_var|current_dir|temp_dir)\b")
AMBIENT_CLOCK_RE = re.compile(r"\bSystemTime::now\s*\(")
AMBIENT_ENTROPY_RE = re.compile(r"\b(?:rand::thread_rng|rand::random|getrandom::getrandom|getrandom::fill)\s*\(")
DETACHED_THREAD_RE = re.compile(r"\bstd::thread::(?:spawn|Builder)\b")
GLOBAL_MUTABLE_LOCK_RE = re.compile(
    r"\b(?:static\s+mut\s+\w+|lazy_static!\s*\{|OnceLock<\s*(?:std::sync::)?(?:Mutex|RwLock)|LazyLock<\s*(?:std::sync::)?(?:Mutex|RwLock))"
)
AMBIENT_CRATE_IMPORT_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::)?(?:\w+::)*("
    + "|".join(re.escape(c.replace("-", "_")) for c in sorted(FORBIDDEN_AMBIENT_AUTHORITY_CRATES))
    + r")\b"
)
BUILD_SCRIPT_AMBIENT_RE = re.compile(
    r'(?:\bstd::net\b|\bTcpStream::connect\b|\bUdpSocket::bind\b|\breqwest::|\bureq::|\bcurl::'
    r'|Command::new\s*\(\s*"(?:curl|wget|git|ssh|python|python3|bash|sh)"'
    r'|https?://'
    r'|std::env::var\s*\(\s*"[^"]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[^"]*")',
    re.IGNORECASE,
)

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


def verify_constitution_and_topology(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    root_doc = repo_root / "DEPENDENCY_CONSTITUTION.md"
    docs_doc = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    const_json_path = repo_root / "architecture" / "dependency_constitution.json"
    allow_toml_path = repo_root / "architecture" / "dependency_allowlist.toml"
    topo_json_path = repo_root / "architecture" / "crate_topology.json"

    summary: dict[str, Any] = {"digests": {}, "topologyRulePresent": False}

    for label, p in (
        ("rootConstitutionMd", root_doc),
        ("docsConstitutionMd", docs_doc),
        ("dependencyConstitutionJson", const_json_path),
        ("dependencyAllowlistToml", allow_toml_path),
        ("crateTopologyJson", topo_json_path),
    ):
        if not p.is_file():
            _add_finding(
                findings,
                "ERR-DEP-INV-005-MISSING-NORMATIVE-001",
                str(p.relative_to(repo_root)),
                f"Required normative artifact missing: {p.name}",
                f"Restore {p.relative_to(repo_root)}.",
                expected="present",
                actual="missing",
            )
            return summary
        summary["digests"][label] = sha256_file(p)

    root_bytes = root_doc.read_bytes()
    if root_bytes != docs_doc.read_bytes():
        _add_finding(
            findings,
            "ERR-DEP-INV-005-MIRROR-DRIFT-001",
            "DEPENDENCY_CONSTITUTION.md",
            "Root and docs/DEPENDENCY_CONSTITUTION.md mirrors diverge.",
            "Synchronize both constitution mirrors byte-for-byte.",
            expected="byte_identical",
            actual="diverged",
        )

    root_text = root_bytes.decode("utf-8", errors="replace")
    for clause in (
        "### `DEP-INV-005` — no ambient authority",
        "A crate cannot gain filesystem, network, clock, entropy, secret, subprocess, camera-control, or",
        "Authority is passed through",
        "Asupersync capability contexts.",
        "Build scripts and proc macros have no network",
    ):
        if clause not in root_text:
            _add_finding(
                findings,
                "ERR-DEP-INV-005-CONTRACT-CLAUSE-001",
                "DEPENDENCY_CONSTITUTION.md",
                f"Missing normative DEP-INV-005 clause: {clause!r}",
                "Restore exact DEP-INV-005 contract text.",
                expected="clause_present",
                actual="clause_missing",
            )

    try:
        allow_doc = tomllib.loads(allow_toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-005-ALLOWLIST-PARSE-001",
            "architecture/dependency_allowlist.toml",
            f"Malformed TOML: {exc}",
            "Repair architecture/dependency_allowlist.toml.",
        )
        return summary

    pol = allow_doc.get("policy", {})
    for k, exp in (
        ("build_scripts_may_not_use_network", True),
        ("asupersync_is_only_async_runtime", True),
        ("closed_universe", True),
    ):
        if pol.get(k) != exp:
            _add_finding(
                findings,
                "ERR-DEP-INV-005-POLICY-FIELD-001",
                f"architecture/dependency_allowlist.toml#policy.{k}",
                f"policy.{k} drifted: expected {exp!r}, got {pol.get(k)!r}",
                f"Set policy.{k} = {exp!r}.",
                expected=repr(exp),
                actual=repr(pol.get(k)),
            )

    forbidden_patterns = set(allow_doc.get("forbidden", {}).get("patterns", []))
    for req_pat in ("ambient credential access", "hidden detached thread"):
        if req_pat not in forbidden_patterns:
            _add_finding(
                findings,
                "ERR-DEP-INV-005-FORBIDDEN-PATTERN-001",
                "architecture/dependency_allowlist.toml#forbidden.patterns",
                f"Missing required forbidden ambient-authority pattern: {req_pat!r}",
                f"Add {req_pat!r} to forbidden.patterns.",
                expected="present",
                actual="missing",
            )

    try:
        topo_doc = json.loads(topo_json_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-005-TOPOLOGY-PARSE-001",
            "architecture/crate_topology.json",
            f"Malformed JSON: {exc}",
            "Repair architecture/crate_topology.json.",
        )
        return summary

    rules = [str(r) for r in topo_doc.get("rules", [])]
    has_rule = any("no crate may recover ambient credentials" in r for r in rules)
    summary["topologyRulePresent"] = has_rule
    if not has_rule:
        _add_finding(
            findings,
            "ERR-DEP-INV-005-TOPOLOGY-RULE-001",
            "architecture/crate_topology.json#rules",
            "crate_topology.json missing normative ambient-authority prohibition rule.",
            "Restore ambient-authority rule in architecture/crate_topology.json.",
            expected="ambient_authority_rule_present",
            actual="missing",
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
                "ERR-DEP-INV-005-METADATA-READ-001",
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
            "ERR-DEP-INV-005-METADATA-EXEC-001",
            "cargo metadata --locked --offline --all-features",
            f"Locked-offline cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()[:240]}",
            "Ensure Cargo.lock resolves cleanly with --locked --offline.",
            expected="exit_0",
            actual=f"exit_{proc.returncode}",
        )
        return None
    try:
        return json.loads(proc.stdout)
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-005-METADATA-PARSE-001",
            "cargo metadata stdout",
            f"Failed to parse cargo metadata JSON: {exc}",
            "Inspect cargo metadata output.",
        )
        return None


def verify_cargo_closure_proc_macros_and_build_scripts(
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
        "procMacroCrates": [],
        "workspaceBuildScriptCount": 0,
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
            "ERR-DEP-INV-005-LOCKFILE-MISSING-001",
            "Cargo.lock",
            "Cargo.lock is missing.",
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
            if pkg in FORBIDDEN_AMBIENT_AUTHORITY_CRATES:
                role = FORBIDDEN_AMBIENT_AUTHORITY_CRATES[pkg]
                _add_finding(
                    findings,
                    "ERR-DEP-INV-005-LOCK-AMBIENT-CRATE-001",
                    f"Cargo.lock#{pkg}",
                    f"Forbidden ambient-authority crate '{pkg}' ({role}) in Cargo.lock.",
                    f"Remove '{pkg}' from the production closure; pass explicit Cx/owned capabilities.",
                    expected="no_ambient_authority_crates",
                    actual=f"{pkg}:{role}",
                )

    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        crate_mfs = sorted(crates_dir.glob("*/Cargo.toml"))
        summary["workspaceCrateCount"] = len(crate_mfs)
        for bs in sorted(crates_dir.glob("*/build.rs")):
            summary["workspaceBuildScriptCount"] += 1
            rel_bs = bs.relative_to(repo_root).as_posix()
            clean = strip_rust_comments(bs.read_text(encoding="utf-8", errors="replace"))
            if BUILD_SCRIPT_AMBIENT_RE.search(clean):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-005-BUILD-SCRIPT-AMBIENT-001",
                    rel_bs,
                    "build.rs accesses network, downloads, shell subprocesses, or ambient secrets.",
                    f"Keep {rel_bs} strictly hermetic with zero network or ambient-secret access.",
                    expected="hermetic_build_script",
                    actual="ambient_network_or_secret_access",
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

        pkg_by_id = {p.get("id", ""): p for p in pkgs}
        node_deps: dict[str, list[str]] = {n.get("id", ""): list(n.get("dependencies", [])) for n in resolve_nodes}

        canonical_closure: list[dict[str, Any]] = []
        for pkg in sorted(pkgs, key=lambda x: (x.get("name", ""), x.get("version", ""), x.get("id", ""))):
            pname = pkg.get("name", "")
            pver = pkg.get("version", "")
            pid = pkg.get("id", "")
            kinds = sorted({k for t in pkg.get("targets", []) for k in t.get("kind", [])})
            canonical_closure.append({"name": pname, "version": pver, "kinds": kinds})

            if pname in FORBIDDEN_AMBIENT_AUTHORITY_CRATES:
                role = FORBIDDEN_AMBIENT_AUTHORITY_CRATES[pname]
                _add_finding(
                    findings,
                    "ERR-DEP-INV-005-METADATA-AMBIENT-CRATE-001",
                    f"cargo-metadata#{pname}@{pver}",
                    f"Resolved closure pulls forbidden ambient-authority crate '{pname}@{pver}' ({role}).",
                    f"Remove transitive dependency path to '{pname}'.",
                    expected="no_ambient_authority_crates",
                    actual=f"{pname}@{pver}:{role}",
                )

            if "proc-macro" in kinds:
                summary["procMacroCrates"].append(f"{pname}@{pver}")
                # Check direct declared dependencies (non-dev) + resolved transitive deps for network crates!
                direct_net = [
                    d.get("name", "")
                    for d in pkg.get("dependencies", [])
                    if d.get("kind") != "dev" and d.get("name", "") in PROC_MACRO_FORBIDDEN_NET_DEPS
                ]
                # Walk resolved dependency graph from this proc-macro id.
                visited: set[str] = set()
                stack = list(node_deps.get(pid, []))
                trans_net: set[str] = set(direct_net)
                while stack:
                    cur = stack.pop()
                    if cur in visited:
                        continue
                    visited.add(cur)
                    cp = pkg_by_id.get(cur)
                    if cp is not None:
                        cn = cp.get("name", "")
                        if cn in PROC_MACRO_FORBIDDEN_NET_DEPS:
                            trans_net.add(cn)
                    stack.extend(node_deps.get(cur, []))
                if trans_net:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-005-PROCMACRO-NET-DEP-001",
                        f"cargo-metadata#proc-macro:{pname}@{pver}",
                        f"Proc-macro crate '{pname}@{pver}' reaches forbidden network/socket dependency: {sorted(trans_net)}",
                        f"Remove network-capable dependency from proc-macro '{pname}'.",
                        expected="proc_macro_zero_network_deps",
                        actual=",".join(sorted(trans_net)),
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
        ("std_fs", "let _ = std::fs::read_to_string(\"/etc/passwd\");"),
        ("std_net_tcp", "let _ = std::net::TcpStream::connect(\"1.2.3.4:80\");"),
        ("std_process_cmd", "let _ = std::process::Command::new(\"ls\");"),
        ("std_env_var", "let _ = std::env::var(\"AWS_SECRET_ACCESS_KEY\");"),
        ("ambient_clock", "let _ = SystemTime::now();"),
        ("ambient_entropy_rng", "let mut r = rand::thread_rng();"),
        ("ambient_entropy_getrandom", "let _ = getrandom::getrandom(&mut buf);"),
        ("detached_thread", "let _ = std::thread::spawn(|| {});"),
        ("static_mut", "static mut GLOBAL_STATE: u64 = 0;"),
        ("once_lock_mutex", "static G: OnceLock<Mutex<u64>> = OnceLock::new();"),
        ("dotenv_import", "use dotenvy::dotenv;"),
        ("keyring_import", "use keyring::Entry;"),
        ("rayon_import", "use rayon::prelude::*;"),
        ("build_rs_secret", 'let _ = std::env::var("PROD_API_KEY");'),
    ]
    fired = 0
    for name, sample in controls:
        masked = mask_string_literals(sample)
        hit = bool(
            STD_FS_RE.search(masked)
            or STD_NET_RE.search(masked)
            or STD_PROCESS_CMD_RE.search(masked)
            or STD_ENV_RE.search(masked)
            or AMBIENT_CLOCK_RE.search(masked)
            or AMBIENT_ENTROPY_RE.search(masked)
            or DETACHED_THREAD_RE.search(masked)
            or GLOBAL_MUTABLE_LOCK_RE.search(masked)
            or AMBIENT_CRATE_IMPORT_RE.search(masked)
            or BUILD_SCRIPT_AMBIENT_RE.search(sample)
        )
        if hit:
            fired += 1
        else:
            _add_finding(
                findings,
                "ERR-DEP-INV-005-NEGATIVE-CONTROL-001",
                f"<negative-control:{name}>",
                f"Adversarial sample '{sample}' failed to trip any DEP-INV-005 rule.",
                "Fix scanner regex coverage so this ambient-authority family cannot evade detection.",
                expected="rule_fired",
                actual="rule_blind",
            )
    return {"fired": fired, "total": len(controls)}


def _collect_cfg_test_only_module_files(src_dir: Path) -> set[Path]:
    """Identify out-of-line .rs files provably included ONLY via #[cfg(test)] mod <name>;."""
    cfg_test_declared: set[Path] = set()
    prod_declared: set[Path] = set()
    mod_decl_re = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")

    for rs in sorted(src_dir.rglob("*.rs")):
        raw = rs.read_text(encoding="utf-8", errors="replace")
        cleaned = strip_rust_comments(raw)
        lines = cleaned.splitlines()
        attrs: list[str] = []
        for line in lines:
            s = line.strip()
            if not s:
                continue
            if s.startswith("#["):
                attrs.append(s)
                continue
            m = mod_decl_re.match(s)
            if m:
                mod_name = m.group(1)
                is_cfg_test = any(
                    a.startswith("#[cfg(test)]") or a.startswith("#[cfg(any(test,")
                    for a in attrs
                )
                if rs.name in {"lib.rs", "main.rs", "mod.rs"}:
                    base_dir = rs.parent
                else:
                    base_dir = rs.parent / rs.stem
                candidates = [base_dir / f"{mod_name}.rs", base_dir / mod_name / "mod.rs"]
                target_set = cfg_test_declared if is_cfg_test else prod_declared
                for cand in candidates:
                    if cand.is_file():
                        target_set.add(cand.resolve())
                if is_cfg_test and (base_dir / mod_name).is_dir():
                    for sub in (base_dir / mod_name).rglob("*.rs"):
                        cfg_test_declared.add(sub.resolve())
                elif not is_cfg_test and (base_dir / mod_name).is_dir():
                    for sub in (base_dir / mod_name).rglob("*.rs"):
                        prod_declared.add(sub.resolve())
            attrs = []

    return cfg_test_declared - prod_declared


def verify_crate_capability_fences_and_controls(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    crates_dir = repo_root / "crates"
    rust_files_scanned = 0
    cfg_test_excluded: list[str] = []
    crate_classes: dict[str, str] = {}

    if crates_dir.is_dir():
        for crate_dir in sorted(crates_dir.iterdir()):
            src_dir = crate_dir / "src"
            if not src_dir.is_dir():
                continue
            cname = crate_dir.name
            if cname in HOST_BOUNDARY_CRATES:
                cclass = "host_cli_reference_boundary"
            elif cname in STORAGE_BOUNDARY_CRATES:
                cclass = "storage_boundary_only"
            else:
                cclass = "pure_zero_ambient_io"
            crate_classes[cname] = cclass
            cfg_test_only_files = _collect_cfg_test_only_module_files(src_dir)

            for p in sorted(src_dir.rglob("*.rs")):
                if any(part in {"target", ".git", ".claude"} for part in p.parts):
                    continue
                rel = p.relative_to(repo_root).as_posix()
                if p.resolve() in cfg_test_only_files:
                    cfg_test_excluded.append(rel)
                    continue
                rust_files_scanned += 1
                raw = p.read_text(encoding="utf-8", errors="replace")
                prod = strip_rust_comments(strip_cfg_test_sections(raw))
                masked = mask_string_literals(prod)

                # Rules universal across ALL 22 workspace crates:
                for m in AMBIENT_CRATE_IMPORT_RE.finditer(masked):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-005-SRC-AMBIENT-IMPORT-001",
                        rel,
                        f"Production source imports forbidden ambient-authority crate '{m.group(1)}'.",
                        f"Remove '{m.group(1)}' from {rel}; pass explicit owned capabilities.",
                        expected="explicit_capability_passing",
                        actual=m.group(1),
                    )
                if GLOBAL_MUTABLE_LOCK_RE.search(masked):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-005-SRC-GLOBAL-STATE-001",
                        rel,
                        "Production source defines ambient mutable global state/lock singleton.",
                        f"Eliminate global mutable singleton in {rel}; pass owned state explicitly.",
                        expected="no_global_mutable_singletons",
                        actual="global_mutable_state_present",
                    )
                if AMBIENT_ENTROPY_RE.search(masked):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-005-SRC-AMBIENT-ENTROPY-001",
                        rel,
                        "Production source draws ambient OS/thread-local randomness instead of explicit Cx entropy.",
                        f"Pass deterministic/capability-scoped entropy explicitly into {rel}.",
                        expected="explicit_entropy_capability",
                        actual="ambient_entropy_call",
                    )

                # Strict rules for non-host crates (all 17 pure + 3 storage crates):
                if cclass != "host_cli_reference_boundary":
                    if STD_NET_RE.search(masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-005-CRATE-AMBIENT-NET-001",
                            rel,
                            f"Non-host crate '{cname}' ({cclass}) accesses ambient std::net socket I/O.",
                            f"Remove std::net from {rel}; network authority belongs behind explicit owned interfaces.",
                            expected="zero_ambient_net",
                            actual="std_net_present",
                        )
                    if STD_PROCESS_CMD_RE.search(masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-005-CRATE-AMBIENT-PROC-001",
                            rel,
                            f"Non-host crate '{cname}' ({cclass}) spawns ambient subprocesses via Command.",
                            f"Remove subprocess execution from {rel}.",
                            expected="zero_ambient_subprocess",
                            actual="process_command_present",
                        )
                    if STD_ENV_RE.search(masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-005-CRATE-AMBIENT-ENV-001",
                            rel,
                            f"Non-host crate '{cname}' ({cclass}) reads ambient process environment variables.",
                            f"Pass configuration/secrets explicitly via typed owned structs into {rel}.",
                            expected="zero_ambient_env",
                            actual="std_env_present",
                        )
                    if AMBIENT_CLOCK_RE.search(masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-005-CRATE-AMBIENT-CLOCK-001",
                            rel,
                            f"Non-host crate '{cname}' ({cclass}) reads ambient SystemTime::now() wall clock.",
                            f"Pass time explicitly via Cx or typed timestamp parameters in {rel}.",
                            expected="zero_ambient_clock",
                            actual="system_time_now_present",
                        )
                    if DETACHED_THREAD_RE.search(masked):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-005-CRATE-DETACHED-THREAD-001",
                            rel,
                            f"Non-host crate '{cname}' ({cclass}) spawns detached OS threads via std::thread.",
                            f"Use Asupersync region-owned structured concurrency instead of std::thread in {rel}.",
                            expected="region_owned_concurrency",
                            actual="std_thread_spawn_present",
                        )

                # Strict filesystem prohibition for all 17 pure domain/kernel/protocol/runtime crates:
                if cclass == "pure_zero_ambient_io" and STD_FS_RE.search(masked):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-005-PURE-CRATE-AMBIENT-FS-001",
                        rel,
                        f"Pure zero-I/O crate '{cname}' accesses ambient filesystem via std::fs.",
                        f"Remove std::fs from pure crate {rel}; accept explicit owned reader/writer interfaces.",
                        expected="zero_ambient_fs",
                        actual="std_fs_present",
                    )

    controls = run_negative_controls(findings)
    return {
        "schema": CENSUS_SCHEMA,
        "productionRustFilesScanned": rust_files_scanned,
        "cfgTestModuleFilesExcluded": sorted(cfg_test_excluded),
        "crateCapabilityClasses": crate_classes,
        "pureZeroAmbientIoCount": sum(1 for v in crate_classes.values() if v == "pure_zero_ambient_io"),
        "storageBoundaryCount": sum(1 for v in crate_classes.values() if v == "storage_boundary_only"),
        "hostBoundaryCount": sum(1 for v in crate_classes.values() if v == "host_cli_reference_boundary"),
        "negativeControls": controls,
    }


def verify_capability_context_boundary(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    runtime_src = repo_root / "crates" / "fss-runtime" / "src"
    cx_files: list[str] = []
    if runtime_src.is_dir():
        for rs in sorted(runtime_src.rglob("*.rs")):
            txt = rs.read_text(encoding="utf-8", errors="replace")
            if re.search(r"\bCx\b", txt):
                cx_files.append(rs.relative_to(repo_root).as_posix())
    if not cx_files:
        _add_finding(
            findings,
            "ERR-DEP-INV-005-RUNTIME-CX-MISSING-001",
            "crates/fss-runtime/src",
            "crates/fss-runtime/src does not expose explicit Asupersync Cx capability context boundaries.",
            "Ensure fss-runtime propagates explicit Cx capability contexts.",
            expected="explicit_cx_present",
            actual="missing",
        )
    return {
        "runtimeCxFilesCount": len(cx_files),
        "runtimeCxFilesSample": cx_files[:10],
    }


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
        ("authority_census.json", canonical_json_bytes(redacted_census)),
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

    required_files = ("report.json", "events.jsonl", "authority_census.json", "closure_summary.json", "findings.json")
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
            f"DEP-INV-005 (no ambient authority): verdict={redacted['verdict']} "
            f"state={redacted['terminalState']} findings={len(redacted['findings'])} "
            f"pureCrates={redacted['authorityCensus'].get('pureZeroAmbientIoCount', 0)} "
            f"rustFiles={redacted['authorityCensus'].get('productionRustFilesScanned', 0)}"
        )
    return json.dumps(
        {
            "schema": redacted["schema"],
            "invariant": "DEP-INV-005",
            "verdict": redacted["verdict"],
            "terminalState": redacted["terminalState"],
            "errorCode": redacted["errorCode"],
            "findingCount": len(redacted["findings"]),
            "pureZeroAmbientIoCount": redacted["authorityCensus"].get("pureZeroAmbientIoCount", 0),
            "storageBoundaryCount": redacted["authorityCensus"].get("storageBoundaryCount", 0),
            "hostBoundaryCount": redacted["authorityCensus"].get("hostBoundaryCount", 0),
            "procMacroCount": len(redacted["closureScan"].get("procMacroCrates", [])),
            "productionRustFilesScanned": redacted["authorityCensus"].get("productionRustFilesScanned", 0),
            "negativeControls": redacted["authorityCensus"].get("negativeControls", {}),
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
        "authorityCensus": {},
        "capabilityContext": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-INV-005-UNAUTHORIZED-001"})
        _add_finding(
            findings,
            "ERR-DEP-INV-005-UNAUTHORIZED-001",
            "cli",
            "Missing non-empty --authority scope token.",
            "Supply explicit non-empty --authority.",
            expected="non_empty_authority",
            actual="empty",
        )
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-INV-005-UNAUTHORIZED-001",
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
            "ERR-DEP-INV-005-STALE-GENERATION-001",
            "generation",
            f"Stale or invalid generation lease: leased={args.generation}, expected={args.expected_generation}.",
            "Re-acquire active generation lease and re-run verification.",
            expected=str(args.expected_generation),
            actual=str(args.generation),
        )
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-INV-005-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, census={}, closure_summary={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        (
            "constitution_and_topology",
            lambda: report.__setitem__("constitution", verify_constitution_and_topology(repo_root, findings)),
        ),
        (
            "cargo_closure_proc_macros_and_build_scripts",
            lambda: report.__setitem__(
                "closureScan",
                verify_cargo_closure_proc_macros_and_build_scripts(
                    repo_root,
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
        (
            "crate_capability_fences_and_controls",
            lambda: report.__setitem__("authorityCensus", verify_crate_capability_fences_and_controls(repo_root, findings)),
        ),
        (
            "capability_context_boundary",
            lambda: report.__setitem__("capabilityContext", verify_capability_context_boundary(repo_root, findings)),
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
            "errorCode": "ERR-DEP-INV-005-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run complete DEP-INV-005 verification.",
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
            census=report["authorityCensus"],
            closure_summary=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-INV-005 (no ambient authority) verifier and proof-bundle publisher")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify DEP-INV-005 no ambient authority invariant")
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

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-INV-005 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
