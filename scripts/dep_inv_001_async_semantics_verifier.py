#!/usr/bin/env python3
"""DEP-INV-001 (fss-x4a.30.88.6): Enforce constitutional invariant 'one asynchronous semantics'.

Authoritative machine contract:
  - Stable ID: `DEP-INV-001` — one asynchronous semantics
  - Exact source contract (`DEPENDENCY_CONSTITUTION.md`):
      Asupersync is the only asynchronous runtime in production FSS processes.
      Tokio, async-std, smol, Glommio, Monoio, and runtime-bearing transitive
      dependencies are forbidden. An adapter that hides a second executor in a
      feature flag is a constitutional violation even if the public API accepts
      a `Cx`.
  - Authoritative machine sources:
      * `architecture/dependency_constitution.json`
      * `docs/DEPENDENCY_CONSTITUTION.md` & root `DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependency_allowlist.toml`
      * `architecture/dependencies.json`
      * `Cargo.toml`, `Cargo.lock`, `cargo metadata --locked --offline --all-features`
      * `crates/*/Cargo.toml`, `crates/*/src/**/*.rs`

Fails closed on any forbidden async runtime/executor in Cargo.lock, locked-offline
cargo metadata, direct/dev/build/target manifest dependencies, hidden feature-flag
executors, production Rust sources, or constitution/policy/mirror drift.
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

SCHEMA = "fss.dep_inv_001_async_semantics_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_001_async_semantics_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_001_async_semantics_event.v1"
VERIFIER_GENERATION = "fss-dep-inv-001-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-001",
    "name": "one asynchronous semantics",
    "beadId": "fss-x4a.30.88.6",
    "soleAsyncRuntime": "asupersync",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
    "relatedClass": "DEP-CLASS-F1",
}

EXPECTED_HEADING = "### `DEP-INV-001` — one asynchronous semantics"
EXPECTED_NORMATIVE_SNIPPETS = (
    "Asupersync is the only asynchronous runtime in production FSS processes.",
    "Tokio, async-std, smol,",
    "second executor in a feature flag is a constitutional violation",
)

REQUIRED_FORBIDDEN_POLICY_CRATES = frozenset({
    "tokio",
    "async-std",
    "smol",
    "glommio",
    "monoio",
    "rayon",
})

FORBIDDEN_ASYNC_EXACT = frozenset({
    "tokio",
    "tokio-util",
    "tokio-stream",
    "tokio-macros",
    "tokio-native-tls",
    "tokio-rustls",
    "tokio-tungstenite",
    "async-std",
    "async-io",
    "async-executor",
    "async-global-executor",
    "async-net",
    "async-process",
    "async-fs",
    "smol",
    "glommio",
    "monoio",
    "rayon",
    "rayon-core",
    "actix-rt",
    "futures-executor",
    "pollster",
    "compio",
    "compio-runtime",
    "embassy-executor",
    "may",
    "bastion",
})

FORBIDDEN_ASYNC_PREFIXES = (
    "tokio-",
    "async-std-",
    "glommio-",
    "monoio-",
    "rayon-",
    "actix-rt-",
    "compio-",
    "embassy-executor-",
)

FORBIDDEN_FEATURE_TOKENS = frozenset({
    "tokio",
    "tokio-rt",
    "tokio-runtime",
    "tokio-compat",
    "async-std",
    "smol",
    "glommio",
    "monoio",
    "rayon",
    "actix-rt",
    "compio",
})

FORBIDDEN_ASYNC_SOURCE_IDENTS: frozenset[str] = frozenset({
    "tokio",
    "tokio_util",
    "tokio_stream",
    "async_std",
    "async_io",
    "async_executor",
    "async_global_executor",
    "smol",
    "glommio",
    "monoio",
    "rayon",
    "actix_rt",
    "futures_executor",
    "pollster",
    "compio",
    "embassy_executor",
})

SOURCE_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "forbidden_async_macro_attr",
        re.compile(r"#\s*\[\s*(?:tokio|async_std|actix_rt|smol_potat|monoio|compio)\s*::\s*(?:main|test)\b"),
    ),
    (
        "forbidden_async_import",
        re.compile(
            r"\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?("
            + "|".join(re.escape(c) for c in sorted(FORBIDDEN_ASYNC_SOURCE_IDENTS))
            + r")\b"
        ),
    ),
    (
        "forbidden_async_call",
        re.compile(
            r"\b(?:tokio\s*::\s*(?:runtime|spawn|task|select|time|net|fs|io|sync|signal)|"
            r"async_std\s*::\s*(?:task|net|fs|io|sync|runtime)|"
            r"smol\s*::\s*(?:block_on|spawn|Timer|net|fs|io)|"
            r"glommio\s*::\s*(?:LocalExecutor|LocalExecutorBuilder|spawn_local)|"
            r"monoio\s*::\s*(?:RuntimeBuilder|start|spawn)|"
            r"rayon\s*::\s*(?:spawn|scope|join|ThreadPoolBuilder)|"
            r"futures_executor\s*::\s*block_on|"
            r"pollster\s*::\s*block_on|"
            r"compio\s*::\s*runtime\s*::\s*Runtime)\b"
        ),
    ),
    (
        "forbidden_hidden_executor_cfg",
        re.compile(
            r'#\s*\[\s*cfg(?:_attr)?\s*\([^)]*feature\s*=\s*"(?:tokio|tokio-[a-z0-9_-]*|async-std|smol|glommio|monoio|rayon|actix-rt|compio)"'
        ),
    ),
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


def is_forbidden_async_crate(name: str) -> bool:
    norm = name.strip().lower().replace("_", "-")
    if norm in FORBIDDEN_ASYNC_EXACT:
        return True
    return any(norm.startswith(prefix) for prefix in FORBIDDEN_ASYNC_PREFIXES)


def _strip_rust_comments(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=False)


def _mask_string_literals_preserve_cfg(text: str) -> str:
    """Mask string literals except inside #[cfg(...)] / #[cfg_attr(...)] so feature gates stay inspectable."""
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=True, preserve_cfg=True)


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
    deps_path = repo_root / "architecture" / "dependencies.json"
    docs_md = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    root_md = repo_root / "DEPENDENCY_CONSTITUTION.md"
    cargo_toml = repo_root / "Cargo.toml"

    info: dict[str, Any] = {"ok": False}

    # 1. architecture/dependency_constitution.json
    if not const_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-001-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                     "dependency_constitution.json missing", "Restore architecture/dependency_constitution.json.")
    else:
        try:
            raw = const_path.read_bytes()
            doc = json.loads(raw.decode("utf-8"))
            info["constitutionSha256"] = canonical_digest(sha256_bytes(raw))
            info["generation"] = doc.get("generation")
            info["freezeDigest"] = doc.get("freezeDigest")
            prod = doc.get("production") or {}
            if prod.get("asyncRuntime") != "asupersync-only":
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-CONSTITUTION-DRIFT-001",
                    "architecture/dependency_constitution.json#production.asyncRuntime",
                    f"expected production.asyncRuntime='asupersync-only', got {prod.get('asyncRuntime')!r}",
                    "Set production.asyncRuntime='asupersync-only'.",
                )
            f1_rows = [
                c for c in (doc.get("classes") or [])
                if isinstance(c, dict) and c.get("id") == "DEP-CLASS-F1"
            ]
            if len(f1_rows) != 1 or f1_rows[0].get("name") != "asupersync" or f1_rows[0].get("admission") != "INT-AS-001":
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-CONSTITUTION-DRIFT-001",
                    "architecture/dependency_constitution.json#classes",
                    f"DEP-CLASS-F1 row drift: {f1_rows!r}",
                    "Preserve exact DEP-CLASS-F1 row (name='asupersync', admission='INT-AS-001').",
                )
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-001-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                         f"malformed JSON: {exc}", "Fix architecture/dependency_constitution.json.")

    # 2. docs/DEPENDENCY_CONSTITUTION.md + root mirror byte parity & exact DEP-INV-001 wording
    if not docs_md.is_file() or not root_md.is_file():
        _add_finding(findings, "ERR-DEP-INV-001-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                     "root or docs DEPENDENCY_CONSTITUTION.md missing",
                     "Maintain byte-identical root and docs DEPENDENCY_CONSTITUTION.md mirrors.")
    else:
        docs_bytes = docs_md.read_bytes()
        root_bytes = root_md.read_bytes()
        info["constitutionMdSha256"] = canonical_digest(sha256_bytes(docs_bytes))
        if docs_bytes != root_bytes:
            _add_finding(findings, "ERR-DEP-INV-001-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                         "root DEPENDENCY_CONSTITUTION.md diverged from docs/DEPENDENCY_CONSTITUTION.md",
                         "Synchronize root and docs DEPENDENCY_CONSTITUTION.md mirrors byte-for-byte.")
        md_text = docs_bytes.decode("utf-8", errors="replace")
        if EXPECTED_HEADING not in md_text:
            _add_finding(findings, "ERR-DEP-INV-001-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                         f"missing exact heading {EXPECTED_HEADING!r}",
                         "Restore DEP-INV-001 heading without renumbering.")
        for snip in EXPECTED_NORMATIVE_SNIPPETS:
            if snip not in md_text:
                _add_finding(findings, "ERR-DEP-INV-001-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                             f"missing normative DEP-INV-001 wording snippet: {snip!r}",
                             "Preserve exact DEP-INV-001 wording.")

    # 3. architecture/dependency_allowlist.toml
    if not allow_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                     "dependency_allowlist.toml missing", "Restore architecture/dependency_allowlist.toml.")
    else:
        try:
            allow_bytes = allow_path.read_bytes()
            info["allowlistSha256"] = canonical_digest(sha256_bytes(allow_bytes))
            allow_doc = tomllib.loads(allow_bytes.decode("utf-8"))
            pol = allow_doc.get("policy") or {}
            if pol.get("asupersync_is_only_async_runtime") is not True:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-POLICY-DRIFT-001",
                    "architecture/dependency_allowlist.toml#policy.asupersync_is_only_async_runtime",
                    f"expected true, got {pol.get('asupersync_is_only_async_runtime')!r}",
                    "Set [policy].asupersync_is_only_async_runtime = true.",
                )
            in_house = allow_doc.get("in_house") or {}
            if "asupersync" not in (in_house.get("allowed_families") or []):
                _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml#in_house",
                             "asupersync missing from [in_house].allowed_families",
                             "Keep 'asupersync' in [in_house].allowed_families.")
            forb = allow_doc.get("forbidden") or {}
            forb_crates = set(forb.get("crates") or [])
            missing_forb = sorted(REQUIRED_FORBIDDEN_POLICY_CRATES - forb_crates)
            if missing_forb:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-POLICY-DRIFT-001",
                    "architecture/dependency_allowlist.toml#forbidden.crates",
                    f"forbidden async runtime crate(s) missing from [forbidden].crates: {missing_forb}",
                    "Keep tokio, async-std, smol, glommio, monoio, rayon in [forbidden].crates.",
                )
            forb_pats = set(forb.get("patterns") or [])
            for req_pat in ("second executor", "hidden detached thread"):
                if req_pat not in forb_pats:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-001-POLICY-DRIFT-001",
                        "architecture/dependency_allowlist.toml#forbidden.patterns",
                        f"required pattern {req_pat!r} missing from [forbidden].patterns",
                        f"Restore {req_pat!r} in [forbidden].patterns.",
                    )
            # Ensure no forbidden async runtime leaked into allowlisted production buckets.
            for section, key in (("asupersync_closure", "crates"), ("fundamental", "allowed_subject_to_audit")):
                bucket = (allow_doc.get(section) or {}).get(key) or []
                bad_in_bucket = sorted(c for c in bucket if is_forbidden_async_crate(str(c)))
                if bad_in_bucket:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-001-RUNTIME-LEAK-001",
                        f"architecture/dependency_allowlist.toml#{section}.{key}",
                        f"allowlist bucket admits forbidden async runtime crate(s): {bad_in_bucket}",
                        "Remove all non-Asupersync async runtime crates from production allowlist buckets.",
                    )
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                         f"failed to parse TOML: {exc}", "Fix architecture/dependency_allowlist.toml.")

    # 4. architecture/dependencies.json (DEP-OWNED-001 carries DEP-CLASS-F1, DEP-CLOSURE-001 active)
    if not deps_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "architecture/dependencies.json",
                     "dependencies.json missing", "Restore architecture/dependencies.json.")
    else:
        try:
            deps_doc = json.loads(deps_path.read_text(encoding="utf-8"))
            by_id = {r.get("id"): r for r in (deps_doc.get("dependencies") or []) if isinstance(r, dict)}
            owned = by_id.get("DEP-OWNED-001")
            if not owned or owned.get("status") != "active" or "DEP-CLASS-F1" not in (owned.get("constitutionClasses") or []):
                _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "architecture/dependencies.json#DEP-OWNED-001",
                             "DEP-OWNED-001 missing, inactive, or dropped DEP-CLASS-F1",
                             "Keep DEP-OWNED-001 active with DEP-CLASS-F1 in constitutionClasses.")
            closure = by_id.get("DEP-CLOSURE-001")
            if not closure or closure.get("status") != "active":
                _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "architecture/dependencies.json#DEP-CLOSURE-001",
                             "DEP-CLOSURE-001 missing or inactive",
                             "Keep DEP-CLOSURE-001 active for pinned asupersync transitive closure.")
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "architecture/dependencies.json",
                         f"malformed JSON: {exc}", "Fix architecture/dependencies.json.")

    # 5. Root Cargo.toml workspace.metadata.fss.sole_async_runtime == "asupersync"
    if not cargo_toml.is_file():
        _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "Cargo.toml",
                     "root Cargo.toml missing", "Restore root Cargo.toml.")
    else:
        try:
            root_doc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            ws = root_doc.get("workspace") or {}
            fss_meta = (ws.get("metadata") or {}).get("fss") or {}
            if fss_meta.get("sole_async_runtime") != "asupersync":
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-POLICY-DRIFT-001",
                    "Cargo.toml#workspace.metadata.fss.sole_async_runtime",
                    f"expected 'asupersync', got {fss_meta.get('sole_async_runtime')!r}",
                    "Set [workspace.metadata.fss].sole_async_runtime = \"asupersync\".",
                )
            if "crates/fss-runtime" not in (ws.get("members") or []):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001",
                    "Cargo.toml#workspace.members",
                    "crates/fss-runtime missing from workspace.members",
                    "Keep crates/fss-runtime in workspace.members.",
                )
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "Cargo.toml",
                         f"malformed Cargo.toml: {exc}", "Fix root Cargo.toml.")

    info["ok"] = len(findings) == 0
    return info


def _scan_manifest_dep_table(
    rel_mf: str,
    section_label: str,
    dep_table: dict[str, Any],
    findings: list[dict[str, Any]],
) -> None:
    for dep_key, dep_spec in dep_table.items():
        pkg_name = dep_key
        if isinstance(dep_spec, dict) and isinstance(dep_spec.get("package"), str):
            pkg_name = dep_spec["package"]
        if is_forbidden_async_crate(dep_key) or is_forbidden_async_crate(pkg_name):
            _add_finding(
                findings,
                "ERR-DEP-INV-001-RUNTIME-LEAK-001",
                f"{rel_mf}#{section_label}.{dep_key}",
                f"manifest declares forbidden async runtime dependency {dep_key!r} (package={pkg_name!r})",
                f"Remove {dep_key!r} from {rel_mf}; use Asupersync via fss-runtime exclusively.",
            )
        if isinstance(dep_spec, dict):
            for feat in (dep_spec.get("features") or []):
                norm_feat = str(feat).strip().lower().replace("_", "-")
                if norm_feat in FORBIDDEN_FEATURE_TOKENS or any(norm_feat.startswith(p) for p in FORBIDDEN_ASYNC_PREFIXES):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-001-FEATURE-EXECUTOR-001",
                        f"{rel_mf}#{section_label}.{dep_key}.features",
                        f"dependency {dep_key!r} enables forbidden second-executor feature {feat!r}",
                        f"Remove runtime-bearing feature {feat!r} from {dep_key!r} in {rel_mf}.",
                    )


def verify_runtime_closure_and_manifests(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata_json_path: Path | None = None,
    skip_cargo_metadata: bool = False,
) -> dict[str, Any]:
    closure: dict[str, Any] = {
        "asupersyncVersionsInLock": [],
        "asupersyncVersionsInMetadata": [],
        "cargoLockPackageCount": 0,
        "cargoLockSha256": None,
        "metadataExecuted": False,
        "metadataPackageCount": 0,
        "workspaceMembersScanned": 0,
        "featureFlagsScanned": 0,
    }

    # 1. Cargo.lock parse (exact packages + versions).
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001", "Cargo.lock",
                     "Cargo.lock missing", "Ensure locked Cargo.lock exists for closed-universe runtime proof.")
    else:
        lock_bytes = lock_path.read_bytes()
        closure["cargoLockSha256"] = canonical_digest(sha256_bytes(lock_bytes))
        try:
            lock_doc = tomllib.loads(lock_bytes.decode("utf-8"))
            pkgs = lock_doc.get("package") or []
            closure["cargoLockPackageCount"] = len(pkgs)
            asupersync_vers: list[str] = []
            for pkg in pkgs:
                if not isinstance(pkg, dict):
                    continue
                pname = str(pkg.get("name", ""))
                pver = str(pkg.get("version", ""))
                if pname == "asupersync":
                    asupersync_vers.append(pver)
                if is_forbidden_async_crate(pname):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-001-RUNTIME-LEAK-001",
                        f"Cargo.lock:{pname}@{pver}",
                        f"forbidden async runtime crate {pname!r} ({pver}) present in Cargo.lock",
                        f"Eliminate {pname!r} and any crate pulling it transitively from the workspace graph.",
                    )
            closure["asupersyncVersionsInLock"] = sorted(set(asupersync_vers))
            if not asupersync_vers:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001",
                    "Cargo.lock",
                    "pinned 'asupersync' package absent from Cargo.lock",
                    "Keep pinned asupersync resolved in Cargo.lock per DEP-INV-001.",
                )
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-001-RUNTIME-LEAK-001", "Cargo.lock",
                         f"failed to parse Cargo.lock: {exc}", "Fix Cargo.lock syntax.")

    # 2. Locked-offline cargo metadata --all-features (or injected fixture JSON).
    meta_doc: dict[str, Any] | None = None
    if metadata_json_path is not None:
        try:
            meta_doc = json.loads(metadata_json_path.read_text(encoding="utf-8"))
            closure["metadataExecuted"] = True
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-001-METADATA-FAILED-001", str(metadata_json_path),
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
                    "ERR-DEP-INV-001-METADATA-FAILED-001",
                    "cargo metadata",
                    f"cargo metadata --locked --offline --all-features failed (exit {res.returncode}): {redact_text(res.stderr[:256])}",
                    "Keep Cargo.toml and Cargo.lock locked and offline-resolvable.",
                )
            else:
                meta_doc = json.loads(res.stdout)
                closure["metadataExecuted"] = True
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-001-METADATA-FAILED-001", "cargo metadata",
                         f"cargo metadata execution error: {exc}",
                         "Verify pinned cargo toolchain is available offline.")

    if isinstance(meta_doc, dict):
        pkgs = meta_doc.get("packages") or []
        ws_member_ids = set(meta_doc.get("workspace_members") or [])
        closure["metadataPackageCount"] = len(pkgs)
        meta_asupersync: list[str] = []
        id_to_name: dict[str, str] = {}
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            pname = str(pkg.get("name", ""))
            pver = str(pkg.get("version", ""))
            pid = str(pkg.get("id", ""))
            if pid:
                id_to_name[pid] = pname
            if pname == "asupersync":
                meta_asupersync.append(pver)
            if is_forbidden_async_crate(pname):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-001-RUNTIME-LEAK-001",
                    f"cargo-metadata:{pname}@{pver}",
                    f"resolved cargo metadata --all-features graph contains forbidden async runtime {pname!r}",
                    f"Remove {pname!r} from all workspace crates and feature flags.",
                )
            # For workspace crates (or fss-* crates), EVERY declared dep — including optional/feature-gated
            # and dev/build deps — is checked so no adapter can hide a second executor behind a feature flag.
            is_ws_crate = (pid in ws_member_ids) or pname.startswith("fss-")
            if is_ws_crate:
                for dep in (pkg.get("dependencies") or []):
                    if not isinstance(dep, dict):
                        continue
                    dname = str(dep.get("name", ""))
                    if is_forbidden_async_crate(dname):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-001-FEATURE-EXECUTOR-001" if dep.get("optional") else "ERR-DEP-INV-001-RUNTIME-LEAK-001",
                            f"cargo-metadata:{pname}->{dname}",
                            f"workspace crate {pname!r} declares {'optional ' if dep.get('optional') else ''}dependency on forbidden async runtime {dname!r}",
                            f"Remove {dname!r} from {pname!r} (hidden optional executors are forbidden by DEP-INV-001).",
                        )

        # Also inspect resolved graph nodes (captures every actually-activated transitive edge).
        resolve_nodes = ((meta_doc.get("resolve") or {}).get("nodes") or [])
        for node in resolve_nodes:
            if not isinstance(node, dict):
                continue
            nid = str(node.get("id", ""))
            nname = id_to_name.get(nid, nid)
            for dep_entry in (node.get("deps") or []):
                if not isinstance(dep_entry, dict):
                    continue
                target_id = str(dep_entry.get("pkg", ""))
                target_name = id_to_name.get(target_id, str(dep_entry.get("name", "")))
                if is_forbidden_async_crate(target_name):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-001-RUNTIME-LEAK-001",
                        f"cargo-metadata-resolve:{nname}->{target_name}",
                        f"resolved dependency graph edge {nname!r} -> {target_name!r} pulls forbidden async runtime",
                        f"Eliminate resolved edge to {target_name!r} from workspace dependency graph.",
                    )
        closure["asupersyncVersionsInMetadata"] = sorted(set(meta_asupersync))
        if not meta_asupersync:
            _add_finding(
                findings,
                "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001",
                "cargo-metadata",
                "asupersync absent from resolved cargo metadata graph",
                "Ensure fss-runtime resolves pinned asupersync in cargo metadata.",
            )

    # 3. Every workspace crate manifest (direct, dev, build, target.*, AND [features] hidden executors).
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        rt_mf = crates_dir / "fss-runtime" / "Cargo.toml"
        if not rt_mf.is_file():
            _add_finding(findings, "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001", "crates/fss-runtime/Cargo.toml",
                         "crates/fss-runtime/Cargo.toml missing", "Restore fss-runtime manifest.")
        else:
            rt_doc = tomllib.loads(rt_mf.read_text(encoding="utf-8"))
            asup_spec = (rt_doc.get("dependencies") or {}).get("asupersync")
            if asup_spec is None:
                _add_finding(findings, "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001", "crates/fss-runtime/Cargo.toml",
                             "fss-runtime missing direct dependency on asupersync",
                             "Declare pinned asupersync with default-features = false in crates/fss-runtime/Cargo.toml.")
            elif isinstance(asup_spec, dict) and asup_spec.get("default-features") is not False:
                _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", "crates/fss-runtime/Cargo.toml#dependencies.asupersync",
                             "asupersync dependency must set default-features = false",
                             "Set default-features = false on asupersync in crates/fss-runtime/Cargo.toml.")

        for member in sorted(crates_dir.iterdir()):
            mf = member / "Cargo.toml"
            if not mf.is_file():
                continue
            closure["workspaceMembersScanned"] += 1
            rel_mf = mf.relative_to(repo_root).as_posix()
            try:
                mdoc = tomllib.loads(mf.read_text(encoding="utf-8"))
            except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
                _add_finding(findings, "ERR-DEP-INV-001-POLICY-DRIFT-001", rel_mf,
                             f"malformed manifest TOML: {exc}", f"Repair {rel_mf}.")
                continue

            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                tbl = mdoc.get(sec)
                if isinstance(tbl, dict):
                    _scan_manifest_dep_table(rel_mf, sec, tbl, findings)

            for tgt_cfg, tgt_body in (mdoc.get("target") or {}).items():
                if not isinstance(tgt_body, dict):
                    continue
                for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                    tbl = tgt_body.get(sec)
                    if isinstance(tbl, dict):
                        _scan_manifest_dep_table(rel_mf, f"target.{tgt_cfg}.{sec}", tbl, findings)

            # Explicitly inspect [features] for hidden second-executor feature flags!
            feats = mdoc.get("features") or {}
            if isinstance(feats, dict):
                for feat_name, feat_vals in feats.items():
                    closure["featureFlagsScanned"] += 1
                    norm_fn = str(feat_name).strip().lower().replace("_", "-")
                    if norm_fn in FORBIDDEN_FEATURE_TOKENS or any(norm_fn.startswith(p) for p in FORBIDDEN_ASYNC_PREFIXES):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-001-FEATURE-EXECUTOR-001",
                            f"{rel_mf}#features.{feat_name}",
                            f"manifest defines forbidden second-executor feature flag {feat_name!r}",
                            f"Remove feature flag {feat_name!r} from {rel_mf}; DEP-INV-001 forbids hidden executors behind feature flags.",
                        )
                    if isinstance(feat_vals, list):
                        for entry in feat_vals:
                            s = str(entry).strip()
                            target_crate = s.removeprefix("dep:").split("/")[0].rstrip("?")
                            target_feat = s.split("/", 1)[1] if "/" in s else ""
                            if is_forbidden_async_crate(target_crate) or (
                                target_feat.strip().lower().replace("_", "-") in FORBIDDEN_FEATURE_TOKENS
                            ):
                                _add_finding(
                                    findings,
                                    "ERR-DEP-INV-001-FEATURE-EXECUTOR-001",
                                    f"{rel_mf}#features.{feat_name}",
                                    f"feature {feat_name!r} activates forbidden async runtime entry {s!r}",
                                    f"Remove {s!r} from [features].{feat_name} in {rel_mf}.",
                                )

    return closure


def verify_production_rust_sources(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    scan: dict[str, Any] = {
        "rustProdFilesScanned": 0,
        "fssRuntimeFilesScanned": 0,
        "asupersyncIntegrationDetected": False,
        "cxAuthorityDetected": False,
    }
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        return scan

    for rs in sorted(crates_dir.glob("*/src/**/*.rs")):
        scan["rustProdFilesScanned"] += 1
        rel = rs.relative_to(repo_root).as_posix()
        raw = rs.read_text(encoding="utf-8", errors="replace")
        masked = foreign_model_runtime_absence.lex_rust(
            raw, mask_strings=True, preserve_cfg=True
        )

        if rel.startswith("crates/fss-runtime/src/"):
            scan["fssRuntimeFilesScanned"] += 1
            if "asupersync" in masked:
                scan["asupersyncIntegrationDetected"] = True
            if re.search(r"\bCx\b", masked):
                scan["cxAuthorityDetected"] = True

        for crate_ident in foreign_model_runtime_absence.find_crate_bindings(
            masked, FORBIDDEN_ASYNC_SOURCE_IDENTS, pre_cleaned=True
        ):
            _add_finding(
                findings,
                "ERR-DEP-INV-001-SOURCE-LEAK-001",
                rel,
                f"production Rust source binds forbidden async runtime crate {crate_ident!r}",
                "Remove non-Asupersync runtime import, macro, call, or hidden executor cfg gate from production source.",
            )

        for kind, pat in SOURCE_FORBIDDEN_PATTERNS:
            if kind == "forbidden_async_import":
                continue
            m = pat.search(masked)
            if m is not None:
                code = (
                    "ERR-DEP-INV-001-FEATURE-EXECUTOR-001"
                    if kind == "forbidden_hidden_executor_cfg"
                    else "ERR-DEP-INV-001-SOURCE-LEAK-001"
                )
                _add_finding(
                    findings,
                    code,
                    rel,
                    f"production Rust source matched {kind}: {m.group(0)!r}",
                    "Remove non-Asupersync runtime import, macro, call, or hidden executor cfg gate from production source.",
                )

    if not scan["asupersyncIntegrationDetected"] or not scan["cxAuthorityDetected"]:
        _add_finding(
            findings,
            "ERR-DEP-INV-001-ASUPERSYNC-ABSENT-001",
            "crates/fss-runtime/src/",
            f"fss-runtime missing positive Asupersync/Cx integration (asupersync={scan['asupersyncIntegrationDetected']}, Cx={scan['cxAuthorityDetected']})",
            "Maintain owned Asupersync Cx integration inside crates/fss-runtime/src/.",
        )

    return scan


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    runtime_closure: dict[str, Any],
    source_scan: dict[str, Any],
) -> dict[str, Any]:
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_closure = redact_obj(runtime_closure)
    clean_source = redact_obj(source_scan)

    summary_lines = [
        "# DEP-INV-001 (one asynchronous semantics) Verification Report",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Stable ID:** `DEP-INV-001` (`asupersync-only`)",
        f"- **Verdict:** `{clean_report['verdict']}`",
        f"- **Terminal State:** `{clean_report['terminalState']}`",
        f"- **Generation Lease:** `{clean_report['leasedGeneration']}`",
        f"- **Asupersync Versions (Cargo.lock):** `{clean_closure.get('asupersyncVersionsInLock', [])}`",
        f"- **Workspace Members Scanned:** `{clean_closure.get('workspaceMembersScanned', 0)}`",
        f"- **Production Rust Files Scanned:** `{clean_source.get('rustProdFilesScanned', 0)}`",
        f"- **Findings:** `{len(clean_report.get('findings', []))}`",
    ]
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events).encode("utf-8"),
        "runtime_closure.json": (json.dumps(clean_closure, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "source_scan.json": (json.dumps(clean_source, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in ("report.json", "summary.md", "events.jsonl", "runtime_closure.json", "source_scan.json"):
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
        return False, {"schema": "fss.dep_inv_001_bundle_verification.v1", "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {"schema": "fss.dep_inv_001_bundle_verification.v1", "verdict": "fail", "errors": [f"malformed manifest JSON: {exc}"]}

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

    required = {"report.json", "summary.md", "events.jsonl", "runtime_closure.json", "source_scan.json"}
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required members: {missing}")
    if "report.json" in digests and digests["report.json"] != manifest.get("reportDigest"):
        errors.append("manifest.reportDigest mismatch")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.dep_inv_001_bundle_verification.v1",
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
            "tool": "dep_inv_001_async_semantics_verifier",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }, indent=2, sort_keys=True)
    if surface == "cli":
        vers = ",".join(clean.get("runtimeClosure", {}).get("asupersyncVersionsInLock", [])) or "none"
        return (
            f"DEP-INV-001 one_async_semantics verdict={clean['verdict']} "
            f"state={clean['terminalState']} asupersync={vers} "
            f"members={clean.get('runtimeClosure', {}).get('workspaceMembersScanned', 0)} "
            f"prod_rs={clean.get('sourceScan', {}).get('rustProdFilesScanned', 0)} "
            f"findings={len(clean.get('findings', []))} code={clean.get('errorCode') or 'none'}"
        )
    return (
        f"DEP-INV-001 (one asynchronous semantics) Verifier [{clean['verdict'].upper()}]\n"
        f"  Sole runtime   : asupersync-only\n"
        f"  Terminal state : {clean['terminalState']}\n"
        f"  Generation     : {clean['leasedGeneration']}\n"
        f"  Asupersync pin : {clean.get('runtimeClosure', {}).get('asupersyncVersionsInLock', [])}\n"
        f"  Findings       : {len(clean.get('findings', []))}"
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
        "runtimeClosure": {},
        "sourceScan": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-INV-001-UNAUTHORIZED-001"})
        _add_finding(findings, "ERR-DEP-INV-001-UNAUTHORIZED-001", "cli", "missing non-empty --authority",
                     "Supply explicit --authority scope token.")
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-INV-001-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, runtime_closure={}, source_scan={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(findings, "ERR-DEP-INV-001-STALE-GENERATION-001", "generation", "stale generation lease",
                     "Re-acquire current generation lease.")
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-INV-001-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, runtime_closure={}, source_scan={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        ("constitution_policy_and_mirrors", lambda: report.__setitem__("constitutionPolicy", verify_constitution_policy_and_mirrors(repo_root, findings))),
        (
            "runtime_closure_and_manifests",
            lambda: report.__setitem__(
                "runtimeClosure",
                verify_runtime_closure_and_manifests(
                    repo_root,
                    findings,
                    metadata_json_path=Path(args.metadata_json) if args.metadata_json else None,
                    skip_cargo_metadata=args.skip_cargo_metadata,
                ),
            ),
        ),
        ("production_rust_sources", lambda: report.__setitem__("sourceScan", verify_production_rust_sources(repo_root, findings))),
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
            "errorCode": "ERR-DEP-INV-001-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run full DEP-INV-001 verification.",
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
            runtime_closure=report["runtimeClosure"],
            source_scan=report["sourceScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-INV-001 (one asynchronous semantics) constitutional verifier")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify Asupersync-only async runtime semantics across repo closure")
    v.add_argument("--authority", default="")
    v.add_argument("--repo-root", default=str(REPO_ROOT))
    v.add_argument("--generation", type=int, default=1)
    v.add_argument("--expected-generation", type=int, default=None)
    v.add_argument("--metadata-json", default=None, help="Inject pre-captured or adversarial cargo metadata JSON")
    v.add_argument("--skip-cargo-metadata", action="store_true", help="Skip spawning cargo metadata (fixture unit tests only)")
    v.add_argument("--cancel-after-phase", type=int, default=None)
    v.add_argument("--bundle-dir", default=None)
    v.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")
    v.set_defaults(func=cmd_verify)

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-INV-001 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
