#!/usr/bin/env python3
"""DEP-CLASS-F0 (fss-x4a.30.88.16): Realize dependency class DEP-CLASS-F0 (rust-language-and-stdlib).

Authoritative machine contract:
  - Stable ID: `DEP-CLASS-F0`
  - Name: `rust-language-and-stdlib`
  - Admission rule: `constitutional`
  - Authoritative sources:
      * `architecture/dependency_constitution.json`
      * `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependency_allowlist.toml`
      * `architecture/dependencies.json` & `registries/DEPENDENCIES.md`
      * `architecture/local_qualification.toml` (`[toolchain]` single source of truth)
      * `architecture/release_qualification.json` (`native_release` platform scopes)
      * `architecture/unstable_features.toml` (per-file unstable feature registry)
      * `architecture/crate_topology.json`
      * `rust-toolchain.toml`, `Cargo.toml`, `Cargo.lock`
      * Live `rustc -Vv`, `cargo -Vv`, and `cargo metadata --format-version 1 --locked --offline --all-features`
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

SCHEMA = "fss.dep_class_f0_report.v1"
BUNDLE_SCHEMA = "fss.dep_class_f0_bundle.v1"
EVENT_SCHEMA = "fss.dep_class_f0_event.v1"
RECEIPT_SCHEMA = "fss.dep_class_f0_toolchain_receipt.v1"
CENSUS_SCHEMA = "fss.dep_class_f0_census.v1"
VERIFIER_GENERATION = "fss-dep-class-f0-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-CLASS-F0",
    "className": "rust-language-and-stdlib",
    "admissionRule": "constitutional",
    "beadId": "fss-x4a.30.88.16",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeToolchainPin": "architecture/local_qualification.toml",
    "authoritativeUnstableRegistry": "architecture/unstable_features.toml",
    "authoritativeTopology": "architecture/crate_topology.json",
    "sourceDocument": "DEPENDENCY_CONSTITUTION.md",
}

EXPECTED_MD_ROW = "Machine row: `DEP-CLASS-F0` · name `rust-language-and-stdlib` · admission `constitutional`"
NIGHTLY_CHANNEL_RE = re.compile(r"^nightly-(\d{4}-\d{2}-\d{2})$")
FORBID_UNSAFE_RE = re.compile(r"#\s*!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
FEATURE_ATTR_RE = re.compile(r"#\s*!\s*\[\s*feature\s*\(([^)]*)\)\s*\]")
CFG_ATTR_FEATURE_RE = re.compile(
    r"#\s*!\s*\[\s*cfg_attr\s*\([^,]+,\s*feature\s*\(([^)]*)\)\s*\)\s*\]"
)
DASH_Z_FLAG_RE = re.compile(r'(?:^|[\s"\'=,])-Z(?:$|[\s"\'=,]|=?[A-Za-z0-9_-]+)')
FORBIDDEN_TARGET_KINDS = frozenset({"custom-build", "proc-macro", "dylib", "cdylib", "staticlib"})
TOOLCHAIN_ALLOWED_KEYS = frozenset({"channel", "profile", "components", "targets"})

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
    expected: str | None = None,
    actual: str | None = None,
) -> None:
    entry: dict[str, Any] = {
        "code": code,
        "where": redact_text(where),
        "detail": redact_text(detail),
        "remediation": redact_text(remediation),
    }
    if expected is not None:
        entry["expected"] = redact_text(expected)
    if actual is not None:
        entry["actual"] = redact_text(actual)
    findings.append(entry)


def strip_rust_comments(text: str) -> str:
    """String-aware Rust comment stripper (preserves // and /* inside strings)."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "r" and i + 1 < n and text[i + 1] in ('"', "#"):
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                out.append(text[i : j + 1])
                i = j + 1
                closing = '"' + ("#" * hashes)
                end_idx = text.find(closing, i)
                if end_idx == -1:
                    out.append(text[i:])
                    break
                out.append(text[i : end_idx + len(closing)])
                i = end_idx + len(closing)
                continue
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


def mask_string_literals(text: str) -> str:
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)


def parse_rustc_vv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if lines:
        parsed["banner"] = lines[0]
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def verify_constitution_and_mirrors(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    paths = {
        "rootConstitutionMd": repo_root / "DEPENDENCY_CONSTITUTION.md",
        "docsConstitutionMd": repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md",
        "dependencyConstitutionJson": repo_root / "architecture" / "dependency_constitution.json",
        "dependencyAllowlistToml": repo_root / "architecture" / "dependency_allowlist.toml",
        "localQualificationToml": repo_root / "architecture" / "local_qualification.toml",
        "releaseQualificationJson": repo_root / "architecture" / "release_qualification.json",
        "unstableFeaturesToml": repo_root / "architecture" / "unstable_features.toml",
        "crateTopologyJson": repo_root / "architecture" / "crate_topology.json",
    }
    summary: dict[str, Any] = {"digests": {}, "classRow": None}
    for label, p in paths.items():
        if not p.is_file():
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-MISSING-NORMATIVE-001",
                str(p.relative_to(repo_root)),
                f"Required normative artifact missing: {p.name}",
                f"Restore {p.relative_to(repo_root)}.",
                expected="present",
                actual="missing",
            )
            return summary
        summary["digests"][label] = sha256_file(p)

    root_bytes = paths["rootConstitutionMd"].read_bytes()
    docs_bytes = paths["docsConstitutionMd"].read_bytes()
    if root_bytes != docs_bytes:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-MIRROR-DRIFT-001",
            "DEPENDENCY_CONSTITUTION.md",
            "Root and docs/DEPENDENCY_CONSTITUTION.md mirrors diverge.",
            "Synchronize root and docs/DEPENDENCY_CONSTITUTION.md byte-for-byte.",
            expected="byte_identical",
            actual="diverged",
        )

    root_text = root_bytes.decode("utf-8", errors="replace")
    if EXPECTED_MD_ROW not in root_text:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-MD-ROW-MISSING-001",
            "DEPENDENCY_CONSTITUTION.md",
            f"Missing exact Class F0 machine row binding: {EXPECTED_MD_ROW}",
            "Restore exact `Machine row: `DEP-CLASS-F0` · name `rust-language-and-stdlib` · admission `constitutional`` line.",
            expected=EXPECTED_MD_ROW,
            actual="missing",
        )

    try:
        const_doc = json.loads(paths["dependencyConstitutionJson"].read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-CONSTITUTION-PARSE-001",
            "architecture/dependency_constitution.json",
            f"Malformed JSON: {exc}",
            "Repair architecture/dependency_constitution.json.",
        )
        return summary

    classes = const_doc.get("classes", [])
    f0_rows = [c for c in classes if isinstance(c, dict) and c.get("id") == "DEP-CLASS-F0"]
    if len(f0_rows) != 1:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-ROW-COUNT-001",
            "architecture/dependency_constitution.json#classes",
            f"Expected exactly 1 DEP-CLASS-F0 row, found {len(f0_rows)}.",
            "Ensure DEP-CLASS-F0 appears exactly once without renumbering or duplication.",
            expected="1",
            actual=str(len(f0_rows)),
        )
    else:
        row = f0_rows[0]
        summary["classRow"] = row
        if row.get("name") != "rust-language-and-stdlib" or row.get("admission") != "constitutional":
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-ROW-DRIFT-001",
                "architecture/dependency_constitution.json#DEP-CLASS-F0",
                f"DEP-CLASS-F0 row drifted: {row!r}",
                "Restore name='rust-language-and-stdlib' and admission='constitutional'.",
                expected="rust-language-and-stdlib/constitutional",
                actual=f"{row.get('name')}/{row.get('admission')}",
            )

    prod = const_doc.get("production", {})
    for key, expected in (
        ("language", "rust-2024"),
        ("toolchain", "latest-accepted-pinned-nightly"),
        ("unsafe", "forbidden-in-all-fss-crates"),
        ("closedUniverse", True),
        ("lockedOfflineReleaseResolution", True),
        ("cCppFfi", False),
        ("dynamicLoading", False),
    ):
        if prod.get(key) != expected:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-PRODUCTION-POLICY-001",
                f"architecture/dependency_constitution.json#production.{key}",
                f"production.{key} expected {expected!r}, got {prod.get(key)!r}",
                f"Restore production.{key} = {expected!r}.",
                expected=repr(expected),
                actual=repr(prod.get(key)),
            )

    try:
        allow_doc = tomllib.loads(paths["dependencyAllowlistToml"].read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-ALLOWLIST-PARSE-001",
            "architecture/dependency_allowlist.toml",
            f"Malformed TOML: {exc}",
            "Repair architecture/dependency_allowlist.toml.",
        )
        return summary

    pol = allow_doc.get("policy", {})
    for key, expected in (
        ("closed_universe", True),
        ("fss_crates_must_forbid_unsafe", True),
        ("fss_unsafe_exceptions_allowed", False),
        ("c_or_cpp_ffi_allowed", False),
        ("dynamic_loading_allowed", False),
        ("release_resolution_must_be_locked_and_offline", True),
    ):
        if pol.get(key) != expected:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-ALLOWLIST-DRIFT-001",
                f"architecture/dependency_allowlist.toml#policy.{key}",
                f"policy.{key} expected {expected!r}, got {pol.get(key)!r}",
                f"Restore policy.{key} = {expected!r} in architecture/dependency_allowlist.toml.",
                expected=repr(expected),
                actual=repr(pol.get(key)),
            )

    return summary


def verify_toolchain_and_cargo_policy(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    rustc_vv_override: str | None = None,
    cargo_vv_override: str | None = None,
) -> dict[str, Any]:
    lq_path = repo_root / "architecture" / "local_qualification.toml"
    rq_path = repo_root / "architecture" / "release_qualification.json"
    tc_path = repo_root / "rust-toolchain.toml"
    legacy_tc = repo_root / "rust-toolchain"
    cargo_toml_path = repo_root / "Cargo.toml"

    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "pinnedChannel": None,
        "rustc": {},
        "cargo": {},
        "hostTriple": None,
        "platformScope": None,
        "components": [],
        "workspaceLints": {},
        "workspaceMetadataFss": {},
        "nestedToolchainOverrides": [],
    }

    if legacy_tc.exists():
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-LEGACY-TOOLCHAIN-001",
            "rust-toolchain",
            "Legacy rust-toolchain file exists alongside rust-toolchain.toml.",
            "Remove legacy rust-toolchain so rust-toolchain.toml is the sole pin file.",
            expected="absent",
            actual="present",
        )

    try:
        lq = tomllib.loads(lq_path.read_text(encoding="utf-8"))
        rq = json.loads(rq_path.read_text(encoding="utf-8"))
        tc = tomllib.loads(tc_path.read_text(encoding="utf-8"))
        root_cargo = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-TOOLCHAIN-PARSE-001",
            "rust-toolchain.toml",
            f"Failed to parse toolchain/qualification/Cargo manifests: {exc}",
            "Repair rust-toolchain.toml, architecture/local_qualification.toml, release_qualification.json, or Cargo.toml.",
        )
        return receipt

    lq_tc = lq.get("toolchain", {})
    exp_channel = str(lq_tc.get("channel", ""))
    exp_release = str(lq_tc.get("rustc_release", ""))
    exp_commit = str(lq_tc.get("rustc_commit_hash", ""))
    exp_date = str(lq_tc.get("rustc_commit_date", ""))
    exp_components = list(lq_tc.get("components", []))
    host_triples = dict(lq_tc.get("host_triples", {}))

    receipt["pinnedChannel"] = exp_channel
    receipt["components"] = exp_components

    if not NIGHTLY_CHANNEL_RE.match(exp_channel):
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-CHANNEL-NOT-PINNED-NIGHTLY-001",
            "architecture/local_qualification.toml#toolchain.channel",
            f"Accepted toolchain channel '{exp_channel}' is not a date-pinned nightly (nightly-YYYY-MM-DD).",
            "Pin channel to an exact accepted nightly-YYYY-MM-DD date.",
            expected="nightly-YYYY-MM-DD",
            actual=exp_channel,
        )

    tc_tbl = tc.get("toolchain", {})
    unknown_tc_keys = set(tc_tbl.keys()) - TOOLCHAIN_ALLOWED_KEYS
    if unknown_tc_keys:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-TOOLCHAIN-UNKNOWN-KEY-001",
            "rust-toolchain.toml",
            f"Unknown keys in rust-toolchain.toml: {sorted(unknown_tc_keys)}",
            "Use only channel, profile, components, targets in rust-toolchain.toml.",
            expected=str(sorted(TOOLCHAIN_ALLOWED_KEYS)),
            actual=str(sorted(unknown_tc_keys)),
        )
    if tc_tbl.get("channel") != exp_channel:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-TOOLCHAIN-CHANNEL-MISMATCH-001",
            "rust-toolchain.toml#toolchain.channel",
            f"rust-toolchain.toml channel '{tc_tbl.get('channel')}' != local_qualification.toml '{exp_channel}'.",
            "Synchronize rust-toolchain.toml channel with architecture/local_qualification.toml.",
            expected=exp_channel,
            actual=str(tc_tbl.get("channel")),
        )
    if tc_tbl.get("profile") != "minimal":
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-TOOLCHAIN-PROFILE-001",
            "rust-toolchain.toml#toolchain.profile",
            f"rust-toolchain.toml profile must be 'minimal' (no implicit components), got {tc_tbl.get('profile')!r}.",
            "Set profile = \"minimal\" in rust-toolchain.toml.",
            expected="minimal",
            actual=str(tc_tbl.get("profile")),
        )
    if list(tc_tbl.get("components", [])) != exp_components:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-TOOLCHAIN-COMPONENTS-001",
            "rust-toolchain.toml#toolchain.components",
            f"rust-toolchain.toml components {tc_tbl.get('components')} != local_qualification.toml {exp_components}.",
            "Align rust-toolchain.toml components with architecture/local_qualification.toml.",
            expected=str(exp_components),
            actual=str(tc_tbl.get("components")),
        )

    # Check nested rust-toolchain(.toml) files anywhere in the repo (pruning target/.git/.claude in-place)
    prune_dirs = {"target", ".git", ".claude", "node_modules", ".beads"}
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in prune_dirs)
        for nested_name in ("rust-toolchain.toml", "rust-toolchain"):
            if nested_name not in filenames:
                continue
            p = Path(dirpath) / nested_name
            if p == tc_path or p == legacy_tc:
                continue
            rel = p.relative_to(repo_root).as_posix()
            nested_info = {"path": rel, "matchesPinnedChannel": False}
            try:
                ntc = tomllib.loads(p.read_text(encoding="utf-8")).get("toolchain", {})
                if ntc.get("channel") == exp_channel and ntc.get("profile") == "minimal":
                    nested_info["matchesPinnedChannel"] = True
            except Exception:
                pass
            receipt["nestedToolchainOverrides"].append(nested_info)
            if rel.startswith("crates/") or not nested_info["matchesPinnedChannel"]:
                _add_finding(
                    findings,
                    "ERR-DEP-CLASS-F0-NESTED-TOOLCHAIN-OVERRIDE-001",
                    rel,
                    f"Nested toolchain override '{rel}' is forbidden in crates/ or diverges from pinned channel '{exp_channel}'.",
                    f"Remove '{rel}' or align non-production experiment pin with '{exp_channel}'.",
                    expected=f"no_crates_override_and_channel_{exp_channel}",
                    actual=rel,
                )

    native_scopes = {
        str(lane.get("scope"))
        for lane in rq.get("lanes", [])
        if isinstance(lane, dict) and lane.get("kind") == "native_release"
    }
    for triple, scope in sorted(host_triples.items()):
        if scope not in native_scopes:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-HOST-SCOPE-UNREGISTERED-001",
                f"architecture/local_qualification.toml#toolchain.host_triples.{triple}",
                f"Host triple '{triple}' maps to scope '{scope}', absent from release_qualification.json native_release lanes {sorted(native_scopes)}.",
                "Register the matching native_release lane or fix toolchain.host_triples.",
                expected=str(sorted(native_scopes)),
                actual=scope,
            )

    rustc_text = rustc_vv_override
    if rustc_text is None:
        try:
            proc = subprocess.run(
                ["rustc", "-Vv"], cwd=str(repo_root), capture_output=True, text=True, check=False, timeout=120
            )
        except subprocess.TimeoutExpired:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-RUSTC-EXEC-001",
                "rustc -Vv",
                "rustc -Vv timed out after 120s.",
                "Ensure pinned Rust nightly toolchain responds cleanly.",
            )
            rustc_text = ""
        else:
            if proc.returncode != 0:
                _add_finding(
                    findings,
                    "ERR-DEP-CLASS-F0-RUSTC-EXEC-001",
                    "rustc -Vv",
                    f"rustc -Vv exited {proc.returncode}: {proc.stderr.strip()[:200]}",
                    "Ensure pinned Rust nightly toolchain is installed and active.",
                )
                rustc_text = ""
            else:
                rustc_text = proc.stdout

    cargo_text = cargo_vv_override
    if cargo_text is None:
        try:
            proc = subprocess.run(
                ["cargo", "-Vv"], cwd=str(repo_root), capture_output=True, text=True, check=False, timeout=120
            )
        except subprocess.TimeoutExpired:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-CARGO-EXEC-001",
                "cargo -Vv",
                "cargo -Vv timed out after 120s.",
                "Ensure pinned Cargo binary responds cleanly.",
            )
            cargo_text = ""
        else:
            if proc.returncode != 0:
                _add_finding(
                    findings,
                    "ERR-DEP-CLASS-F0-CARGO-EXEC-001",
                    "cargo -Vv",
                    f"cargo -Vv exited {proc.returncode}: {proc.stderr.strip()[:200]}",
                    "Ensure pinned Cargo binary is installed and active.",
                )
                cargo_text = ""
            else:
                cargo_text = proc.stdout

    rustc_info = parse_rustc_vv(rustc_text)
    cargo_info = parse_rustc_vv(cargo_text)
    receipt["rustc"] = rustc_info
    receipt["cargo"] = cargo_info

    for field_name, expected_val, code in (
        ("release", exp_release, "ERR-DEP-CLASS-F0-RUSTC-RELEASE-MISMATCH-001"),
        ("commit-hash", exp_commit, "ERR-DEP-CLASS-F0-RUSTC-COMMIT-MISMATCH-001"),
        ("commit-date", exp_date, "ERR-DEP-CLASS-F0-RUSTC-DATE-MISMATCH-001"),
    ):
        actual_val = rustc_info.get(field_name, "")
        if actual_val != expected_val:
            _add_finding(
                findings,
                code,
                f"rustc -Vv#{field_name}",
                f"Active rustc {field_name} '{actual_val}' != pinned '{expected_val}'.",
                f"Activate pinned toolchain '{exp_channel}' matching architecture/local_qualification.toml.",
                expected=expected_val,
                actual=actual_val or "<missing>",
            )

    host_triple = rustc_info.get("host", "")
    receipt["hostTriple"] = host_triple
    if host_triple not in host_triples:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-HOST-TRIPLE-UNREGISTERED-001",
            "rustc -Vv#host",
            f"Active host triple '{host_triple}' is not in local_qualification.toml [toolchain.host_triples].",
            "Run on a qualified host triple or register the native platform lane.",
            expected=str(sorted(host_triples.keys())),
            actual=host_triple or "<missing>",
        )
    else:
        receipt["platformScope"] = host_triples[host_triple]

    ws = root_cargo.get("workspace", {})
    ws_pkg = ws.get("package", {})
    ws_lints_rust = ws.get("lints", {}).get("rust", {})
    ws_lints_clippy = ws.get("lints", {}).get("clippy", {})
    ws_meta_fss = ws.get("metadata", {}).get("fss", {})
    receipt["workspaceLints"] = {"rust": ws_lints_rust, "clippy": ws_lints_clippy}
    receipt["workspaceMetadataFss"] = ws_meta_fss

    if ws.get("resolver") != "3":
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-WORKSPACE-RESOLVER-001",
            "Cargo.toml#workspace.resolver",
            f"Workspace resolver must be '3' (Rust 2024), got {ws.get('resolver')!r}.",
            "Set resolver = \"3\" in root Cargo.toml.",
            expected="3",
            actual=str(ws.get("resolver")),
        )
    if ws_pkg.get("edition") != "2024":
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-WORKSPACE-EDITION-001",
            "Cargo.toml#workspace.package.edition",
            f"Workspace edition must be '2024', got {ws_pkg.get('edition')!r}.",
            "Set edition = \"2024\" in Cargo.toml [workspace.package].",
            expected="2024",
            actual=str(ws_pkg.get("edition")),
        )
    if ws_lints_rust.get("unsafe_code") != "forbid":
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-WORKSPACE-UNSAFE-LINT-001",
            "Cargo.toml#workspace.lints.rust.unsafe_code",
            "Workspace rust lint unsafe_code must be 'forbid'.",
            "Set unsafe_code = \"forbid\" in [workspace.lints.rust].",
            expected="forbid",
            actual=str(ws_lints_rust.get("unsafe_code")),
        )
    for clippy_key in ("unwrap_used", "expect_used", "panic"):
        if ws_lints_clippy.get(clippy_key) != "deny":
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-WORKSPACE-CLIPPY-LINT-001",
                f"Cargo.toml#workspace.lints.clippy.{clippy_key}",
                f"Workspace clippy lint {clippy_key} must be 'deny', got {ws_lints_clippy.get(clippy_key)!r}.",
                f"Set {clippy_key} = \"deny\" in [workspace.lints.clippy].",
                expected="deny",
                actual=str(ws_lints_clippy.get(clippy_key)),
            )
    if ws_meta_fss.get("production_language") != "rust":
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-WORKSPACE-META-LANG-001",
            "Cargo.toml#workspace.metadata.fss.production_language",
            f"workspace.metadata.fss.production_language expected 'rust', got {ws_meta_fss.get('production_language')!r}.",
            "Set production_language = \"rust\" in [workspace.metadata.fss].",
            expected="rust",
            actual=str(ws_meta_fss.get("production_language")),
        )

    return receipt


def verify_unstable_features_and_cargo_config(repo_root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    uf_path = repo_root / "architecture" / "unstable_features.toml"
    summary: dict[str, Any] = {
        "registeredFeatures": {},
        "observedFeatures": {},
        "productionUnstableFeatureCount": 0,
        "cargoConfigZFlagsFound": 0,
    }

    try:
        uf_doc = tomllib.loads(uf_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-UNSTABLE-REGISTRY-PARSE-001",
            "architecture/unstable_features.toml",
            f"Malformed TOML: {exc}",
            "Repair architecture/unstable_features.toml.",
        )
        return summary

    registered: dict[str, set[str]] = {}
    for row in uf_doc.get("rows", []):
        if not isinstance(row, dict):
            continue
        feat = str(row.get("feature", "")).strip()
        files = [str(f).strip() for f in row.get("files", [])]
        if not feat or not files or not str(row.get("justification", "")).strip():
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-UNSTABLE-ROW-INVALID-001",
                "architecture/unstable_features.toml",
                f"Invalid unstable_features row: {row!r}",
                "Every unstable_features.toml row requires feature, non-empty files, and justification.",
            )
            continue
        registered.setdefault(feat, set()).update(files)

    summary["registeredFeatures"] = {k: sorted(v) for k, v in sorted(registered.items())}

    observed: dict[str, set[str]] = {}
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for rs in sorted(crates_dir.rglob("*.rs")):
            if any(part in {"target", ".git", ".claude"} for part in rs.parts):
                continue
            rel = rs.relative_to(repo_root).as_posix()
            raw = rs.read_text(encoding="utf-8", errors="replace")
            cleaned = mask_string_literals(strip_rust_comments(raw))
            found_feats: set[str] = set()
            for rx in (FEATURE_ATTR_RE, CFG_ATTR_FEATURE_RE):
                for m in rx.finditer(cleaned):
                    for tok in m.group(1).split(","):
                        name = tok.strip()
                        if name:
                            found_feats.add(name)
            for feat in sorted(found_feats):
                observed.setdefault(feat, set()).add(rel)
                if "/src/" in rel:
                    summary["productionUnstableFeatureCount"] += 1
                if rel not in registered.get(feat, set()):
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-UNRECORDED-UNSTABLE-FEATURE-001",
                        rel,
                        f"File enables unstable Rust feature '{feat}' absent from architecture/unstable_features.toml.",
                        f"Remove #![feature({feat})] from {rel} or register it with justification in architecture/unstable_features.toml.",
                        expected="registered_in_unstable_features_toml",
                        actual=feat,
                    )

    summary["observedFeatures"] = {k: sorted(v) for k, v in sorted(observed.items())}

    for feat, reg_files in sorted(registered.items()):
        for rel in sorted(reg_files):
            if rel not in observed.get(feat, set()):
                _add_finding(
                    findings,
                    "ERR-DEP-CLASS-F0-STALE-UNSTABLE-REGISTRY-001",
                    f"architecture/unstable_features.toml#{feat}:{rel}",
                    f"Registered file '{rel}' does not enable #![feature({feat})].",
                    "Prune stale file entries from architecture/unstable_features.toml.",
                    expected="feature_enabled_in_file",
                    actual="feature_absent",
                )

    cargo_dir = repo_root / ".cargo"
    if cargo_dir.is_dir():
        for cfg_name in ("config.toml", "config"):
            cfg_path = cargo_dir / cfg_name
            if not cfg_path.is_file():
                continue
            rel = cfg_path.relative_to(repo_root).as_posix()
            raw = cfg_path.read_text(encoding="utf-8", errors="replace")
            if DASH_Z_FLAG_RE.search(raw):
                summary["cargoConfigZFlagsFound"] += 1
                _add_finding(
                    findings,
                    "ERR-DEP-CLASS-F0-CARGO-CONFIG-UNSTABLE-FLAG-001",
                    rel,
                    f"{rel} contains an unrecorded -Z unstable flag.",
                    f"Remove -Z flag from {rel}.",
                    expected="no_unrecorded_dash_Z",
                    actual="dash_Z_present",
                )
            try:
                cfg_doc = tomllib.loads(raw)
                if "unstable" in cfg_doc:
                    summary["cargoConfigZFlagsFound"] += 1
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-CARGO-CONFIG-UNSTABLE-TABLE-001",
                        f"{rel}#unstable",
                        f"{rel} declares an unrecorded [unstable] Cargo table.",
                        f"Remove [unstable] table from {rel}.",
                        expected="no_unstable_table",
                        actual="unstable_table_present",
                    )
            except Exception:
                pass

    return summary


def run_negative_controls(findings: list[dict[str, Any]]) -> dict[str, Any]:
    controls = [
        ("direct_feature_attr", "#![feature(portable_simd)]", lambda s: bool(FEATURE_ATTR_RE.search(s))),
        ("cfg_attr_feature", "#![cfg_attr(all(), feature(specialization))]", lambda s: bool(CFG_ATTR_FEATURE_RE.search(s))),
        ("dash_z_flag", 'rustflags = ["-Z", "unstable-options"]', lambda s: bool(DASH_Z_FLAG_RE.search(s))),
        ("stable_channel_rejected", "1.90.0", lambda s: not bool(NIGHTLY_CHANNEL_RE.match(s))),
        ("moving_nightly_rejected", "nightly", lambda s: not bool(NIGHTLY_CHANNEL_RE.match(s))),
        ("pinned_nightly_accepted", "nightly-2026-08-31", lambda s: bool(NIGHTLY_CHANNEL_RE.match(s))),
        ("forbid_unsafe_detected", "#![forbid(unsafe_code)]", lambda s: bool(FORBID_UNSAFE_RE.search(s))),
        ("missing_forbid_unsafe", "pub fn pure() {}", lambda s: not bool(FORBID_UNSAFE_RE.search(s))),
        ("custom_build_forbidden", "custom-build", lambda s: s in FORBIDDEN_TARGET_KINDS),
        ("proc_macro_forbidden", "proc-macro", lambda s: s in FORBIDDEN_TARGET_KINDS),
        ("cdylib_forbidden", "cdylib", lambda s: s in FORBIDDEN_TARGET_KINDS),
        ("staticlib_forbidden", "staticlib", lambda s: s in FORBIDDEN_TARGET_KINDS),
    ]
    fired = 0
    for name, sample, pred in controls:
        if pred(sample):
            fired += 1
        else:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-NEGATIVE-CONTROL-001",
                f"<negative-control:{name}>",
                f"Negative control '{name}' failed on sample {sample!r}.",
                "Repair DEP-CLASS-F0 predicate coverage.",
                expected="control_passed",
                actual="control_failed",
            )
    return {"fired": fired, "total": len(controls)}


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
                "ERR-DEP-CLASS-F0-METADATA-READ-001",
                str(metadata_json_path),
                f"Failed to parse injected cargo metadata: {exc}",
                "Supply valid `cargo metadata --format-version 1` JSON.",
            )
            return None
    if skip_cargo_metadata:
        return None
    try:
        proc = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-METADATA-EXEC-001",
            "cargo metadata --format-version 1 --locked --offline --all-features",
            "cargo metadata timed out after 120s.",
            "Ensure Cargo.lock and local cargo cache are synchronized offline.",
        )
        return None
    if proc.returncode != 0:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-METADATA-EXEC-001",
            "cargo metadata --format-version 1 --locked --offline --all-features",
            f"cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()[:240]}",
            "Ensure Cargo.lock and local cargo cache are synchronized offline.",
        )
        return None
    return json.loads(proc.stdout)


def verify_workspace_f0_census(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata_json_path: Path | None,
    skip_cargo_metadata: bool,
) -> dict[str, Any]:
    lock_path = repo_root / "Cargo.lock"
    root_cargo_path = repo_root / "Cargo.toml"
    topo_path = repo_root / "architecture" / "crate_topology.json"
    allow_path = repo_root / "architecture" / "dependency_allowlist.toml"

    census: dict[str, Any] = {
        "schema": CENSUS_SCHEMA,
        "cargoLockDigest": None,
        "cargoMetadataDigest": None,
        "metadataMode": "skipped" if skip_cargo_metadata else ("injected" if metadata_json_path else "live_locked_offline"),
        "workspaceMembers": [],
        "workspaceMemberCount": 0,
        "topologyRegisteredCrateCount": 0,
        "targetRootsChecked": 0,
        "nonMemberClassBreakdown": {"DEP-CLASS-F1": 0, "DEP-CLASS-F2": 0, "DEP-CLASS-F3": 0, "pending_fss_ndxis": 0, "unclassified": 0},
        "pendingOwnerDecisions": {},
        "negativeControls": {},
    }

    if not lock_path.is_file():
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-MISSING-LOCK-001",
            "Cargo.lock",
            "Cargo.lock missing.",
            "Restore locked Cargo.lock.",
        )
        return census
    census["cargoLockDigest"] = sha256_file(lock_path)

    root_cargo = tomllib.loads(root_cargo_path.read_text(encoding="utf-8"))
    allow_doc = tomllib.loads(allow_path.read_text(encoding="utf-8"))
    topo_doc = json.loads(topo_path.read_text(encoding="utf-8"))

    for dec_id, dec_val in sorted(allow_doc.get("pending_owner_decisions", {}).items()):
        census["pendingOwnerDecisions"][dec_id] = {
            "registryRow": dec_val.get("registry_row"),
            "crates": list(dec_val.get("crates", [])),
            "status": "pending_owner_decision",
        }

    declared_members = sorted(str(m) for m in root_cargo.get("workspace", {}).get("members", []))
    declared_crate_names = sorted(Path(m).name for m in declared_members)
    topo_crate_map: dict[str, dict[str, Any]] = {}
    for layer in topo_doc.get("layers", []):
        if not isinstance(layer, dict):
            continue
        for c in layer.get("crates", []):
            if isinstance(c, dict) and "name" in c:
                cname_t = str(c["name"])
                topo_crate_map[cname_t] = c
                if c.get("unsafe") != "forbid":
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-TOPOLOGY-UNSAFE-POLICY-001",
                        f"architecture/crate_topology.json#{cname_t}",
                        f"Topology crate '{cname_t}' has unsafe={c.get('unsafe')!r}, expected 'forbid'.",
                        "Set unsafe = \"forbid\" on every crate in architecture/crate_topology.json.",
                        expected="forbid",
                        actual=str(c.get("unsafe")),
                    )
    census["workspaceMembers"] = declared_crate_names
    census["workspaceMemberCount"] = len(declared_crate_names)
    census["topologyRegisteredCrateCount"] = len(topo_crate_map)

    unregistered_ws = sorted(set(declared_crate_names) - set(topo_crate_map.keys()))
    if unregistered_ws:
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-TOPOLOGY-MEMBER-DRIFT-001",
            "architecture/crate_topology.json",
            f"Workspace members missing from crate_topology.json layers: {unregistered_ws}.",
            "Register every workspace member in architecture/crate_topology.json with unsafe=\"forbid\".",
            expected="all_workspace_members_registered",
            actual=str(unregistered_ws),
        )

    for m_rel in declared_members:
        crate_dir = repo_root / m_rel
        cname = crate_dir.name
        c_toml_path = crate_dir / "Cargo.toml"
        if not c_toml_path.is_file():
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-MEMBER-MANIFEST-MISSING-001",
                f"{m_rel}/Cargo.toml",
                f"Declared workspace member '{m_rel}' has no Cargo.toml.",
                f"Restore {m_rel}/Cargo.toml.",
            )
            continue
        c_toml = tomllib.loads(c_toml_path.read_text(encoding="utf-8"))
        pkg = c_toml.get("package", {})
        ed = pkg.get("edition")
        ed_ok = ed == "2024" or (isinstance(ed, dict) and ed.get("workspace") is True)
        if not ed_ok:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-MEMBER-EDITION-001",
                f"{m_rel}/Cargo.toml",
                f"Workspace crate '{cname}' edition is {ed!r}, expected '2024' or workspace = true.",
                f"Set edition.workspace = true or edition = \"2024\" in {m_rel}/Cargo.toml.",
                expected="2024",
                actual=repr(ed),
            )
        if pkg.get("links"):
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-MEMBER-NATIVE-LINKS-001",
                f"{m_rel}/Cargo.toml",
                f"Workspace crate '{cname}' declares native links={pkg.get('links')!r}.",
                "Remove native links from FSS workspace crate.",
                expected="none",
                actual=str(pkg.get("links")),
            )
        if (crate_dir / "build.rs").is_file() or pkg.get("build") not in (None, False):
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-MEMBER-BUILD-SCRIPT-001",
                f"{m_rel}/build.rs",
                f"Workspace crate '{cname}' contains or declares a custom build script.",
                "Remove build.rs from FSS workspace crate.",
                expected="no_workspace_build_script",
                actual="build_script_present",
            )
        lib_tbl = c_toml.get("lib", {})
        if lib_tbl.get("proc-macro") is True:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-MEMBER-PROC-MACRO-001",
                f"{m_rel}/Cargo.toml",
                f"Workspace crate '{cname}' declares proc-macro = true.",
                "Remove proc-macro target from FSS workspace crate.",
            )
        for ct in lib_tbl.get("crate-type", []):
            if ct in FORBIDDEN_TARGET_KINDS:
                _add_finding(
                    findings,
                    "ERR-DEP-CLASS-F0-MEMBER-CRATE-TYPE-001",
                    f"{m_rel}/Cargo.toml",
                    f"Workspace crate '{cname}' declares forbidden crate-type '{ct}'.",
                    "Use pure Rust rlib/lib targets only.",
                    expected="pure_rust_lib",
                    actual=str(ct),
                )

        target_roots: list[Path] = []
        for fixed in ("src/lib.rs", "src/main.rs"):
            fp = crate_dir / fixed
            if fp.is_file():
                target_roots.append(fp)
        for sub in ("src/bin", "tests", "examples", "benches"):
            sd = crate_dir / sub
            if sd.is_dir():
                for child in sorted(sd.iterdir()):
                    if child.is_file() and child.suffix == ".rs":
                        target_roots.append(child)
                    elif child.is_dir() and (child / "main.rs").is_file():
                        target_roots.append(child / "main.rs")

        for tr in target_roots:
            census["targetRootsChecked"] += 1
            raw = tr.read_text(encoding="utf-8", errors="replace")
            cleaned = strip_rust_comments(raw)
            if not FORBID_UNSAFE_RE.search(cleaned):
                _add_finding(
                    findings,
                    "ERR-DEP-CLASS-F0-MISSING-FORBID-UNSAFE-001",
                    tr.relative_to(repo_root).as_posix(),
                    f"Target root {tr.relative_to(repo_root).as_posix()} is missing unconditional #![forbid(unsafe_code)].",
                    "Add #![forbid(unsafe_code)] at the top of the target root.",
                    expected="#![forbid(unsafe_code)]",
                    actual="missing",
                )

    meta = _load_cargo_metadata(
        repo_root, findings, metadata_json_path=metadata_json_path, skip_cargo_metadata=skip_cargo_metadata
    )
    if meta is not None:
        ws_ids = set(meta.get("workspace_members", []))
        pkgs = meta.get("packages", [])
        in_house_fams = set(allow_doc.get("in_house", {}).get("allowed_families", []))
        asupersync_closure = set(allow_doc.get("asupersync_closure", {}).get("crates", []))
        fundamental_allowed = set(allow_doc.get("fundamental", {}).get("allowed_subject_to_audit", []))
        forbidden_crates = set(allow_doc.get("forbidden", {}).get("crates", []))
        pending_crates: set[str] = set()
        for dec_val in allow_doc.get("pending_owner_decisions", {}).values():
            pending_crates.update(dec_val.get("crates", []))
        if "serde_json" in pending_crates:
            pending_crates.add("zmij")

        canonical_closure: list[dict[str, Any]] = []
        meta_ws_names: set[str] = set()

        for pkg in sorted(pkgs, key=lambda x: (str(x.get("name", "")), str(x.get("version", "")))):
            pid = str(pkg.get("id", ""))
            pname = str(pkg.get("name", ""))
            pver = str(pkg.get("version", ""))
            pedition = str(pkg.get("edition", ""))
            is_member = pid in ws_ids
            kinds = sorted({k for t in pkg.get("targets", []) for k in t.get("kind", [])})
            canonical_closure.append(
                {"name": pname, "version": pver, "edition": pedition, "member": is_member, "kinds": kinds}
            )
            if is_member:
                meta_ws_names.add(pname)
                if pedition != "2024":
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-METADATA-MEMBER-EDITION-001",
                        f"cargo-metadata#{pname}@{pver}",
                        f"Workspace member '{pname}' has edition '{pedition}', expected '2024'.",
                        f"Set edition = \"2024\" on workspace member '{pname}'.",
                        expected="2024",
                        actual=pedition,
                    )
                bad_kinds = sorted(set(kinds) & FORBIDDEN_TARGET_KINDS)
                if bad_kinds:
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-METADATA-MEMBER-TARGET-KIND-001",
                        f"cargo-metadata#{pname}@{pver}",
                        f"Workspace member '{pname}' exposes forbidden target kinds: {bad_kinds}",
                        "Remove custom-build/proc-macro/native-library targets from FSS workspace crate.",
                        expected="pure_rust_workspace_targets",
                        actual=",".join(bad_kinds),
                    )
                if pkg.get("links"):
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-METADATA-MEMBER-LINKS-001",
                        f"cargo-metadata#{pname}@{pver}",
                        f"Workspace member '{pname}' declares native links '{pkg.get('links')}'.",
                        "Remove native links from FSS workspace crate.",
                    )
            else:
                if pname in forbidden_crates:
                    census["nonMemberClassBreakdown"]["unclassified"] += 1
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-FORBIDDEN-CRATE-IN-CLOSURE-001",
                        f"cargo-metadata#{pname}@{pver}",
                        f"Forbidden crate '{pname}@{pver}' appears in resolved metadata closure.",
                        f"Remove '{pname}' from the dependency graph.",
                        expected="absent",
                        actual=pname,
                    )
                elif pname == "asupersync":
                    census["nonMemberClassBreakdown"]["DEP-CLASS-F1"] += 1
                elif pname in pending_crates:
                    census["nonMemberClassBreakdown"]["pending_fss_ndxis"] += 1
                elif pname in asupersync_closure or pname in fundamental_allowed:
                    census["nonMemberClassBreakdown"]["DEP-CLASS-F3"] += 1
                elif any(
                    (fam.endswith("*") and pname.startswith(fam[:-1])) or pname == fam
                    for fam in in_house_fams
                ):
                    census["nonMemberClassBreakdown"]["DEP-CLASS-F2"] += 1
                else:
                    census["nonMemberClassBreakdown"]["unclassified"] += 1
                    _add_finding(
                        findings,
                        "ERR-DEP-CLASS-F0-UNCLASSIFIED-CRATE-001",
                        f"cargo-metadata#{pname}@{pver}",
                        f"Package '{pname}@{pver}' is not classified under DEP-CLASS-F0..F3.",
                        f"Remove '{pname}' or classify and admit it through the dependency constitution.",
                        expected="classified_F0_to_F3",
                        actual=pname,
                    )

        if sorted(meta_ws_names) != declared_crate_names:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-IMPLICIT-WORKSPACE-MEMBER-001",
                "cargo-metadata#workspace_members",
                f"Resolved workspace members {sorted(meta_ws_names)} != declared {declared_crate_names}.",
                "Ensure every workspace member is explicitly declared in root Cargo.toml and crate_topology.json.",
                expected=str(declared_crate_names),
                actual=str(sorted(meta_ws_names)),
            )

        census["cargoMetadataDigest"] = sha256_bytes(canonical_json_bytes(canonical_closure))

    census["negativeControls"] = run_negative_controls(findings)
    return census


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    toolchain_receipt: dict[str, Any],
    f0_census: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    redacted_report = redact_obj(report)
    redacted_receipt = redact_obj(toolchain_receipt)
    redacted_census = redact_obj(f0_census)
    redacted_events = [redact_obj(e) for e in events]

    summary_lines = [
        "# DEP-CLASS-F0 (`rust-language-and-stdlib`) Verification Summary",
        "",
        f"- **Verdict:** `{redacted_report['verdict']}` (`{redacted_report['terminalState']}`)",
        f"- **Pinned Channel:** `{redacted_receipt.get('pinnedChannel')}`",
        f"- **Host Triple / Scope:** `{redacted_receipt.get('hostTriple')}` (`{redacted_receipt.get('platformScope')}`)",
        f"- **Workspace F0 Crates:** `{redacted_census.get('workspaceMemberCount')}` (`targetRootsChecked={redacted_census.get('targetRootsChecked')}`)",
        f"- **Findings:** `{len(redacted_report['findings'])}`",
        f"- **Negative Controls:** `{redacted_census.get('negativeControls', {}).get('fired', 0)}/{redacted_census.get('negativeControls', {}).get('total', 0)}`",
        f"- **Pending Owner Decisions Preserved:** `{sorted(redacted_census.get('pendingOwnerDecisions', {}).keys())}`",
        f"- **No-Claim Boundary:** {redacted_report['noClaimBoundary']}",
        "",
    ]

    artifacts: dict[str, bytes] = {
        "report.json": canonical_json_bytes(redacted_report),
        "toolchain_receipt.json": canonical_json_bytes(redacted_receipt),
        "f0_census.json": canonical_json_bytes(redacted_census),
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

    artifacts = manifest.get("artifacts", [])
    seen_names: set[str] = set()
    for item in artifacts:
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

    required = {"report.json", "toolchain_receipt.json", "f0_census.json", "events.jsonl", "summary.md"}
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

    def emit(phase: int, name: str, status: str, detail: str) -> None:
        events.append({
            "schema": EVENT_SCHEMA,
            "phase": phase,
            "step": name,
            "status": status,
            "detail": redact_text(detail),
            "generation": args.generation,
        })

    authority = (args.authority or "").strip()
    if not authority:
        emit(0, "authority_check", "refused", "empty authority")
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-UNAUTHORIZED-001",
            "authority",
            "Verification refused: non-empty explicit authority is required.",
            "Pass --authority <explicit-actor-or-lane-id>.",
            expected="non_empty_authority",
            actual="empty",
        )
        terminal_state = "unauthorized"
        verdict = "fail"
        const_summary: dict[str, Any] = {}
        tc_receipt: dict[str, Any] = {"schema": RECEIPT_SCHEMA}
        uf_summary: dict[str, Any] = {}
        f0_census: dict[str, Any] = {"schema": CENSUS_SCHEMA, "negativeControls": {"fired": 0, "total": 0}}
    elif args.expected_generation is not None and args.generation != args.expected_generation:
        emit(0, "generation_check", "refused", f"stale generation {args.generation} != {args.expected_generation}")
        _add_finding(
            findings,
            "ERR-DEP-CLASS-F0-STALE-GENERATION-001",
            "generation",
            f"Leased generation {args.generation} does not match expected {args.expected_generation}.",
            "Re-acquire current policy generation before verifying.",
            expected=str(args.expected_generation),
            actual=str(args.generation),
        )
        terminal_state = "stale_generation"
        verdict = "fail"
        const_summary = {}
        tc_receipt = {"schema": RECEIPT_SCHEMA}
        uf_summary = {}
        f0_census = {"schema": CENSUS_SCHEMA, "negativeControls": {"fired": 0, "total": 0}}
    else:
        cancelled = False
        const_summary = verify_constitution_and_mirrors(repo_root, findings)
        emit(1, "constitution_and_mirrors", "ok", "checked constitution JSON, allowlist, and MD mirrors")
        if args.cancel_after_phase == 1:
            cancelled = True

        tc_receipt = {"schema": RECEIPT_SCHEMA}
        if not cancelled:
            rustc_ov = Path(args.rustc_vv_file).read_text(encoding="utf-8") if args.rustc_vv_file else None
            cargo_ov = Path(args.cargo_vv_file).read_text(encoding="utf-8") if args.cargo_vv_file else None
            tc_receipt = verify_toolchain_and_cargo_policy(
                repo_root, findings, rustc_vv_override=rustc_ov, cargo_vv_override=cargo_ov
            )
            emit(2, "toolchain_and_cargo_policy", "ok", f"channel={tc_receipt.get('pinnedChannel')}")
            if args.cancel_after_phase == 2:
                cancelled = True

        uf_summary = {}
        if not cancelled:
            uf_summary = verify_unstable_features_and_cargo_config(repo_root, findings)
            emit(3, "unstable_features_and_cargo_config", "ok", f"registered={len(uf_summary.get('registeredFeatures', {}))}")
            if args.cancel_after_phase == 3:
                cancelled = True

        f0_census = {"schema": CENSUS_SCHEMA, "negativeControls": {"fired": 0, "total": 0}}
        if not cancelled:
            meta_path = Path(args.metadata_json).resolve() if args.metadata_json else None
            f0_census = verify_workspace_f0_census(
                repo_root,
                findings,
                metadata_json_path=meta_path,
                skip_cargo_metadata=args.skip_cargo_metadata,
            )
            emit(4, "workspace_f0_census", "ok", f"members={f0_census.get('workspaceMemberCount')}")

        if cancelled:
            _add_finding(
                findings,
                "ERR-DEP-CLASS-F0-CANCELLED-001",
                "cancellation",
                f"Verification cancelled cleanly after phase {args.cancel_after_phase} (request->drain->finalize).",
                "Re-run without cancellation injection to obtain a passing qualification receipt.",
            )
            terminal_state = "cancelled"
            verdict = "fail"
        elif findings:
            terminal_state = "policy_violation"
            verdict = "fail"
        else:
            terminal_state = "completed"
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
        "constitution": const_summary,
        "toolchainReceipt": tc_receipt,
        "unstableFeatures": uf_summary,
        "f0Census": f0_census,
        "findings": findings,
        "noClaimBoundary": (
            "Verifies DEP-CLASS-F0 (rust-language-and-stdlib) single-sourced nightly toolchain identity "
            "(local_qualification.toml + rust-toolchain.toml + rustc -Vv + cargo -Vv + native host scope), "
            "workspace Rust 2024 & #![forbid(unsafe_code)] target-root census across all 22 FSS crates, "
            "per-file unstable_features.toml bijection, and locked-offline closure classification while "
            "preserving pending owner decision fss-ndxis neutrally. Does not claim multi-platform DSR "
            "cross-compilation receipts for macOS/Windows hosts not executed on this machine."
        ),
    }

    if args.bundle_dir:
        publish_bundle(Path(args.bundle_dir), report, tc_receipt, f0_census, events)

    redacted = redact_obj(report)
    if args.surface == "cli":
        compact = {
            "schema": SCHEMA,
            "classId": "DEP-CLASS-F0",
            "verdict": redacted["verdict"],
            "terminalState": redacted["terminalState"],
            "errorCode": redacted["errorCode"],
            "findingCount": len(redacted["findings"]),
            "pinnedChannel": redacted["toolchainReceipt"].get("pinnedChannel"),
            "hostTriple": redacted["toolchainReceipt"].get("hostTriple"),
            "platformScope": redacted["toolchainReceipt"].get("platformScope"),
            "workspaceMemberCount": redacted["f0Census"].get("workspaceMemberCount"),
            "targetRootsChecked": redacted["f0Census"].get("targetRootsChecked"),
            "negativeControls": redacted["f0Census"].get("negativeControls"),
        }
        print(json.dumps(compact, sort_keys=True))
    else:
        print(json.dumps(redacted, indent=2, sort_keys=True))

    return 0 if verdict == "pass" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DEP-CLASS-F0 (rust-language-and-stdlib) verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify DEP-CLASS-F0 and optionally publish a root-last proof bundle")
    p_ver.add_argument("--authority", default="", help="Explicit authority token/actor")
    p_ver.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root path")
    p_ver.add_argument("--generation", type=int, default=1, help="Leased generation")
    p_ver.add_argument("--expected-generation", type=int, default=None, help="Expected generation for staleness check")
    p_ver.add_argument("--cancel-after-phase", type=int, default=None, help="Deterministic cancellation injection phase")
    p_ver.add_argument("--bundle-dir", default=None, help="Directory to publish root-last proof bundle")
    p_ver.add_argument("--metadata-json", default=None, help="Injected cargo metadata JSON for fixtures")
    p_ver.add_argument("--skip-cargo-metadata", action="store_true", help="Skip live cargo metadata invocation")
    p_ver.add_argument("--rustc-vv-file", default=None, help="Injected rustc -Vv stdout file for fixtures")
    p_ver.add_argument("--cargo-vv-file", default=None, help="Injected cargo -Vv stdout file for fixtures")
    p_ver.add_argument("--surface", choices=("json", "cli"), default="json")

    p_vb = sub.add_parser("verify-bundle", help="Verify a published DEP-CLASS-F0 proof bundle offline")
    p_vb.add_argument("bundle_dir", help="Bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "verify":
        return run_verify(args)
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
