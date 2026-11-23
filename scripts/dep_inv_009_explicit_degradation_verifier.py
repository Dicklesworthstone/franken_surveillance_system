#!/usr/bin/env python3
"""DEP-INV-009 (fss-x4a.30.88.14): Enforce constitutional invariant
'absence must degrade explicitly'.

Authoritative machine contract:
  - Stable ID: `DEP-INV-009` — absence must degrade explicitly
  - Exact source contract (`DEPENDENCY_CONSTITUTION.md`):
      When an admitted sibling capability is unavailable, FSS uses a named deterministic
      reference path, returns a typed degradation, or refuses the operation. It does not
      fetch an ecosystem substitute.
  - Authoritative machine sources:
      * `architecture/dependency_constitution.json`
      * `docs/DEPENDENCY_CONSTITUTION.md` & root `DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependency_allowlist.toml`
      * `architecture/franken_imports.json` (47 sibling records with explicit
        `substituteProhibition`, `referenceModel`, and `failureBoundary`)
      * `crates/fss-core/src/outcome.rs` (FSS-004 four-valued outcomes & stable errors)
      * `crates/fss-core/src/media_pressure.rs` (FSS-121 registered degradation ladder)
      * `Cargo.lock`, `cargo metadata --locked --offline --all-features`,
        `crates/*/Cargo.toml`, `crates/*/src/**/*.rs`, `crates/*/build.rs`

Fails closed on any missing sibling referenceModel/failureBoundary/substituteProhibition,
any ecosystem substitute crate in Cargo.lock/metadata/manifests, any runtime package-manager
or substitute-fetch invocation in production Rust or build scripts, missing FSS-004/FSS-121
degradation contracts, or constitution/policy/mirror drift.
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

import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_inv_009_explicit_degradation_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_009_explicit_degradation_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_009_explicit_degradation_event.v1"
VERIFIER_GENERATION = "fss-dep-inv-009-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-009",
    "name": "absence must degrade explicitly",
    "beadId": "fss-x4a.30.88.14",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeImports": "architecture/franken_imports.json",
    "relatedContracts": ["FSS-004", "FSS-121", "FSS-181"],
}

EXPECTED_HEADING = "### `DEP-INV-009` — absence must degrade explicitly"
EXPECTED_NORMATIVE_SNIPPETS = (
    "When an admitted sibling capability is unavailable, FSS uses a named deterministic reference path, returns a typed degradation, or refuses the operation.",
    "It does not fetch an ecosystem substitute.",
)

REQUIRED_FORBIDDEN_ALLOWLIST_SUBSTITUTES = frozenset({
    "tokio",
    "reqwest",
    "hyper",
    "rusqlite",
    "sqlx",
    "diesel",
    "rocksdb",
    "opencv",
    "ffmpeg-next",
    "gstreamer",
    "ort",
    "tch",
})

FORBIDDEN_ECOSYSTEM_SUBSTITUTES = frozenset({
    # Storage / ledger / graph substitutes for frankensqlite, frankenfs, frankengraphdb
    "rusqlite",
    "sqlx",
    "diesel",
    "rocksdb",
    "sled",
    "redb",
    "libsqlite3-sys",
    # Search substitutes for frankensearch
    "tantivy",
    # Graph algorithm substitutes for franken_networkx
    "petgraph",
    # ML / tensor substitutes for frankentorch
    "candle-core",
    "burn",
    "tch",
    "ort",
    "onnxruntime",
    "tract-onnx",
    # HTTP client substitutes for owned Asupersync transport
    "reqwest",
    "hyper",
    "ureq",
    "curl",
    # Async runtime substitutes for asupersync
    "tokio",
    "async-std",
    "smol",
    "glommio",
    "monoio",
    "rayon",
    # TUI / Markdown / CLI framework substitutes for frankentui / franken_markdown
    "ratatui",
    "crossterm",
    "pulldown-cmark",
    "comrak",
    "clap",
})

VALID_IMPORT_STATUSES = frozenset({"production-admitted", "censused", "planned"})

SUBSTITUTE_BINDING_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::)?(?:\w+::)*("
    + "|".join(re.escape(c.replace("-", "_")) for c in sorted(FORBIDDEN_ECOSYSTEM_SUBSTITUTES))
    + r")\b"
)

RUNTIME_FETCH_CMD_RE = re.compile(
    r'Command::new\s*\(\s*"(?:cargo|rustup|pip|pip3|npm|npx|yarn|pnpm|apt|apt-get|brew|curl|wget|docker|podman)"'
)

BUILD_FETCH_RE = re.compile(
    r"(?:reqwest|ureq|curl|wget|download|https?://)"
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


_RUST_LEX_RE = re.compile(r'"(?:[^"\\]|\\.)*"|/\*[\s\S]*?\*/|//[^\n]*')


def _strip_rust_comments(text: str) -> str:
    return _RUST_LEX_RE.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", text)


def _mask_string_literals(text: str) -> str:
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)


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

    info: dict[str, Any] = {"ok": False, "allowedProjects": []}

    # 1. dependency_constitution.json
    if not const_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-009-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                     "dependency_constitution.json missing", "Restore architecture/dependency_constitution.json.")
    else:
        try:
            raw = const_path.read_bytes()
            doc = json.loads(raw.decode("utf-8"))
            info["constitutionSha256"] = canonical_digest(sha256_bytes(raw))
            info["generation"] = doc.get("generation")
            info["freezeDigest"] = doc.get("freezeDigest")
            prod = doc.get("production") or {}
            for key, expected in (
                ("closedUniverse", True),
                ("lockedOfflineReleaseResolution", True),
                ("runtimeAcquisition", False),
            ):
                if prod.get(key) is not expected:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-009-CONSTITUTION-DRIFT-001",
                        f"architecture/dependency_constitution.json#production.{key}",
                        f"production.{key} expected {expected!r}, got {prod.get(key)!r}",
                        f"Set production.{key} = {str(expected).lower()}.",
                    )
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-009-CONSTITUTION-DRIFT-001", "architecture/dependency_constitution.json",
                         f"malformed JSON: {exc}", "Fix architecture/dependency_constitution.json.")

    # 2. Byte-identical DEPENDENCY_CONSTITUTION.md mirrors + verbatim DEP-INV-009 wording
    if not docs_md.is_file() or not root_md.is_file():
        _add_finding(findings, "ERR-DEP-INV-009-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                     "root or docs DEPENDENCY_CONSTITUTION.md missing",
                     "Maintain byte-identical root and docs DEPENDENCY_CONSTITUTION.md mirrors.")
    else:
        docs_bytes = docs_md.read_bytes()
        root_bytes = root_md.read_bytes()
        info["constitutionMdSha256"] = canonical_digest(sha256_bytes(docs_bytes))
        if docs_bytes != root_bytes:
            _add_finding(findings, "ERR-DEP-INV-009-MIRROR-DRIFT-001", "DEPENDENCY_CONSTITUTION.md",
                         "root DEPENDENCY_CONSTITUTION.md diverged from docs/DEPENDENCY_CONSTITUTION.md",
                         "Synchronize root and docs DEPENDENCY_CONSTITUTION.md byte-for-byte.")
        md_text = docs_bytes.decode("utf-8", errors="replace")
        md_norm = " ".join(md_text.split())
        if EXPECTED_HEADING not in md_text:
            _add_finding(findings, "ERR-DEP-INV-009-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                         f"missing exact heading {EXPECTED_HEADING!r}",
                         "Restore DEP-INV-009 heading without renumbering.")
        for snip in EXPECTED_NORMATIVE_SNIPPETS:
            if snip not in md_norm:
                _add_finding(findings, "ERR-DEP-INV-009-CONSTITUTION-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md",
                             f"missing normative DEP-INV-009 prose: {snip!r}",
                             "Preserve exact DEP-INV-009 normative contract.")

    # 3. dependency_allowlist.toml
    if not allow_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-009-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                     "dependency_allowlist.toml missing", "Restore architecture/dependency_allowlist.toml.")
    else:
        try:
            ab = allow_path.read_bytes()
            info["allowlistSha256"] = canonical_digest(sha256_bytes(ab))
            allow_doc = tomllib.loads(ab.decode("utf-8"))
            pol = allow_doc.get("policy") or {}
            for k, expected in (
                ("closed_universe", True),
                ("direct_crates_must_be_allowlisted", True),
                ("release_resolution_must_be_locked_and_offline", True),
                ("runtime_acquisition_allowed", False),
                ("build_scripts_may_not_use_network", True),
            ):
                if pol.get(k) is not expected:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-009-POLICY-DRIFT-001",
                        f"architecture/dependency_allowlist.toml#policy.{k}",
                        f"[policy].{k} expected {expected!r}, got {pol.get(k)!r}",
                        f"Set [policy].{k} = {str(expected).lower()}.",
                    )
            forb_crates = set((allow_doc.get("forbidden") or {}).get("crates") or [])
            missing_subs = sorted(REQUIRED_FORBIDDEN_ALLOWLIST_SUBSTITUTES - forb_crates)
            if missing_subs:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-009-POLICY-DRIFT-001",
                    "architecture/dependency_allowlist.toml#forbidden.crates",
                    f"forbidden ecosystem substitute(s) dropped from [forbidden].crates: {missing_subs}",
                    "Keep all forbidden ecosystem substitutes in [forbidden].crates.",
                )
            projects = sorted(((allow_doc.get("in_house") or {}).get("projects") or {}).keys())
            info["allowedProjects"] = projects
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            _add_finding(findings, "ERR-DEP-INV-009-POLICY-DRIFT-001", "architecture/dependency_allowlist.toml",
                         f"failed to parse TOML: {exc}", "Fix architecture/dependency_allowlist.toml.")

    info["ok"] = len(findings) == 0
    return info


def verify_sibling_degradation_and_reference_contracts(
    repo_root: Path,
    allowed_projects: list[str],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    contracts: dict[str, Any] = {
        "frankenImportsSchema": None,
        "frankenImportsSha256": None,
        "importRecordCount": 0,
        "statusBreakdown": {},
        "outcomeContractVerified": False,
        "pressureLadderVerified": False,
    }

    # 1. architecture/franken_imports.json: every sibling capability declares explicit referenceModel,
    #    substituteProhibition, failureBoundary, owner, and gate.
    imp_path = repo_root / "architecture" / "franken_imports.json"
    if not imp_path.is_file():
        _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "architecture/franken_imports.json",
                     "architecture/franken_imports.json missing",
                     "Restore architecture/franken_imports.json sibling import registry.")
    else:
        try:
            ib = imp_path.read_bytes()
            contracts["frankenImportsSha256"] = canonical_digest(sha256_bytes(ib))
            idoc = json.loads(ib.decode("utf-8"))
            contracts["frankenImportsSchema"] = idoc.get("schema")
            if idoc.get("schema") != "fss.franken_imports.v3":
                _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "architecture/franken_imports.json",
                             f"unexpected schema {idoc.get('schema')!r}", "Maintain fss.franken_imports.v3.")
            imports = idoc.get("imports") or []
            contracts["importRecordCount"] = len(imports)
            if not imports:
                _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "architecture/franken_imports.json",
                             "imports list is empty", "Keep all sibling import & degradation records.")
            seen_ids: set[str] = set()
            counts: dict[str, int] = {}
            allowed_proj_set = set(allowed_projects)
            for row in imports:
                if not isinstance(row, dict):
                    continue
                rid = str(row.get("id", ""))
                if not rid or rid in seen_ids:
                    _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", f"architecture/franken_imports.json#{rid}",
                                 f"empty or duplicate import id {rid!r}", "Keep unique stable IMP-* IDs.")
                seen_ids.add(rid)
                proj = str(row.get("project", ""))
                mode = str(row.get("mode", "")).strip().lower()
                st = str(row.get("status", ""))
                if allowed_proj_set and (st == "production-admitted" or mode.startswith("direct dependency")) and proj not in allowed_proj_set:
                    _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", f"architecture/franken_imports.json#{rid}",
                                 f"direct/production-admitted import {rid} references unallowlisted sibling project {proj!r}",
                                 "Keep every direct or production-admitted sibling project mapped in dependency_allowlist.toml [in_house.projects].")
                if st not in VALID_IMPORT_STATUSES:
                    _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", f"architecture/franken_imports.json#{rid}",
                                 f"invalid status {st!r}", f"Use one of {sorted(VALID_IMPORT_STATUSES)}.")
                counts[st] = counts.get(st, 0) + 1
                for req_field in ("substituteProhibition", "referenceModel", "failureBoundary", "owner", "gate"):
                    val = str(row.get(req_field) or "").strip()
                    if not val:
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001",
                            f"architecture/franken_imports.json#{rid}.{req_field}",
                            f"sibling import {rid} missing explicit {req_field} (required by DEP-INV-009)",
                            f"Specify explicit {req_field} so absence degrades deterministically without ecosystem substitutes.",
                        )
            contracts["statusBreakdown"] = counts
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "architecture/franken_imports.json",
                         f"malformed JSON: {exc}", "Fix architecture/franken_imports.json.")

    # 2. Verify concrete FSS-004 four-valued outcome contract (crates/fss-core/src/outcome.rs).
    out_rs = repo_root / "crates" / "fss-core" / "src" / "outcome.rs"
    if not out_rs.is_file():
        _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "crates/fss-core/src/outcome.rs",
                     "FSS-004 four-valued outcome module missing", "Restore crates/fss-core/src/outcome.rs.")
    else:
        otext = _strip_rust_comments(out_rs.read_text(encoding="utf-8", errors="replace"))
        req_outcome_syms = ("enum OperationOutcome", "Indeterminate", "UnauthorizedOrNotObservable", "struct OperationError")
        missing_o = [s for s in req_outcome_syms if s not in otext]
        if missing_o:
            _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "crates/fss-core/src/outcome.rs",
                         f"outcome.rs missing required four-valued degradation symbol(s): {missing_o}",
                         "Preserve OperationOutcome four-valued semantics (Success/Failed/Indeterminate/UnauthorizedOrNotObservable).")
        contracts["outcomeContractVerified"] = not missing_o

    # 3. Verify concrete FSS-121 registered media pressure degradation ladder (crates/fss-core/src/media_pressure.rs).
    mp_rs = repo_root / "crates" / "fss-core" / "src" / "media_pressure.rs"
    if not mp_rs.is_file():
        _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "crates/fss-core/src/media_pressure.rs",
                     "FSS-121 media pressure degradation ladder missing", "Restore crates/fss-core/src/media_pressure.rs.")
    else:
        mraw = mp_rs.read_text(encoding="utf-8", errors="replace")
        mtext = _strip_rust_comments(mraw)
        req_mp_syms = ("Rung0Nominal", "Rung6MarkObservabilityDegraded", "SourceEvidenceCustody", "certifies_physical_absence")
        missing_m = [s for s in req_mp_syms if s not in mtext]
        if "#![forbid(unsafe_code)]" not in mraw:
            missing_m.append("#![forbid(unsafe_code)]")
        if missing_m:
            _add_finding(findings, "ERR-DEP-INV-009-DEGRADATION-CONTRACT-001", "crates/fss-core/src/media_pressure.rs",
                         f"media_pressure.rs missing required degradation-ladder symbol(s): {missing_m}",
                         "Preserve FSS-121 registered pressure rungs, protected custody, and explicit observability degradation.")
        contracts["pressureLadderVerified"] = not missing_m

    return contracts


def verify_substitute_and_fetch_absence(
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
        _add_finding(findings, "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001", "Cargo.lock",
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
            if pname in FORBIDDEN_ECOSYSTEM_SUBSTITUTES:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                    f"Cargo.lock:{pname}",
                    f"forbidden ecosystem substitute crate {pname!r} resolved in Cargo.lock",
                    f"Remove {pname!r}; degrade explicitly or use the named deterministic reference path.",
                )

    # 2. Locked-offline cargo metadata --all-features (or injected fixture JSON).
    meta_doc: dict[str, Any] | None = None
    if metadata_json_path is not None:
        try:
            meta_doc = json.loads(metadata_json_path.read_text(encoding="utf-8"))
            scan["metadataExecuted"] = True
        except (OSError, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-009-METADATA-FAILED-001", str(metadata_json_path),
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
                    "ERR-DEP-INV-009-METADATA-FAILED-001",
                    "cargo metadata",
                    f"cargo metadata --locked --offline --all-features failed (exit {res.returncode}): {redact_text(res.stderr[:256])}",
                    "Ensure workspace resolves offline.",
                )
            else:
                meta_doc = json.loads(res.stdout)
                scan["metadataExecuted"] = True
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            _add_finding(findings, "ERR-DEP-INV-009-METADATA-FAILED-001", "cargo metadata",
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
            if pname in FORBIDDEN_ECOSYSTEM_SUBSTITUTES:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                    f"cargo-metadata:{pname}",
                    f"resolved cargo metadata contains forbidden ecosystem substitute {pname!r}",
                    f"Remove {pname!r}; use the named reference path or explicit degradation.",
                )
            if (pid in ws_ids) or pname.startswith("fss-"):
                for dep in (pkg.get("dependencies") or []):
                    if isinstance(dep, dict) and str(dep.get("name", "")) in FORBIDDEN_ECOSYSTEM_SUBSTITUTES:
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                            f"cargo-metadata:{pname}->{dep.get('name')}",
                            f"workspace crate {pname!r} declares forbidden ecosystem substitute {dep.get('name')!r}",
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
                if tname in FORBIDDEN_ECOSYSTEM_SUBSTITUTES:
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                        f"cargo-metadata-resolve:{nname}->{tname}",
                        f"resolved edge {nname!r} -> {tname!r} pulls forbidden ecosystem substitute",
                        f"Eliminate edge to {tname!r}.",
                    )

    # 3. Workspace manifests, production Rust sources, and build scripts.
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
                    if dep_k in FORBIDDEN_ECOSYSTEM_SUBSTITUTES or pkg_n in FORBIDDEN_ECOSYSTEM_SUBSTITUTES:
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                            f"{rel_mf}#{sec}.{dep_k}",
                            f"manifest declares forbidden ecosystem substitute {dep_k!r}",
                            f"Remove {dep_k!r} from {rel_mf}.",
                        )
            for tgt_cfg, tgt_body in (mdoc.get("target") or {}).items():
                if not isinstance(tgt_body, dict):
                    continue
                for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                    for dep_k, dep_s in (tgt_body.get(sec) or {}).items():
                        pkg_n = dep_s.get("package", dep_k) if isinstance(dep_s, dict) else dep_k
                        if dep_k in FORBIDDEN_ECOSYSTEM_SUBSTITUTES or pkg_n in FORBIDDEN_ECOSYSTEM_SUBSTITUTES:
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                                f"{rel_mf}#target.{tgt_cfg}.{sec}.{dep_k}",
                                f"target manifest declares forbidden ecosystem substitute {dep_k!r}",
                                f"Remove {dep_k!r} from {rel_mf}.",
                            )
            for feat_name, feat_vals in (mdoc.get("features") or {}).items():
                if not isinstance(feat_vals, list):
                    continue
                for entry in feat_vals:
                    target_crate = str(entry).strip().removeprefix("dep:").split("/")[0].rstrip("?")
                    if target_crate in FORBIDDEN_ECOSYSTEM_SUBSTITUTES:
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                            f"{rel_mf}#features.{feat_name}",
                            f"feature {feat_name!r} activates forbidden ecosystem substitute {entry!r}",
                            f"Remove {entry!r} from [features].{feat_name}.",
                        )

        for rs in sorted(crates_dir.glob("*/src/**/*.rs")):
            scan["rustProdFilesScanned"] += 1
            rel = rs.relative_to(repo_root).as_posix()
            raw = rs.read_text(encoding="utf-8", errors="replace")
            stripped = _strip_rust_comments(raw)
            masked = _mask_string_literals(stripped)

            m_bind = SUBSTITUTE_BINDING_RE.search(masked)
            if m_bind is not None:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-009-SUBSTITUTE-LEAK-001",
                    rel,
                    f"production source binds forbidden ecosystem substitute crate {m_bind.group(1)!r}",
                    "Remove ecosystem substitute binding; degrade explicitly or use owned reference path.",
                )
            m_fetch = RUNTIME_FETCH_CMD_RE.search(stripped)
            if m_fetch is not None:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-009-RUNTIME-FETCH-001",
                    rel,
                    f"production source spawns package-manager/network-fetch helper: {m_fetch.group(0)!r}",
                    "Never fetch substitutes or packages at runtime; return typed degradation or refusal.",
                )

        for bs in sorted(crates_dir.glob("*/build.rs")):
            scan["buildScriptsScanned"] += 1
            rel = bs.relative_to(repo_root).as_posix()
            bstrip = _strip_rust_comments(bs.read_text(encoding="utf-8", errors="replace"))
            if BUILD_FETCH_RE.search(bstrip):
                _add_finding(
                    findings,
                    "ERR-DEP-INV-009-RUNTIME-FETCH-001",
                    rel,
                    "build script contains network fetch / substitute download call",
                    "Remove network acquisition from build.rs.",
                )

    return scan


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    contracts: dict[str, Any],
    closure_scan: dict[str, Any],
) -> dict[str, Any]:
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_contracts = redact_obj(contracts)
    clean_closure = redact_obj(closure_scan)

    summary_lines = [
        "# DEP-INV-009 (absence must degrade explicitly) Report",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Stable ID:** `DEP-INV-009`",
        f"- **Verdict:** `{clean_report['verdict']}`",
        f"- **Terminal State:** `{clean_report['terminalState']}`",
        f"- **Generation Lease:** `{clean_report['leasedGeneration']}`",
        f"- **Sibling Import Contracts Verified:** `{clean_contracts.get('importRecordCount', 0)}`",
        f"- **FSS-004 Outcome Contract:** `{clean_contracts.get('outcomeContractVerified')}`",
        f"- **FSS-121 Pressure Ladder:** `{clean_contracts.get('pressureLadderVerified')}`",
        f"- **Production Rust Files Scanned:** `{clean_closure.get('rustProdFilesScanned', 0)}`",
        f"- **Findings:** `{len(clean_report.get('findings', []))}`",
    ]
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events).encode("utf-8"),
        "degradation_contracts.json": (json.dumps(clean_contracts, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "closure_scan.json": (json.dumps(clean_closure, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in ("report.json", "summary.md", "events.jsonl", "degradation_contracts.json", "closure_scan.json"):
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
        return False, {"schema": "fss.dep_inv_009_bundle_verification.v1", "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {"schema": "fss.dep_inv_009_bundle_verification.v1", "verdict": "fail", "errors": [f"malformed manifest JSON: {exc}"]}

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

    required = {"report.json", "summary.md", "events.jsonl", "degradation_contracts.json", "closure_scan.json"}
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required members: {missing}")
    if "report.json" in digests and digests["report.json"] != manifest.get("reportDigest"):
        errors.append("manifest.reportDigest mismatch")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.dep_inv_009_bundle_verification.v1",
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
            "tool": "dep_inv_009_explicit_degradation_verifier",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }, indent=2, sort_keys=True)
    if surface == "cli":
        return (
            f"DEP-INV-009 explicit_degradation verdict={clean['verdict']} "
            f"state={clean['terminalState']} "
            f"imports={clean.get('degradationContracts', {}).get('importRecordCount', 0)} "
            f"members={clean.get('closureScan', {}).get('workspaceMembersScanned', 0)} "
            f"prod_rs={clean.get('closureScan', {}).get('rustProdFilesScanned', 0)} "
            f"findings={len(clean.get('findings', []))} code={clean.get('errorCode') or 'none'}"
        )
    return (
        f"DEP-INV-009 (absence must degrade explicitly) Verifier [{clean['verdict'].upper()}]\n"
        f"  Terminal state  : {clean['terminalState']}\n"
        f"  Generation      : {clean['leasedGeneration']}\n"
        f"  Import records  : {clean.get('degradationContracts', {}).get('importRecordCount', 0)}\n"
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
        "degradationContracts": {},
        "closureScan": {},
        "findings": findings,
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-DEP-INV-009-UNAUTHORIZED-001"})
        _add_finding(findings, "ERR-DEP-INV-009-UNAUTHORIZED-001", "cli", "missing non-empty --authority",
                     "Supply explicit --authority scope token.")
        report.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-DEP-INV-009-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide explicit non-empty --authority.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, contracts={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        _add_finding(findings, "ERR-DEP-INV-009-STALE-GENERATION-001", "generation", "stale generation lease",
                     "Re-acquire current generation lease.")
        report.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-DEP-INV-009-STALE-GENERATION-001",
            "recoveryGuidance": "Re-run with current generation lease.",
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, contracts={}, closure_scan={})
        print(format_surface(report, args.surface))
        return 1

    phases = [
        ("constitution_policy_and_mirrors", lambda: report.__setitem__("constitutionPolicy", verify_constitution_policy_and_mirrors(repo_root, findings))),
        (
            "sibling_degradation_and_reference_contracts",
            lambda: report.__setitem__(
                "degradationContracts",
                verify_sibling_degradation_and_reference_contracts(
                    repo_root,
                    list(report["constitutionPolicy"].get("allowedProjects") or []),
                    findings,
                ),
            ),
        ),
        (
            "substitute_and_fetch_absence",
            lambda: report.__setitem__(
                "closureScan",
                verify_substitute_and_fetch_absence(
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
            "errorCode": "ERR-DEP-INV-009-CANCELLED-001",
            "recoveryGuidance": "Partial phase findings preserved; re-run full DEP-INV-009 verification.",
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
            contracts=report["degradationContracts"],
            closure_scan=report["closureScan"],
        )
    print(format_surface(report, args.surface))
    return rc


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEP-INV-009 (absence must degrade explicitly) constitutional verifier")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify absent sibling capabilities degrade explicitly without ecosystem substitutes")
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

    vb = sub.add_parser("verify-bundle", help="Verify a published DEP-INV-009 proof bundle offline")
    vb.add_argument("bundle_dir")
    vb.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
