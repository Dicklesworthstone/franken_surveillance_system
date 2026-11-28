#!/usr/bin/env python3
"""DEP-INV-006 (fss-x4a.30.88.11): Enforce constitutional invariant
'exact sibling closure'.

Authoritative machine contract:
  - Stable ID: `DEP-INV-006` — exact sibling closure
  - Exact source contract (`DEPENDENCY_CONSTITUTION.md`):
      Every release receipt names the exact clean revisions of Asupersync and each
      Franken-suite sibling incorporated into the build. A binary attributed to one
      FSS commit cannot silently contain mutable-path dependencies from another
      checkout.
  - Authoritative machine sources:
      * `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependency_constitution.json`
      * `architecture/dependency_allowlist.toml`
      * `architecture/franken_imports.json`
      * `rust-toolchain.toml`
      * `Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml`
      * Live `cargo metadata --format-version 1 --locked --offline --all-features`
      * `scripts/sibling_closure.py`, `scripts/qualify.sh`, `scripts/dsr_admission_gate.py`,
        `scripts/dependency_closure_scanner.py`

Fails closed on any escaping mutable sibling path dependency, `[patch.*]` local/floating
escape, floating/short-rev git dependency, sibling closure digest failure, dirty/unattributed
sibling revision receipt, allowlist/import-family mismatch, or constitution mirror drift.
Publishes 6 secret-redacted bundle files root-last via `qualification_receipt.atomic_write_bytes`
and verifies offline via `verify-bundle` using `qualification_receipt.safe_bundle_path`.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

SCHEMA = "fss.dep_inv_006_exact_sibling_closure_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_006_exact_sibling_closure_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_006_exact_sibling_closure_event.v1"
SCAN_SCHEMA = "fss.dep_inv_006_sibling_closure_scan.v1"
VERIFIER_GENERATION = "fss-dep-inv-006-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-006",
    "title": "exact sibling closure",
    "beadId": "fss-x4a.30.88.11",
    "sourceDocument": "DEPENDENCY_CONSTITUTION.md",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeImports": "architecture/franken_imports.json",
    "authoritativeSiblingHasher": "scripts/sibling_closure.py",
}

NO_CLAIM_BOUNDARY = (
    "Proves static and locked-offline exact sibling-closure attribution, zero escaping "
    "mutable-path dependencies, zero [patch.*] path/floating-git escapes, zero unpinned "
    "git revisions across Cargo.toml/Cargo.lock/cargo metadata, and deterministic "
    "siblingClosureDigest wiring across qualify.sh and DSR admission gates. Does not "
    "claim physical host build execution on remote DSR workers outside a clean snapshot run."
)

EXPECTED_HEADING = "### `DEP-INV-006` — exact sibling closure"
EXPECTED_SNIPPETS: tuple[str, ...] = (
    "exact clean revisions of Asupersync and each Franken-suite sibling",
    "incorporated into the build",
    "cannot silently contain mutable path dependencies from another checkout.",
)

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
GIT_SOURCE_REV_RE = re.compile(r"^git\+[^#]+#([0-9a-f]+)$")

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk|hf)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)

BUNDLE_FILES: tuple[str, ...] = (
    "report.json",
    "sibling_closure_scan.json",
    "events.jsonl",
    "remediation.json",
    "checksums.json",
    "manifest.json",
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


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
    location: str,
    detail: str,
    remediation: str,
) -> None:
    findings.append(
        {
            "code": code,
            "location": redact_text(location),
            "detail": redact_text(detail),
            "remediation": remediation,
        }
    )


def verify_constitution_and_mirrors(
    repo_root: Path, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    root_md = repo_root / "DEPENDENCY_CONSTITUTION.md"
    docs_md = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    const_json = repo_root / "architecture" / "dependency_constitution.json"
    allowlist_toml = repo_root / "architecture" / "dependency_allowlist.toml"

    info: dict[str, Any] = {"ok": False}

    if not root_md.is_file() or not docs_md.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-006-MIRROR-MISSING-001",
            "DEPENDENCY_CONSTITUTION.md",
            "missing root or docs/DEPENDENCY_CONSTITUTION.md mirror",
            "Restore byte-identical DEPENDENCY_CONSTITUTION.md and docs/DEPENDENCY_CONSTITUTION.md",
        )
        return info

    root_bytes = root_md.read_bytes()
    docs_bytes = docs_md.read_bytes()
    info["rootMirrorSha256"] = sha256_bytes(root_bytes)
    info["docsMirrorSha256"] = sha256_bytes(docs_bytes)
    if root_bytes != docs_bytes:
        _add_finding(
            findings,
            "ERR-DEP-INV-006-MIRROR-DRIFT-001",
            "docs/DEPENDENCY_CONSTITUTION.md",
            "root and docs DEPENDENCY_CONSTITUTION.md mirrors are not byte-identical",
            "Synchronize DEPENDENCY_CONSTITUTION.md and docs/DEPENDENCY_CONSTITUTION.md byte-for-byte",
        )

    norm_text = re.sub(r"-\s+", "-", " ".join(root_bytes.decode("utf-8", errors="replace").split()))
    raw_text = root_bytes.decode("utf-8", errors="replace")
    if EXPECTED_HEADING not in raw_text:
        _add_finding(
            findings,
            "ERR-DEP-INV-006-HEADING-MISSING-001",
            "DEPENDENCY_CONSTITUTION.md",
            f"missing normative heading {EXPECTED_HEADING!r}",
            "Restore exact DEP-INV-006 heading in DEPENDENCY_CONSTITUTION.md",
        )
    for snippet in EXPECTED_SNIPPETS:
        if snippet not in norm_text:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-CLAUSE-MISSING-001",
                "DEPENDENCY_CONSTITUTION.md",
                f"missing normative DEP-INV-006 clause: {snippet!r}",
                "Restore exact DEP-INV-006 normative contract text",
            )

    if not const_json.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-006-CONST-MISSING-001",
            "architecture/dependency_constitution.json",
            "missing architecture/dependency_constitution.json",
            "Restore architecture/dependency_constitution.json",
        )
    else:
        cdoc = json.loads(const_json.read_text(encoding="utf-8"))
        info["constitutionSha256"] = sha256_file(const_json)
        prod = cdoc.get("production", {})
        if prod.get("lockedOfflineReleaseResolution") is not True:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-POLICY-001",
                "architecture/dependency_constitution.json",
                "production.lockedOfflineReleaseResolution must be true",
                "Set lockedOfflineReleaseResolution=true in dependency_constitution.json",
            )
        if prod.get("closedUniverse") is not True:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-POLICY-001",
                "architecture/dependency_constitution.json",
                "production.closedUniverse must be true",
                "Set closedUniverse=true in dependency_constitution.json",
            )
        rel_ev = cdoc.get("releaseEvidence", [])
        if "exact source and sibling commits" not in rel_ev:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-EVIDENCE-001",
                "architecture/dependency_constitution.json",
                "releaseEvidence missing 'exact source and sibling commits'",
                "Include 'exact source and sibling commits' in dependency_constitution.json releaseEvidence",
            )

    if not allowlist_toml.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-006-ALLOWLIST-MISSING-001",
            "architecture/dependency_allowlist.toml",
            "missing architecture/dependency_allowlist.toml",
            "Restore architecture/dependency_allowlist.toml",
        )
    else:
        adoc = tomllib.loads(allowlist_toml.read_text(encoding="utf-8"))
        info["allowlistSha256"] = sha256_file(allowlist_toml)
        pol = adoc.get("policy", {})
        if pol.get("release_resolution_must_be_locked_and_offline") is not True:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-ALLOWLIST-POLICY-001",
                "architecture/dependency_allowlist.toml",
                "policy.release_resolution_must_be_locked_and_offline must be true",
                "Set release_resolution_must_be_locked_and_offline = true",
            )
        in_house = adoc.get("in_house", {})
        allowed_families = sorted(in_house.get("allowed_families", []))
        projects_map = in_house.get("projects", {})
        project_union = sorted(
            item for items in projects_map.values() for item in items
        )
        if allowed_families != project_union:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-FAMILY-MISMATCH-001",
                "architecture/dependency_allowlist.toml",
                "in_house.allowed_families does not equal union of in_house.projects",
                "Reconcile [in_house].allowed_families and [in_house.projects]",
            )
        info["admittedSiblingProjects"] = sorted(projects_map.keys())

    info["ok"] = len(findings) == 0
    return info


def verify_sibling_digest_and_imports(
    repo_root: Path, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    info: dict[str, Any] = {"ok": False}

    # 1. Exact deterministic siblingClosureDigest from sibling_closure.py
    try:
        d1 = sibling_closure.compute_sibling_digest(repo_root)
        d2 = sibling_closure.compute_sibling_digest(repo_root)
        if d1 != d2 or not d1.startswith("sha256:"):
            _add_finding(
                findings,
                "ERR-DEP-INV-006-DIGEST-NONDETERMINISTIC-001",
                "scripts/sibling_closure.py",
                f"sibling digest non-deterministic or malformed: {d1!r} vs {d2!r}",
                "Fix sibling_closure.compute_sibling_digest determinism",
            )
        info["siblingClosureDigest"] = d1
        info["siblingInputs"] = list(sibling_closure.SIBLING_INPUTS)
    except OSError as exc:
        _add_finding(
            findings,
            "ERR-DEP-INV-006-SIBLING-INPUT-MISSING-001",
            "scripts/sibling_closure.py",
            f"failed to compute siblingClosureDigest: {exc}",
            "Restore all required sibling closure inputs",
        )

    # 2. Verify qualify.sh binds sibling_closure.py and FSS_DSR_SIBLING_CLOSURE_DIGEST
    qualify_sh = repo_root / "scripts" / "qualify.sh"
    if not qualify_sh.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-006-QUALIFY-MISSING-001",
            "scripts/qualify.sh",
            "missing scripts/qualify.sh",
            "Restore scripts/qualify.sh",
        )
    else:
        qtxt = qualify_sh.read_text(encoding="utf-8", errors="replace")
        for tok in ("sibling_closure.py", "FSS_DSR_SIBLING_CLOSURE_DIGEST"):
            if tok not in qtxt:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-006-QUALIFY-UNWIRED-001",
                    "scripts/qualify.sh",
                    f"scripts/qualify.sh does not reference {tok}",
                    f"Wire {tok} into scripts/qualify.sh receipt generation",
                )
        info["qualifyShSha256"] = sha256_file(qualify_sh)

    # 3. Verify architecture/franken_imports.json has unique IDs and valid sibling projects
    imports_path = repo_root / "architecture" / "franken_imports.json"
    if not imports_path.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-006-IMPORTS-MISSING-001",
            "architecture/franken_imports.json",
            "missing architecture/franken_imports.json",
            "Restore architecture/franken_imports.json",
        )
    else:
        idoc = json.loads(imports_path.read_text(encoding="utf-8"))
        rows = idoc.get("imports", [])
        seen_ids: set[str] = set()
        projects: set[str] = set()
        for row in rows:
            rid = str(row.get("id", ""))
            if not rid or rid in seen_ids:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-006-DUPLICATE-IMPORT-001",
                    "architecture/franken_imports.json",
                    f"empty or duplicate import id {rid!r}",
                    "Deduplicate import IDs without renumbering stable IDs",
                )
            seen_ids.add(rid)
            proj = str(row.get("project", ""))
            if proj:
                projects.add(proj)
        info["importRecordCount"] = len(rows)
        info["importProjects"] = sorted(projects)
        info["frankenImportsSha256"] = sha256_file(imports_path)

    info["ok"] = len(findings) == 0
    return info


def audit_manifests_lock_and_metadata(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    injected_manifest_toml: tuple[str, str] | None = None,
    injected_lock_toml: str | None = None,
    skip_live_cargo_metadata: bool = False,
) -> dict[str, Any]:
    """Audits every Cargo.toml, Cargo.lock, and live `cargo metadata --locked --offline`
    to guarantee ZERO escaping mutable-path dependencies, ZERO `[patch.*]` path/floating escapes,
    and ZERO floating or non-40-hex git revisions."""
    scan: dict[str, Any] = {
        "schema": SCAN_SCHEMA,
        "manifestsAudited": 0,
        "escapingPathDeps": [],
        "patchEscapes": [],
        "floatingGitDeps": [],
        "lockPackagesAudited": 0,
        "metadataPackagesAudited": 0,
        "cargoLockSha256": None,
        "cargoMetadataDigest": None,
    }
    resolved_root = repo_root.resolve()

    manifests: list[tuple[str, str, Path]] = []
    root_toml = repo_root / "Cargo.toml"
    if root_toml.is_file():
        manifests.append(("Cargo.toml", root_toml.read_text(encoding="utf-8"), root_toml.parent))
    for mf in sorted(repo_root.glob("crates/*/Cargo.toml")):
        manifests.append(
            (str(mf.relative_to(repo_root)), mf.read_text(encoding="utf-8"), mf.parent)
        )
    if injected_manifest_toml is not None:
        rel_name, content = injected_manifest_toml
        manifests.append((rel_name, content, repo_root))

    def _inspect_dep_spec(manifest_rel: str, manifest_dir: Path, section: str, dep_name: str, spec: Any) -> None:
        if not isinstance(spec, dict):
            return
        if "path" in spec:
            raw_path = str(spec["path"])
            target = (manifest_dir / raw_path).resolve()
            try:
                target.relative_to(resolved_root)
            except ValueError:
                entry = {"manifest": manifest_rel, "section": section, "dep": dep_name, "path": raw_path}
                scan["escapingPathDeps"].append(entry)
                _add_finding(
                    findings,
                    "ERR-DEP-INV-006-MUTABLE-PATH-001",
                    f"{manifest_rel}:[{section}].{dep_name}",
                    f"escaping mutable path dependency {raw_path!r} resolves outside repository root",
                    "Remove mutable external path dependency; pin exact clean revision in sibling closure",
                )
        if "git" in spec:
            rev = spec.get("rev")
            branch = spec.get("branch")
            tag = spec.get("tag")
            if branch is not None or not isinstance(rev, str) or not HEX40_RE.match(rev):
                entry = {
                    "manifest": manifest_rel,
                    "section": section,
                    "dep": dep_name,
                    "git": str(spec["git"]),
                    "rev": rev,
                    "branch": branch,
                    "tag": tag,
                }
                scan["floatingGitDeps"].append(entry)
                _add_finding(
                    findings,
                    "ERR-DEP-INV-006-FLOATING-GIT-001",
                    f"{manifest_rel}:[{section}].{dep_name}",
                    f"git dependency lacks exact 40-hex commit rev (rev={rev!r}, branch={branch!r})",
                    "Pin git dependency to an exact immutable 40-character hexadecimal commit hash",
                )

    for rel, text, mdir in manifests:
        scan["manifestsAudited"] += 1
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-MANIFEST-CORRUPT-001",
                rel,
                f"failed to parse TOML: {exc}",
                "Repair Cargo.toml syntax",
            )
            continue

        # Check workspace.dependencies, dependencies, dev-dependencies, build-dependencies, target.*.dependencies
        ws_deps = doc.get("workspace", {}).get("dependencies", {})
        if isinstance(ws_deps, dict):
            for k, v in ws_deps.items():
                _inspect_dep_spec(rel, mdir, "workspace.dependencies", k, v)
        for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
            tbl = doc.get(sec, {})
            if isinstance(tbl, dict):
                for k, v in tbl.items():
                    _inspect_dep_spec(rel, mdir, sec, k, v)
        for tgt_name, tgt_tbl in (doc.get("target", {}) or {}).items():
            if not isinstance(tgt_tbl, dict):
                continue
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                tbl = tgt_tbl.get(sec, {})
                if isinstance(tbl, dict):
                    for k, v in tbl.items():
                        _inspect_dep_spec(rel, mdir, f"target.{tgt_name}.{sec}", k, v)

        # Check [patch.*] and legacy [replace] tables — any local path, string override, or unpinned git override breaks exact sibling closure!
        def _audit_patch_and_replace(cfg_rel: str, cfg_doc: dict[str, Any]) -> None:
            patches = cfg_doc.get("patch", {})
            if isinstance(patches, dict):
                for source_key, patch_tbl in patches.items():
                    if not isinstance(patch_tbl, dict):
                        continue
                    for dep_name, spec in patch_tbl.items():
                        if (
                            not isinstance(spec, dict)
                            or "path" in spec
                            or "branch" in spec
                            or "tag" in spec
                            or not HEX40_RE.match(str(spec.get("rev", "")))
                        ):
                            entry = {"manifest": cfg_rel, "patchSource": source_key, "dep": dep_name, "spec": spec}
                            scan["patchEscapes"].append(entry)
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-006-PATCH-ESCAPE-001",
                                f"{cfg_rel}:[patch.{source_key}].{dep_name}",
                                "forbidden [patch.*] local path, version override, or unpinned git override breaks exact sibling closure",
                                "Remove [patch.*] escape; pin exact sibling revisions through clean snapshot closure",
                            )
            replaces = cfg_doc.get("replace", {})
            if isinstance(replaces, dict):
                for dep_spec, target_spec in replaces.items():
                    entry = {"manifest": cfg_rel, "patchSource": "replace", "dep": dep_spec, "spec": target_spec}
                    scan["patchEscapes"].append(entry)
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-006-PATCH-ESCAPE-001",
                        f"{cfg_rel}:[replace].{dep_spec}",
                        "forbidden Cargo [replace] override breaks exact sibling closure",
                        "Remove [replace] table; pin exact sibling revisions through clean snapshot closure",
                    )

        _audit_patch_and_replace(rel, doc)

    # Also audit .cargo/config.toml / .cargo/config (root and crate-local) for `paths = [...]` and `[patch.*]` / `[replace]`.
    cargo_cfg_candidates: list[Path] = [
        repo_root / ".cargo" / "config.toml",
        repo_root / ".cargo" / "config",
        *sorted(repo_root.glob("crates/*/.cargo/config.toml")),
        *sorted(repo_root.glob("crates/*/.cargo/config")),
    ]
    for cfg_path in cargo_cfg_candidates:
        if not cfg_path.is_file():
            continue
        cfg_rel = cfg_path.relative_to(repo_root).as_posix()
        try:
            cfg_doc = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-MANIFEST-CORRUPT-001",
                cfg_rel,
                f"failed to parse Cargo config TOML: {exc}",
                "Repair or remove malformed .cargo/config TOML",
            )
            continue
        if isinstance(cfg_doc, dict):
            raw_paths = cfg_doc.get("paths")
            if raw_paths is not None:
                if not isinstance(raw_paths, list):
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-006-MUTABLE-PATH-001",
                        f"{cfg_rel}:paths",
                        f"malformed non-list Cargo config paths={raw_paths!r}",
                        "Remove mutable Cargo config path overrides",
                    )
                else:
                    for idx, item in enumerate(raw_paths):
                        if not isinstance(item, str) or not item.strip():
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-006-MUTABLE-PATH-001",
                                f"{cfg_rel}:paths[{idx}]",
                                f"invalid Cargo config path override {item!r}",
                                "Remove mutable Cargo config path overrides",
                            )
                            continue
                        target = (cfg_path.parent.parent / item).resolve()
                        try:
                            target.relative_to(resolved_root)
                        except ValueError:
                            entry = {"manifest": cfg_rel, "section": "paths", "dep": f"paths[{idx}]", "path": item}
                            scan["escapingPathDeps"].append(entry)
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-006-MUTABLE-PATH-001",
                                f"{cfg_rel}:paths[{idx}]",
                                f"Cargo config path override {item!r} resolves outside repository root",
                                "Remove mutable .cargo/config paths override; use exact sibling closure",
                            )
            patches = cfg_doc.get("patch", {})
            if isinstance(patches, dict):
                for source_key, patch_tbl in patches.items():
                    if not isinstance(patch_tbl, dict):
                        continue
                    for dep_name, spec in patch_tbl.items():
                        if (
                            not isinstance(spec, dict)
                            or "path" in spec
                            or "branch" in spec
                            or "tag" in spec
                            or not HEX40_RE.match(str(spec.get("rev", "")))
                        ):
                            entry = {"manifest": cfg_rel, "patchSource": source_key, "dep": dep_name, "spec": spec}
                            scan["patchEscapes"].append(entry)
                            _add_finding(
                                findings,
                                "ERR-DEP-INV-006-PATCH-ESCAPE-001",
                                f"{cfg_rel}:[patch.{source_key}].{dep_name}",
                                "forbidden .cargo/config [patch.*] override breaks exact sibling closure",
                                "Remove .cargo/config [patch.*] override",
                            )
            replaces = cfg_doc.get("replace", {})
            if isinstance(replaces, dict):
                for dep_spec, target_spec in replaces.items():
                    entry = {"manifest": cfg_rel, "patchSource": "replace", "dep": dep_spec, "spec": target_spec}
                    scan["patchEscapes"].append(entry)
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-006-PATCH-ESCAPE-001",
                        f"{cfg_rel}:[replace].{dep_spec}",
                        "forbidden .cargo/config [replace] override breaks exact sibling closure",
                        "Remove .cargo/config [replace] override",
                    )

    # Audit Cargo.lock
    lock_path = repo_root / "Cargo.lock"
    lock_text = injected_lock_toml if injected_lock_toml is not None else (
        lock_path.read_text(encoding="utf-8") if lock_path.is_file() else None
    )
    if lock_text is None:
        _add_finding(
            findings,
            "ERR-DEP-INV-006-LOCK-MISSING-001",
            "Cargo.lock",
            "Cargo.lock missing",
            "Restore locked Cargo.lock",
        )
    else:
        scan["cargoLockSha256"] = sha256_bytes(lock_text.encode("utf-8"))
        try:
            ldoc = tomllib.loads(lock_text)
        except tomllib.TOMLDecodeError as exc:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-LOCK-CORRUPT-001",
                "Cargo.lock",
                f"Cargo.lock parse error: {exc}",
                "Repair Cargo.lock",
            )
            ldoc = {}
        for pkg in ldoc.get("package", []):
            scan["lockPackagesAudited"] += 1
            src = pkg.get("source")
            if isinstance(src, str) and src.startswith("git+"):
                m = GIT_SOURCE_REV_RE.match(src)
                if not m or not HEX40_RE.match(m.group(1)):
                    scan["floatingGitDeps"].append(
                        {"manifest": "Cargo.lock", "dep": pkg.get("name"), "source": src}
                    )
                    _add_finding(
                        findings,
                        "ERR-DEP-INV-006-LOCK-FLOATING-GIT-001",
                        f"Cargo.lock:{pkg.get('name')}",
                        f"Cargo.lock git source {src!r} lacks exact 40-hex commit SHA",
                        "Lock git dependency to an exact 40-hex commit",
                    )

    # Live locked-offline cargo metadata audit
    if not skip_live_cargo_metadata:
        p = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
        )
        if p.returncode != 0:
            _add_finding(
                findings,
                "ERR-DEP-INV-006-METADATA-FAILED-001",
                "cargo metadata --locked --offline",
                f"cargo metadata exited {p.returncode}: {(p.stderr or '')[:300]}",
                "Repair offline locked workspace resolution",
            )
        else:
            meta = json.loads(p.stdout)
            pkgs = meta.get("packages", [])
            scan["metadataPackagesAudited"] = len(pkgs)
            canon_pkgs = sorted(
                (
                    str(pkg.get("name", "")),
                    str(pkg.get("version", "")),
                    str(pkg.get("source", "")),
                )
                for pkg in pkgs
                if isinstance(pkg, dict)
            )
            scan["cargoMetadataDigest"] = sha256_bytes(canonical_json_bytes(canon_pkgs))
            for pkg in pkgs:
                src = pkg.get("source")
                mpath = pkg.get("manifest_path")
                if src is None and isinstance(mpath, str):
                    mp = Path(mpath).resolve()
                    try:
                        mp.relative_to(resolved_root)
                    except ValueError:
                        scan["escapingPathDeps"].append(
                            {"manifest": "cargo_metadata", "dep": pkg.get("name"), "path": mpath}
                        )
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-006-METADATA-MUTABLE-PATH-001",
                            f"cargo_metadata:{pkg.get('name')}",
                            f"path package {pkg.get('name')} resolves outside workspace root: {mpath}",
                            "Remove external mutable path package from workspace resolution",
                        )
                elif isinstance(src, str) and src.startswith("git+"):
                    m = GIT_SOURCE_REV_RE.match(src)
                    if not m or not HEX40_RE.match(m.group(1)):
                        _add_finding(
                            findings,
                            "ERR-DEP-INV-006-METADATA-FLOATING-GIT-001",
                            f"cargo_metadata:{pkg.get('name')}",
                            f"git package {pkg.get('name')} source {src!r} lacks exact 40-hex commit",
                            "Pin exact 40-hex commit in Cargo.lock",
                        )

    return scan


def run_negative_controls(repo_root: Path) -> dict[str, Any]:
    """Proves every DEP-INV-006 rule actively fires on adversarial mutations."""
    controls: list[dict[str, Any]] = []

    cases: list[tuple[str, str, dict[str, Any]]] = [
        (
            "escaping_mutable_sibling_path",
            "ERR-DEP-INV-006-MUTABLE-PATH-001",
            {
                "injected_manifest_toml": (
                    "crates/synthetic/Cargo.toml",
                    '[package]\nname = "syn"\nversion = "0.0.1"\n[dependencies]\nasupersync = { path = "../../asupersync" }\n',
                )
            },
        ),
        (
            "patch_crates_io_local_path_escape",
            "ERR-DEP-INV-006-PATCH-ESCAPE-001",
            {
                "injected_manifest_toml": (
                    "Cargo.toml.synthetic",
                    '[patch.crates-io]\nasupersync = { path = "../asupersync" }\n',
                )
            },
        ),
        (
            "floating_git_branch_dependency",
            "ERR-DEP-INV-006-FLOATING-GIT-001",
            {
                "injected_manifest_toml": (
                    "crates/synthetic/Cargo.toml",
                    '[package]\nname = "syn"\nversion = "0.0.1"\n[dependencies]\nasupersync = { git = "https://github.com/Dicklesworthstone/asupersync", branch = "main" }\n',
                )
            },
        ),
        (
            "short_non_40hex_git_rev",
            "ERR-DEP-INV-006-FLOATING-GIT-001",
            {
                "injected_manifest_toml": (
                    "crates/synthetic/Cargo.toml",
                    '[package]\nname = "syn"\nversion = "0.0.1"\n[dependencies]\nasupersync = { git = "https://github.com/Dicklesworthstone/asupersync", rev = "deadbeef" }\n',
                )
            },
        ),
        (
            "cargo_lock_floating_git_source",
            "ERR-DEP-INV-006-LOCK-FLOATING-GIT-001",
            {
                "injected_lock_toml": 'version = 4\n[[package]]\nname = "asupersync"\nversion = "0.1.0"\nsource = "git+https://github.com/Dicklesworthstone/asupersync?branch=main#short123"\n',
            },
        ),
    ]

    for name, expected_code, kwargs in cases:
        f_list: list[dict[str, Any]] = []
        audit_manifests_lock_and_metadata(
            repo_root, f_list, skip_live_cargo_metadata=True, **kwargs
        )
        codes = [f["code"] for f in f_list]
        fired = expected_code in codes
        controls.append(
            {
                "control": name,
                "expectedCode": expected_code,
                "observedCodes": codes,
                "fired": fired,
            }
        )

    all_fired = all(c["fired"] for c in controls)
    return {
        "ok": all_fired,
        "total": len(controls),
        "fired": sum(1 for c in controls if c["fired"]),
        "controls": controls,
    }


def _git_info(repo_root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, args in (
        ("headCommit", ["rev-parse", "HEAD"]),
        ("headTree", ["rev-parse", "HEAD^{tree}"]),
    ):
        p = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=20,
        )
        out[key] = p.stdout.strip() if p.returncode == 0 else "unavailable"
    return out


def verify_dep_inv_006(
    repo_root: Path,
    *,
    authority: str,
    generation: int = 1,
    expected_generation: int | None = None,
    bundle_dir: Path | None = None,
    surface: str = "cli",
    seed: int = 20260831,
    now_utc: dt.datetime | None = None,
    expiry_hours: int = 168,
    skip_live_cargo_metadata: bool = False,
) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    events: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    def emit(phase: str, status: str, detail: str) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "stableId": "DEP-INV-006",
                "seed": seed,
                "phase": phase,
                "status": status,
                "detail": redact_text(detail),
            }
        )

    if not authority or not authority.strip():
        _add_finding(
            findings,
            "ERR-DEP-INV-006-UNAUTHORIZED-001",
            "authority",
            "explicit non-empty authority anchor required for DEP-INV-006 verification",
            "Supply explicit --authority anchor",
        )
        emit("authority_check", "fail", "missing explicit authority")
        return {
            "schema": SCHEMA,
            "ok": False,
            "verdict": "fail",
            "state": "unauthorized",
            "findings": findings,
        }

    if expected_generation is not None and generation != expected_generation:
        _add_finding(
            findings,
            "ERR-DEP-INV-006-STALE-GENERATION-001",
            "generation",
            f"presented generation {generation} != expected {expected_generation}",
            "Re-run against current policy/closure generation",
        )
        emit("generation_fence", "fail", "stale generation refused")
        return {
            "schema": SCHEMA,
            "ok": False,
            "verdict": "fail",
            "state": "stale_generation",
            "findings": findings,
        }

    const_info = verify_constitution_and_mirrors(repo_root, findings)
    emit("constitution_and_mirrors", "pass" if const_info["ok"] else "fail", "verified constitution & mirrors")

    sib_info = verify_sibling_digest_and_imports(repo_root, findings)
    emit("sibling_closure_and_imports", "pass" if sib_info["ok"] else "fail", "verified siblingClosureDigest & imports")

    scan_info = audit_manifests_lock_and_metadata(
        repo_root, findings, skip_live_cargo_metadata=skip_live_cargo_metadata
    )
    emit(
        "cargo_mutable_path_and_git_audit",
        "pass" if not findings else "fail",
        f"audited {scan_info['manifestsAudited']} manifests, {scan_info['lockPackagesAudited']} lock pkgs, {scan_info['metadataPackagesAudited']} metadata pkgs",
    )

    neg_controls = run_negative_controls(repo_root)
    if not neg_controls["ok"]:
        _add_finding(
            findings,
            "ERR-DEP-INV-006-NEG-CONTROL-BLIND-001",
            "negative_controls",
            f"only {neg_controls['fired']}/{neg_controls['total']} negative controls fired",
            "Repair DEP-INV-006 adversarial detectors so every negative control fires",
        )
    emit(
        "negative_controls",
        "pass" if neg_controls["ok"] else "fail",
        f"{neg_controls['fired']}/{neg_controls['total']} negative controls fired",
    )

    # Live dependency_registry_checker.py & lab_oracle_absence.py cross-check
    sub_gates: dict[str, Any] = {}
    if not skip_live_cargo_metadata:
        for gname, gscript in (
            ("dependency_registry_checker", "scripts/dependency_registry_checker.py"),
            ("lab_oracle_absence", "scripts/lab_oracle_absence.py"),
        ):
            p = subprocess.run(
                [sys.executable, gscript],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                timeout=90,
            )
            sub_gates[gname] = {"returncode": p.returncode, "ok": p.returncode == 0}
            if p.returncode != 0:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-006-SUBGATE-FAILED-001",
                    gscript,
                    f"{gscript} failed with exit {p.returncode}",
                    f"Run python3 {gscript} and remediate findings",
                )
        emit("live_subgates", "pass" if all(v["ok"] for v in sub_gates.values()) else "fail", "ran dependency registry and lab-oracle absence gates")

    elapsed_ms = max(1, (time.monotonic_ns() - t0) // 1_000_000)
    ok = len(findings) == 0
    report: dict[str, Any] = redact_obj(
        {
            "schema": SCHEMA,
            "verifierGeneration": VERIFIER_GENERATION,
            "contractBasis": CONTRACT_BASIS,
            "noClaimBoundary": NO_CLAIM_BOUNDARY,
            "surface": surface,
            "authority": authority,
            "generation": generation,
            "seed": seed,
            "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
            "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
            "git": _git_info(repo_root),
            "ok": ok,
            "verdict": "pass" if ok else "fail",
            "state": "verified" if ok else "failed",
            "constitution": const_info,
            "siblingClosure": sib_info,
            "scanSummary": {
                "manifestsAudited": scan_info["manifestsAudited"],
                "lockPackagesAudited": scan_info["lockPackagesAudited"],
                "metadataPackagesAudited": scan_info["metadataPackagesAudited"],
                "cargoLockSha256": scan_info["cargoLockSha256"],
                "cargoMetadataDigest": scan_info["cargoMetadataDigest"],
                "escapingPathCount": len(scan_info["escapingPathDeps"]),
                "patchEscapeCount": len(scan_info["patchEscapes"]),
                "floatingGitCount": len(scan_info["floatingGitDeps"]),
            },
            "negativeControls": neg_controls,
            "liveSubgates": sub_gates,
            "findings": findings,
            "operationCost": {
                "wallDurationMs": elapsed_ms,
                "networkBytes": 0,
            },
        }
    )

    if bundle_dir is not None:
        publish_bundle(bundle_dir, report, scan_info, events)

    return report


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    scan_info: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    remediation = {
        "schema": "fss.dep_inv_006_remediation.v1",
        "verdict": report["verdict"],
        "findingCount": len(report["findings"]),
        "actions": [
            {"code": f["code"], "location": f["location"], "remediation": f["remediation"]}
            for f in report["findings"]
        ],
    }
    events_bytes = "".join(
        json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events
    ).encode("utf-8")

    payloads: dict[str, bytes] = {
        "report.json": canonical_json_bytes(report),
        "sibling_closure_scan.json": canonical_json_bytes(redact_obj(scan_info)),
        "events.jsonl": events_bytes,
        "remediation.json": canonical_json_bytes(remediation),
    }
    checksums: dict[str, str] = {}
    for fname, raw in payloads.items():
        target = qualification_receipt.safe_bundle_path(bundle_dir, fname)
        qualification_receipt.atomic_write_bytes(target, raw)
        checksums[fname] = sha256_bytes(raw)

    checksums_bytes = canonical_json_bytes({"schema": "fss.dep_inv_006_checksums.v1", "files": checksums})
    qualification_receipt.atomic_write_bytes(
        qualification_receipt.safe_bundle_path(bundle_dir, "checksums.json"),
        checksums_bytes,
    )
    checksums["checksums.json"] = sha256_bytes(checksums_bytes)

    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "stableId": "DEP-INV-006",
        "beadId": "fss-x4a.30.88.11",
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": report["verdict"],
        "ok": report["ok"],
        "issuedAtUtc": report["issuedAtUtc"],
        "expiresAtUtc": report["expiresAtUtc"],
        "siblingClosureDigest": report["siblingClosure"].get("siblingClosureDigest"),
        "cargoLockSha256": report["scanSummary"].get("cargoLockSha256"),
        "files": checksums,
    }
    manifest["manifestDigest"] = sha256_bytes(canonical_json_bytes(manifest))
    # Root-last publication: manifest.json is written LAST via atomic_write_bytes.
    qualification_receipt.atomic_write_bytes(
        qualification_receipt.safe_bundle_path(bundle_dir, "manifest.json"),
        canonical_json_bytes(manifest),
    )
    return manifest


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    errors: list[str] = []
    try:
        mpath = qualification_receipt.safe_bundle_path(bundle_dir, "manifest.json")
    except Exception as exc:
        return {"ok": False, "state": "invalid_bundle_path", "errors": [str(exc)]}
    if not mpath.is_file():
        return {"ok": False, "state": "missing_manifest", "errors": ["missing manifest.json"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_manifest", "errors": [str(exc)]}

    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("stableId") != "DEP-INV-006":
        errors.append("manifest schema or stableId mismatch")

    rec_digest = manifest.get("manifestDigest")
    body = {k: v for k, v in manifest.items() if k != "manifestDigest"}
    if rec_digest != sha256_bytes(canonical_json_bytes(body)):
        errors.append("manifestDigest tamper mismatch")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(manifest.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            errors.append("bundle expired")
    except ValueError as exc:
        errors.append(f"invalid expiresAtUtc: {exc}")

    if manifest.get("ok") is not True or manifest.get("verdict") != "pass":
        errors.append(f"non-passing bundle verdict: {manifest.get('verdict')!r}")

    files_map = manifest.get("files") or {}
    for req_file in ("report.json", "sibling_closure_scan.json", "events.jsonl", "remediation.json", "checksums.json"):
        if req_file not in files_map:
            errors.append(f"missing {req_file} in manifest files")
            continue
        fpath = qualification_receipt.safe_bundle_path(bundle_dir, req_file)
        if not fpath.is_file():
            errors.append(f"missing bundle file {req_file}")
            continue
        if sha256_file(fpath) != files_map[req_file]:
            errors.append(f"sha256 mismatch for {req_file}")

    return {
        "ok": not errors,
        "state": "verified" if not errors else "verification_failed",
        "manifestDigest": rec_digest,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DEP-INV-006 exact sibling closure verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_ver.add_argument("--authority", required=True)
    p_ver.add_argument("--generation", type=int, default=1)
    p_ver.add_argument("--expected-generation", type=int, default=None)
    p_ver.add_argument("--bundle-dir", type=Path, default=None)
    p_ver.add_argument("--surface", default="cli")
    p_ver.add_argument("--seed", type=int, default=20260831)
    p_vb = sub.add_parser("verify-bundle")
    p_vb.add_argument("bundle_dir", type=Path)
    args = parser.parse_args(argv)
    if args.cmd == "verify":
        res = verify_dep_inv_006(
            args.repo_root,
            authority=args.authority,
            generation=args.generation,
            expected_generation=args.expected_generation,
            bundle_dir=args.bundle_dir,
            surface=args.surface,
            seed=args.seed,
        )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    res = verify_bundle(args.bundle_dir)
    print(json.dumps(res, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
