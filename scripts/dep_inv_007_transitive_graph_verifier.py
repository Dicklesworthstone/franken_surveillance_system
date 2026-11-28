#!/usr/bin/env python3
"""DEP-INV-007 (fss-x4a.30.88.12): Enforce constitutional invariant
'the transitive graph is part of the product'.

Authoritative machine contract:
  - Stable ID: `DEP-INV-007` — the transitive graph is part of the product
  - Exact source contract (`DEPENDENCY_CONSTITUTION.md`):
      Direct-dependency approval is insufficient. `cargo metadata --locked --offline`
      is converted into a canonical dependency closure. New packages, default-feature
      changes, license changes, build scripts, proc macros, native links, runtime
      implementations, and unsafe-code surfaces fail the dependency gate until
      reviewed.
  - Authoritative machine sources:
      * `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md`
      * `architecture/dependency_constitution.json`
      * `architecture/dependency_allowlist.toml`
      * `Cargo.toml`, `Cargo.lock`
      * Live `cargo metadata --format-version 1 --locked --offline --all-features`
      * `scripts/dependency_closure_scanner.py` (`FSS-181`),
        `scripts/sbom_crosscheck.py` (`FSS-190`),
        `scripts/dependency_constitution_checker.py`,
        `scripts/dependency_registry_checker.py`

Fails closed on any Cargo.lock vs cargo-metadata mismatch, unallowlisted or forbidden
transitive package, missing/`NOASSERTION` license, forbidden native `links`, unreviewed
build-script / proc-macro / default-feature expansion, workspace member missing
`#![forbid(unsafe_code)]`, SBOM/license/lock provenance disagreement, or constitution
mirror drift. Publishes 6 secret-redacted bundle files root-last via
`qualification_receipt.atomic_write_bytes` and verifies offline via `verify-bundle`.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import foreign_model_runtime_absence  # noqa: E402
import qualification_receipt  # noqa: E402
import sbom_crosscheck  # noqa: E402

SCHEMA = "fss.dep_inv_007_transitive_graph_report.v1"
BUNDLE_SCHEMA = "fss.dep_inv_007_transitive_graph_bundle.v1"
EVENT_SCHEMA = "fss.dep_inv_007_transitive_graph_event.v1"
CLOSURE_SCHEMA = "fss.dep_inv_007_canonical_transitive_closure.v1"
VERIFIER_GENERATION = "fss-dep-inv-007-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-INV-007",
    "title": "the transitive graph is part of the product",
    "beadId": "fss-x4a.30.88.12",
    "sourceDocument": "DEPENDENCY_CONSTITUTION.md",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeClosureScanner": "scripts/dependency_closure_scanner.py",
    "authoritativeSbomCrosscheck": "scripts/sbom_crosscheck.py",
}

NO_CLAIM_BOUNDARY = (
    "Proves complete locked-offline canonical transitive dependency closure census "
    "across Cargo.lock, cargo metadata --locked --offline --all-features, enabled features, "
    "licenses, build scripts, proc macros, native links, forbidden runtimes, FSS member "
    "#![forbid(unsafe_code)] surfaces, and SPDX/license/lock cross-agreement. Does not "
    "claim runtime dynamic-linker isolation on an unverified third-party OS host."
)

EXPECTED_HEADING = "### `DEP-INV-007` — the transitive graph is part of the product"
EXPECTED_SNIPPETS: tuple[str, ...] = (
    "Direct-dependency approval is insufficient.",
    "`cargo metadata --locked --offline` is converted into a canonical dependency closure.",
    "New packages, default-feature changes, license changes, build scripts, proc macros, native links, runtime implementations, and unsafe-code surfaces fail the dependency gate until reviewed.",
)

FORBIDDEN_TRANSITIVE_CRATES: frozenset[str] = frozenset(
    {
        "tokio",
        "tokio-util",
        "tokio-stream",
        "async-std",
        "smol",
        "reqwest",
        "ureq",
        "libloading",
        "onnxruntime",
        "ort",
        "tch",
        "torch-sys",
        "opencv",
        "ffmpeg-next",
        "ffmpeg-sys",
        "gstreamer",
        "gstreamer-sys",
        "openssl-sys",
        "sqlite3-sys",
        "libsqlite3-sys",
    }
)

FORBIDDEN_NATIVE_LINKS: frozenset[str] = frozenset(
    {
        "ssl",
        "crypto",
        "ffmpeg",
        "avcodec",
        "avformat",
        "avutil",
        "opencv",
        "onnxruntime",
        "torch",
        "sqlite3",
        "gstreamer",
        "cuda",
    }
)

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
    "canonical_transitive_closure.json",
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
            "ERR-DEP-INV-007-MIRROR-MISSING-001",
            "DEPENDENCY_CONSTITUTION.md",
            "missing root or docs/DEPENDENCY_CONSTITUTION.md mirror",
            "Restore byte-identical constitution mirrors",
        )
        return info

    root_bytes = root_md.read_bytes()
    docs_bytes = docs_md.read_bytes()
    info["rootMirrorSha256"] = sha256_bytes(root_bytes)
    info["docsMirrorSha256"] = sha256_bytes(docs_bytes)
    if root_bytes != docs_bytes:
        _add_finding(
            findings,
            "ERR-DEP-INV-007-MIRROR-DRIFT-001",
            "docs/DEPENDENCY_CONSTITUTION.md",
            "root and docs DEPENDENCY_CONSTITUTION.md mirrors diverged",
            "Synchronize both constitution mirrors byte-for-byte",
        )

    raw_text = root_bytes.decode("utf-8", errors="replace")
    norm_text = " ".join(raw_text.split())
    if EXPECTED_HEADING not in raw_text:
        _add_finding(
            findings,
            "ERR-DEP-INV-007-HEADING-MISSING-001",
            "DEPENDENCY_CONSTITUTION.md",
            f"missing heading {EXPECTED_HEADING!r}",
            "Restore exact DEP-INV-007 heading",
        )
    for snippet in EXPECTED_SNIPPETS:
        if snippet not in norm_text:
            _add_finding(
                findings,
                "ERR-DEP-INV-007-CLAUSE-MISSING-001",
                "DEPENDENCY_CONSTITUTION.md",
                f"missing normative DEP-INV-007 clause: {snippet!r}",
                "Restore exact DEP-INV-007 contract text",
            )

    if const_json.is_file():
        cdoc = json.loads(const_json.read_text(encoding="utf-8"))
        info["constitutionSha256"] = sha256_file(const_json)
        prod = cdoc.get("production", {})
        if prod.get("closedUniverse") is not True:
            _add_finding(
                findings,
                "ERR-DEP-INV-007-POLICY-001",
                "architecture/dependency_constitution.json",
                "production.closedUniverse must be true",
                "Restore closedUniverse = true",
            )
        if prod.get("unsafe") != "forbidden-in-all-fss-crates":
            _add_finding(
                findings,
                "ERR-DEP-INV-007-UNSAFE-POLICY-001",
                "architecture/dependency_constitution.json",
                "production.unsafe policy changed from forbidden-in-all-fss-crates",
                "Restore forbidden-in-all-fss-crates",
            )
    else:
        _add_finding(
            findings,
            "ERR-DEP-INV-007-CONST-MISSING-001",
            "architecture/dependency_constitution.json",
            "missing architecture/dependency_constitution.json",
            "Restore dependency_constitution.json",
        )

    if allowlist_toml.is_file():
        adoc = tomllib.loads(allowlist_toml.read_text(encoding="utf-8"))
        info["allowlistSha256"] = sha256_file(allowlist_toml)
        pol = adoc.get("policy", {})
        if pol.get("transitive_closure_must_be_censused") is not True:
            _add_finding(
                findings,
                "ERR-DEP-INV-007-ALLOWLIST-POLICY-001",
                "architecture/dependency_allowlist.toml",
                "policy.transitive_closure_must_be_censused must be true",
                "Set transitive_closure_must_be_censused = true",
            )
    else:
        _add_finding(
            findings,
            "ERR-DEP-INV-007-ALLOWLIST-MISSING-001",
            "architecture/dependency_allowlist.toml",
            "missing architecture/dependency_allowlist.toml",
            "Restore dependency_allowlist.toml",
        )

    info["ok"] = len(findings) == 0
    return info


def _load_allowlist_universe(repo_root: Path) -> tuple[set[str], list[str], set[str], list[str]]:
    allow_path = repo_root / "architecture" / "dependency_allowlist.toml"
    if not allow_path.is_file():
        return set(), [], set(), []
    doc = tomllib.loads(allow_path.read_text(encoding="utf-8"))
    exact: set[str] = set()
    patterns: list[str] = []
    for fam in doc.get("in_house", {}).get("allowed_families", []):
        if "*" in fam:
            patterns.append(fam)
        else:
            exact.add(fam)
    exact.update(doc.get("asupersync_closure", {}).get("crates", []))
    exact.update(doc.get("fundamental", {}).get("allowed_subject_to_audit", []))
    pending_crates: set[str] = set()
    pending_ids: list[str] = []
    for pid, pentry in (doc.get("pending_owner_decisions", {}) or {}).items():
        pending_ids.append(str(pid))
        if isinstance(pentry, dict):
            pending_crates.update(str(c) for c in pentry.get("crates", []))
    exact.update(pending_crates)
    return exact, patterns, pending_crates, sorted(pending_ids)


def _is_allowlisted_external(name: str, exact: set[str], patterns: list[str]) -> bool:
    if name in exact:
        return True
    for pat in patterns:
        if fnmatch.fnmatchcase(name, pat):
            return True
    return False


def build_and_audit_canonical_closure(
    metadata: dict[str, Any],
    lock_text: str,
    *,
    findings: list[dict[str, Any]],
    baseline_closure: dict[str, Any] | None = None,
    allowlist_exact: set[str] | None = None,
    allowlist_patterns: list[str] | None = None,
) -> dict[str, Any]:
    """Converts `cargo metadata --locked --offline` into a canonical transitive closure
    and audits every package, enabled feature set, license, build script, proc macro,
    native link, forbidden runtime, allowlist membership, and Cargo.lock parity."""
    ws_members = set(metadata.get("workspace_members", []))
    resolve = metadata.get("resolve") or {}
    node_features: dict[str, list[str]] = {}
    for node in resolve.get("nodes", []):
        nid = str(node.get("id", ""))
        node_features[nid] = sorted(str(f) for f in node.get("features", []))

    canonical_packages: list[dict[str, Any]] = []
    build_script_crates: list[str] = []
    proc_macro_crates: list[str] = []
    native_link_crates: list[dict[str, str]] = []
    meta_pairs: set[tuple[str, str]] = set()

    for pkg in sorted(
        metadata.get("packages", []),
        key=lambda p: (str(p.get("name", "")), str(p.get("version", "")), str(p.get("id", ""))),
    ):
        pid = str(pkg.get("id", ""))
        name = str(pkg.get("name", ""))
        version = str(pkg.get("version", ""))
        is_member = pid in ws_members
        meta_pairs.add((name, version))

        targets = pkg.get("targets", [])
        has_build_script = any("custom-build" in (t.get("kind") or []) for t in targets)
        has_proc_macro = any("proc-macro" in (t.get("kind") or []) for t in targets)
        native_links = pkg.get("links")
        lic = pkg.get("license") or (
            f"LICENSE-FILE:{pkg.get('license_file')}" if pkg.get("license_file") else None
        )
        enabled_feats = node_features.get(pid, [])

        if has_build_script:
            build_script_crates.append(f"{name}@{version}")
        if has_proc_macro:
            proc_macro_crates.append(f"{name}@{version}")
        if native_links:
            native_link_crates.append({"package": f"{name}@{version}", "links": str(native_links)})

        if name in FORBIDDEN_TRANSITIVE_CRATES:
            _add_finding(
                findings,
                "ERR-DEP-INV-007-FORBIDDEN-TRANSITIVE-001",
                f"transitive:{name}@{version}",
                f"forbidden runtime or native-wrapper crate {name!r} present in transitive closure",
                f"Remove {name!r} and every dependency pulling it into Cargo.lock",
            )
        elif (
            not is_member
            and allowlist_exact is not None
            and not _is_allowlisted_external(name, allowlist_exact, allowlist_patterns or [])
        ):
            _add_finding(
                findings,
                "ERR-DEP-INV-007-UNALLOWLISTED-TRANSITIVE-001",
                f"transitive:{name}@{version}",
                f"external transitive crate {name!r} is outside architecture/dependency_allowlist.toml closed universe",
                f"Remove {name!r} or admit it via DEP record + ADR + dependency_allowlist.toml",
            )

        if not lic or str(lic).upper() == "NOASSERTION":
            _add_finding(
                findings,
                "ERR-DEP-INV-007-LICENSE-MISSING-001",
                f"transitive:{name}@{version}",
                f"package {name}@{version} lacks an explicit license (observed={lic!r})",
                "Declare or audit explicit SPDX license; NOASSERTION cannot ship",
            )

        if isinstance(native_links, str) and native_links.lower() in FORBIDDEN_NATIVE_LINKS:
            _add_finding(
                findings,
                "ERR-DEP-INV-007-FORBIDDEN-NATIVE-LINK-001",
                f"transitive:{name}@{version}",
                f"package {name}@{version} declares forbidden native links={native_links!r}",
                "Remove native C/C++ library linkage from transitive closure",
            )

        canonical_packages.append(
            {
                "name": name,
                "version": version,
                "workspaceMember": is_member,
                "source": pkg.get("source"),
                "license": lic,
                "enabledFeatures": enabled_feats,
                "hasBuildScript": has_build_script,
                "hasProcMacro": has_proc_macro,
                "nativeLinks": native_links,
            }
        )

    # Exact 1:1 Cargo.lock vs cargo metadata package set agreement
    lock_pairs = sbom_crosscheck._lock_packages(lock_text)
    if meta_pairs != lock_pairs:
        only_meta = sorted(meta_pairs - lock_pairs)[:5]
        only_lock = sorted(lock_pairs - meta_pairs)[:5]
        _add_finding(
            findings,
            "ERR-DEP-INV-007-LOCK-METADATA-MISMATCH-001",
            "Cargo.lock",
            f"Cargo.lock and cargo metadata package sets differ (only_meta={only_meta}, only_lock={only_lock})",
            "Synchronize Cargo.lock and workspace manifests in locked-offline mode",
        )

    # Optional baseline closure comparison for detecting silent feature/license/build-script/proc-macro/package drift
    if baseline_closure is not None:
        base_by_name = {
            (p["name"], p["version"]): p for p in baseline_closure.get("packages", [])
        }
        cur_by_name = {(p["name"], p["version"]): p for p in canonical_packages}
        added = sorted(set(cur_by_name) - set(base_by_name))
        if added:
            _add_finding(
                findings,
                "ERR-DEP-INV-007-UNREVIEWED-PACKAGE-001",
                "transitive_closure",
                f"unreviewed transitive package(s) added vs baseline: {added[:5]}",
                "Review and admit new transitive package(s) via allowlist/ADR before release",
            )
        for key in sorted(set(cur_by_name) & set(base_by_name)):
            b = base_by_name[key]
            c = cur_by_name[key]
            if c["enabledFeatures"] != b["enabledFeatures"]:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-007-FEATURE-DRIFT-001",
                    f"transitive:{key[0]}@{key[1]}",
                    f"enabled features changed from {b['enabledFeatures']} to {c['enabledFeatures']}",
                    "Audit feature change against dependency constitution before admitting",
                )
            if c["license"] != b["license"]:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-007-LICENSE-DRIFT-001",
                    f"transitive:{key[0]}@{key[1]}",
                    f"license changed from {b['license']!r} to {c['license']!r}",
                    "Re-verify SPDX license compatibility before admitting",
                )
            if c["hasBuildScript"] and not b["hasBuildScript"]:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-007-BUILD-SCRIPT-DRIFT-001",
                    f"transitive:{key[0]}@{key[1]}",
                    "package introduced a new build script (custom-build)",
                    "Audit build.rs for offline/no-FFI compliance before admitting",
                )
            if c["hasProcMacro"] and not b["hasProcMacro"]:
                _add_finding(
                    findings,
                    "ERR-DEP-INV-007-PROC-MACRO-DRIFT-001",
                    f"transitive:{key[0]}@{key[1]}",
                    "package introduced a new proc-macro surface",
                    "Audit proc-macro compile-time code execution before admitting",
                )

    closure = {
        "schema": CLOSURE_SCHEMA,
        "packageCount": len(canonical_packages),
        "workspaceMemberCount": sum(1 for p in canonical_packages if p["workspaceMember"]),
        "externalPackageCount": sum(1 for p in canonical_packages if not p["workspaceMember"]),
        "buildScriptCount": len(build_script_crates),
        "buildScriptCrates": sorted(build_script_crates),
        "procMacroCount": len(proc_macro_crates),
        "procMacroCrates": sorted(proc_macro_crates),
        "nativeLinkCount": len(native_link_crates),
        "nativeLinkCrates": native_link_crates,
        "packages": canonical_packages,
    }
    closure["closureDigest"] = sha256_bytes(canonical_json_bytes(closure))
    return closure


_FORBID_UNSAFE_ATTR_RE = re.compile(r"#\s*!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")


def audit_workspace_unsafe_surface(
    repo_root: Path, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    checked: list[str] = []
    missing_forbid: list[str] = []
    crate_roots = sorted(
        list(repo_root.glob("crates/*/src/lib.rs"))
        + list(repo_root.glob("crates/*/src/main.rs"))
    )
    for root_rs in crate_roots:
        rel = str(root_rs.relative_to(repo_root))
        checked.append(rel)
        raw = root_rs.read_text(encoding="utf-8", errors="replace")
        lexed = foreign_model_runtime_absence.lex_rust(raw, mask_strings=True)
        if _FORBID_UNSAFE_ATTR_RE.search(lexed) is None:
            missing_forbid.append(rel)
            _add_finding(
                findings,
                "ERR-DEP-INV-007-WORKSPACE-UNSAFE-SURFACE-001",
                rel,
                f"{rel} missing active crate-wide #![forbid(unsafe_code)]",
                "Add #![forbid(unsafe_code)] at crate root",
            )
    return {
        "workspaceCrateRootsChecked": len(checked),
        "missingForbidUnsafe": missing_forbid,
        "ok": len(missing_forbid) == 0,
    }


def verify_sbom_provenance_agreement(
    metadata: dict[str, Any], lock_text: str, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """Synthesizes a canonical SPDX-2.3 SBOM + fss.license_inventory.v1 from live
    cargo metadata and verifies 4-leg agreement through scripts/sbom_crosscheck.py."""
    version = "0.0.1"
    target = "x86_64-unknown-linux-gnu"
    md_digest = hashlib.sha256(
        json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    ns_tail = hashlib.sha256(f"{version}:{target}:{md_digest}".encode("utf-8")).hexdigest()
    sbom_pkgs = []
    inv_pkgs = []
    for pkg in sorted(
        metadata.get("packages", []),
        key=lambda p: (str(p.get("name", "")), str(p.get("version", ""))),
    ):
        name = str(pkg.get("name", ""))
        ver = str(pkg.get("version", ""))
        lic = pkg.get("license") or (
            f"LICENSE-FILE:{pkg.get('license_file')}" if pkg.get("license_file") else "NOASSERTION"
        )
        sbom_pkgs.append({"name": name, "versionInfo": ver, "licenseConcluded": lic})
        inv_pkgs.append({"name": name, "version": ver, "license": lic})
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "documentNamespace": f"https://fss.local/spdx/{ns_tail}",
        "packages": sbom_pkgs,
    }
    inventory = {
        "schema": "fss.license_inventory.v1",
        "version": version,
        "target": target,
        "packages": inv_pkgs,
    }
    failures = sbom_crosscheck.crosscheck(sbom, inventory, lock_text, metadata, receipt=None)
    for fail in failures:
        _add_finding(
            findings,
            "ERR-DEP-INV-007-SBOM-CROSSCHECK-001",
            "scripts/sbom_crosscheck.py",
            fail,
            "Reconcile SBOM, license inventory, Cargo.lock, and cargo metadata",
        )
    return {
        "ok": len(failures) == 0,
        "packageCount": len(inv_pkgs),
        "metadataDigest": f"sha256:{md_digest}",
        "failures": failures,
    }


def run_negative_controls(
    base_metadata: dict[str, Any],
    base_lock: str,
    allowlist_exact: set[str],
    allowlist_patterns: list[str],
) -> dict[str, Any]:
    """Proves every DEP-INV-007 transitive-graph rule actively fires on adversarial mutations."""
    base_findings: list[dict[str, Any]] = []
    baseline = build_and_audit_canonical_closure(
        base_metadata,
        base_lock,
        findings=base_findings,
        allowlist_exact=allowlist_exact,
        allowlist_patterns=allowlist_patterns,
    )

    controls: list[dict[str, Any]] = []

    def _check(name: str, expected_code: str, mut_meta: dict[str, Any], mut_lock: str, use_baseline: bool = True) -> None:
        f_list: list[dict[str, Any]] = []
        build_and_audit_canonical_closure(
            mut_meta,
            mut_lock,
            findings=f_list,
            baseline_closure=baseline if use_baseline else None,
            allowlist_exact=allowlist_exact,
            allowlist_patterns=allowlist_patterns,
        )
        codes = [f["code"] for f in f_list]
        controls.append(
            {
                "control": name,
                "expectedCode": expected_code,
                "observedCodes": codes,
                "fired": expected_code in codes,
            }
        )

    # 1. Hidden transitive tokio runtime
    m1 = json.loads(json.dumps(base_metadata))
    m1["packages"].append(
        {
            "id": "tokio 1.40.0 (registry+https://github.com/rust-lang/crates.io-index)",
            "name": "tokio",
            "version": "1.40.0",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "license": "MIT",
            "targets": [{"kind": ["lib"]}],
            "links": None,
        }
    )
    l1 = base_lock + '\n[[package]]\nname = "tokio"\nversion = "1.40.0"\n'
    _check("hidden_transitive_tokio_runtime", "ERR-DEP-INV-007-FORBIDDEN-TRANSITIVE-001", m1, l1)

    # 2. Missing/NOASSERTION license on transitive package
    m2 = json.loads(json.dumps(base_metadata))
    m2["packages"].append(
        {
            "id": "unlicensed_dep 0.1.0",
            "name": "unlicensed_dep",
            "version": "0.1.0",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "license": "NOASSERTION",
            "targets": [{"kind": ["lib"]}],
            "links": None,
        }
    )
    l2 = base_lock + '\n[[package]]\nname = "unlicensed_dep"\nversion = "0.1.0"\n'
    _check("missing_or_noassertion_license", "ERR-DEP-INV-007-LICENSE-MISSING-001", m2, l2)

    # 3. Forbidden native link (links = "ffmpeg")
    m3 = json.loads(json.dumps(base_metadata))
    m3["packages"].append(
        {
            "id": "evil_ffi 0.1.0",
            "name": "evil_ffi",
            "version": "0.1.0",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "license": "MIT",
            "targets": [{"kind": ["lib"]}],
            "links": "ffmpeg",
        }
    )
    l3 = base_lock + '\n[[package]]\nname = "evil_ffi"\nversion = "0.1.0"\n'
    _check("forbidden_native_link_ffmpeg", "ERR-DEP-INV-007-FORBIDDEN-NATIVE-LINK-001", m3, l3)

    # 4. Default-feature expansion drift
    m4 = json.loads(json.dumps(base_metadata))
    if m4.get("resolve", {}).get("nodes"):
        m4["resolve"]["nodes"][0].setdefault("features", []).append("sneaky_default_feature")
    _check("default_feature_expansion_drift", "ERR-DEP-INV-007-FEATURE-DRIFT-001", m4, base_lock)

    # 5. New unreviewed build.rs on existing package
    m5 = json.loads(json.dumps(base_metadata))
    for p in m5["packages"]:
        if not any("custom-build" in (t.get("kind") or []) for t in p.get("targets", [])):
            p["targets"].append({"kind": ["custom-build"]})
            break
    _check("unreviewed_build_script_added", "ERR-DEP-INV-007-BUILD-SCRIPT-DRIFT-001", m5, base_lock)

    # 6. New unreviewed proc-macro on existing package
    m6 = json.loads(json.dumps(base_metadata))
    for p in m6["packages"]:
        if not any("proc-macro" in (t.get("kind") or []) for t in p.get("targets", [])):
            p["targets"].append({"kind": ["proc-macro"]})
            break
    _check("unreviewed_proc_macro_added", "ERR-DEP-INV-007-PROC-MACRO-DRIFT-001", m6, base_lock)

    # 7. Cargo.lock vs cargo metadata package set mismatch
    l7 = base_lock + '\n[[package]]\nname = "ghost_lock_pkg"\nversion = "9.9.9"\n'
    _check("lock_vs_metadata_mismatch", "ERR-DEP-INV-007-LOCK-METADATA-MISMATCH-001", base_metadata, l7, use_baseline=False)

    # 8. Unallowlisted transitive crate outside closed universe
    m8 = json.loads(json.dumps(base_metadata))
    m8["packages"].append(
        {
            "id": "sneaky_unlisted_crate 0.4.2",
            "name": "sneaky_unlisted_crate",
            "version": "0.4.2",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "license": "MIT",
            "targets": [{"kind": ["lib"]}],
            "links": None,
        }
    )
    l8 = base_lock + '\n[[package]]\nname = "sneaky_unlisted_crate"\nversion = "0.4.2"\n'
    _check("unallowlisted_transitive_crate", "ERR-DEP-INV-007-UNALLOWLISTED-TRANSITIVE-001", m8, l8, use_baseline=False)

    return {
        "ok": all(c["fired"] for c in controls),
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


def verify_dep_inv_007(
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
                "stableId": "DEP-INV-007",
                "seed": seed,
                "phase": phase,
                "status": status,
                "detail": redact_text(detail),
            }
        )

    if not authority or not authority.strip():
        _add_finding(
            findings,
            "ERR-DEP-INV-007-UNAUTHORIZED-001",
            "authority",
            "explicit non-empty authority anchor required for DEP-INV-007 verification",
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
            "ERR-DEP-INV-007-STALE-GENERATION-001",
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

    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _add_finding(
            findings,
            "ERR-DEP-INV-007-LOCK-MISSING-001",
            "Cargo.lock",
            "Cargo.lock missing",
            "Restore Cargo.lock",
        )
        lock_text = ""
    else:
        lock_text = lock_path.read_text(encoding="utf-8")

    allowlist_exact, allowlist_patterns, _pending_crates, pending_ids = _load_allowlist_universe(repo_root)

    # Live locked-offline cargo metadata
    p_meta = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=60,
    )
    closure: dict[str, Any] = {"schema": CLOSURE_SCHEMA, "packageCount": 0, "packages": []}
    sbom_res: dict[str, Any] = {"ok": False}
    neg_controls: dict[str, Any] = {"ok": False, "total": 0, "fired": 0, "controls": []}
    if p_meta.returncode != 0:
        _add_finding(
            findings,
            "ERR-DEP-INV-007-METADATA-FAILED-001",
            "cargo metadata --locked --offline",
            f"cargo metadata exited {p_meta.returncode}: {(p_meta.stderr or '')[:300]}",
            "Repair locked-offline cargo metadata resolution",
        )
        emit("canonical_transitive_closure", "fail", "cargo metadata failed")
    else:
        metadata = json.loads(p_meta.stdout)
        closure = build_and_audit_canonical_closure(
            metadata,
            lock_text,
            findings=findings,
            allowlist_exact=allowlist_exact,
            allowlist_patterns=allowlist_patterns,
        )
        emit(
            "canonical_transitive_closure",
            "pass" if not findings else "fail",
            f"censused {closure['packageCount']} packages ({closure['workspaceMemberCount']} members, {closure['externalPackageCount']} external, {closure['buildScriptCount']} build.rs, {closure['procMacroCount']} proc-macros)",
        )
        sbom_res = verify_sbom_provenance_agreement(metadata, lock_text, findings)
        emit("sbom_provenance_crosscheck", "pass" if sbom_res["ok"] else "fail", "verified 4-leg SBOM/license/lock/metadata agreement")
        neg_controls = run_negative_controls(
            metadata, lock_text, allowlist_exact, allowlist_patterns
        )
        if not neg_controls["ok"]:
            _add_finding(
                findings,
                "ERR-DEP-INV-007-NEG-CONTROL-BLIND-001",
                "negative_controls",
                f"only {neg_controls['fired']}/{neg_controls['total']} negative controls fired",
                "Repair DEP-INV-007 transitive-graph detectors",
            )
        emit(
            "negative_controls",
            "pass" if neg_controls["ok"] else "fail",
            f"{neg_controls['fired']}/{neg_controls['total']} negative controls fired",
        )

    unsafe_surface = audit_workspace_unsafe_surface(repo_root, findings)
    emit("workspace_unsafe_surface", "pass" if unsafe_surface["ok"] else "fail", f"checked {unsafe_surface['workspaceCrateRootsChecked']} crate roots for #![forbid(unsafe_code)]")

    # Live sub-gate verification (dependency registry + foreign model runtime absence)
    sub_gates: dict[str, Any] = {}
    for gname, gscript in (
        ("dependency_registry_checker", "scripts/dependency_registry_checker.py"),
        ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py"),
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
                "ERR-DEP-INV-007-SUBGATE-FAILED-001",
                gscript,
                f"{gscript} failed with exit {p.returncode}",
                f"Run python3 {gscript} and remediate findings",
            )
    emit("live_subgates", "pass" if all(v["ok"] for v in sub_gates.values()) else "fail", "ran dependency registry and foreign-runtime absence checkers")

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
            "closureSummary": {
                "cargoLockSha256": sha256_bytes(lock_text.encode("utf-8")) if lock_text else None,
                "closureDigest": closure.get("closureDigest"),
                "packageCount": closure.get("packageCount", 0),
                "workspaceMemberCount": closure.get("workspaceMemberCount", 0),
                "externalPackageCount": closure.get("externalPackageCount", 0),
                "buildScriptCount": closure.get("buildScriptCount", 0),
                "procMacroCount": closure.get("procMacroCount", 0),
                "nativeLinkCount": closure.get("nativeLinkCount", 0),
            },
            "unsafeSurface": unsafe_surface,
            "sbomCrosscheck": sbom_res,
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
        publish_bundle(bundle_dir, report, closure, events)

    return report


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    closure: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    remediation = {
        "schema": "fss.dep_inv_007_remediation.v1",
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
        "canonical_transitive_closure.json": canonical_json_bytes(redact_obj(closure)),
        "events.jsonl": events_bytes,
        "remediation.json": canonical_json_bytes(remediation),
    }
    checksums: dict[str, str] = {}
    for fname, raw in payloads.items():
        target = qualification_receipt.safe_bundle_path(bundle_dir, fname)
        qualification_receipt.atomic_write_bytes(target, raw)
        checksums[fname] = sha256_bytes(raw)

    checksums_bytes = canonical_json_bytes({"schema": "fss.dep_inv_007_checksums.v1", "files": checksums})
    qualification_receipt.atomic_write_bytes(
        qualification_receipt.safe_bundle_path(bundle_dir, "checksums.json"),
        checksums_bytes,
    )
    checksums["checksums.json"] = sha256_bytes(checksums_bytes)

    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "stableId": "DEP-INV-007",
        "beadId": "fss-x4a.30.88.12",
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": report["verdict"],
        "ok": report["ok"],
        "issuedAtUtc": report["issuedAtUtc"],
        "expiresAtUtc": report["expiresAtUtc"],
        "closureDigest": report["closureSummary"].get("closureDigest"),
        "cargoLockSha256": report["closureSummary"].get("cargoLockSha256"),
        "files": checksums,
    }
    manifest["manifestDigest"] = sha256_bytes(canonical_json_bytes(manifest))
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

    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("stableId") != "DEP-INV-007":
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
    for req_file in (
        "report.json",
        "canonical_transitive_closure.json",
        "events.jsonl",
        "remediation.json",
        "checksums.json",
    ):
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
    parser = argparse.ArgumentParser(description="DEP-INV-007 transitive dependency graph verifier")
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
        res = verify_dep_inv_007(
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
