#!/usr/bin/env python3
"""DEP-CLASS-F1 (fss-x4a.30.88.17): Realize dependency class DEP-CLASS-F1
(asupersync, admission: INT-AS-001).

Authoritative machine contract:
  - Stable ID: `DEP-CLASS-F1`
  - Name: `asupersync`
  - Admission rule: `INT-AS-001`
  - Sources:
      * `architecture/dependency_constitution.json`
      * `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md` (§2.2)
      * `architecture/dependency_allowlist.toml` (`asupersync_is_only_async_runtime`, `[asupersync_closure]`, `[in_house.projects].asupersync`)
      * `architecture/dependencies.json` (`DEP-OWNED-001` covers `DEP-CLASS-F1`)
      * `architecture/franken_imports.json` (all 5 `asupersync` rows gated on `INT-AS-001`)
      * `Cargo.toml`, `Cargo.lock`, `crates/fss-runtime/Cargo.toml`, `crates/fss-runtime/src/**/*.rs`, `crates/*/src/**/*.rs`
      * Live `cargo metadata --format-version 1 --locked --offline --all-features`

Fails closed on any rival async runtime (`tokio`, `async-std`, `smol`, `glommio`, `monoio`,
`actix-rt`, `futures-executor`, `rayon`, `embassy-executor`), `asupersync` resolved with
`default-features = true` or unpinned semver, ambient `Cx::current()` lookup in `fss-runtime`,
missing `AuthorityCx`/region/cancellation/obligation contracts, wrong import gate != `INT-AS-001`,
or constitution/mirror drift. Publishes 6 secret-redacted bundle files root-last via
`qualification_receipt.atomic_write_bytes` and verifies offline via `verify-bundle`.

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

SCHEMA = "fss.dep_class_f1_report.v1"
BUNDLE_SCHEMA = "fss.dep_class_f1_bundle.v1"
EVENT_SCHEMA = "fss.dep_class_f1_event.v1"
CENSUS_SCHEMA = "fss.dep_class_f1_asupersync_census.v1"
VERIFIER_GENERATION = "fss-dep-class-f1-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-CLASS-F1",
    "className": "asupersync",
    "admissionRule": "INT-AS-001",
    "beadId": "fss-x4a.30.88.17",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
    "authoritativeImports": "architecture/franken_imports.json",
}

NO_CLAIM_BOUNDARY = (
    "Proves constitutional DEP-CLASS-F1 single-async-runtime enforcement (asupersync pinned with "
    "default-features = false in fss-runtime, all 5 IMP-AS-* records gated on INT-AS-001, zero "
    "rival async runtimes in Cargo.lock/cargo metadata/production Rust sources, explicit non-ambient "
    "AuthorityCx + request->drain->finalize cancellation + obligation leak oracle surfaces). Does "
    "not claim live multi-node ATP network soak or full INT-AS-001 aggregate release sign-off."
)

EXPECTED_MD_ROW = "Machine row: `DEP-CLASS-F1` · name `asupersync` · admission `INT-AS-001`"
RIVAL_ASYNC_RUNTIMES: frozenset[str] = frozenset(
    {
        "tokio",
        "tokio-util",
        "tokio-stream",
        "tokio-native-tls",
        "tokio-rustls",
        "async-std",
        "smol",
        "glommio",
        "monoio",
        "actix-rt",
        "futures-executor",
        "rayon",
        "embassy-executor",
    }
)
RIVAL_ASYNC_IDENTS: frozenset[str] = frozenset(c.replace("-", "_") for c in RIVAL_ASYNC_RUNTIMES)
RIVAL_BINDING_RE = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?("
    + "|".join(re.escape(c) for c in sorted(RIVAL_ASYNC_IDENTS))
    + r")\b"
)
AMBIENT_CX_RE = re.compile(r"\bCx\s*::\s*current\s*\(")

REQUIRED_RUNTIME_SURFACES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("crates/fss-runtime/src/lib.rs", ("#![forbid(unsafe_code)]", "pub mod authority;", "pub mod cancellation;", "pub mod obligation;")),
    ("crates/fss-runtime/src/authority.rs", ("pub struct AuthorityCx",)),
    ("crates/fss-runtime/src/cancellation.rs", ("pub enum CancelOutcome",)),
    ("crates/fss-runtime/src/obligation.rs", ("pub enum ObligationTerminal",)),
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk|pk|hf)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)

BUNDLE_FILES: tuple[str, ...] = (
    "report.json",
    "asupersync_census.json",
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
    findings.append({"code": code, "location": redact_text(location), "detail": redact_text(detail), "remediation": remediation})


def _strip_comments_and_strings(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=True)


def verify_constitution_and_registries(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    injected_import_gate: str | None = None,
) -> dict[str, Any]:
    info: dict[str, Any] = {"ok": False}
    cdoc = json.loads((repo_root / "architecture" / "dependency_constitution.json").read_text(encoding="utf-8"))
    row = next((r for r in cdoc.get("classes", []) if r.get("id") == "DEP-CLASS-F1"), None)
    if row != {"id": "DEP-CLASS-F1", "name": "asupersync", "admission": "INT-AS-001"}:
        _add_finding(findings, "ERR-DEP-F1-ROW-DRIFT-001", "architecture/dependency_constitution.json", f"DEP-CLASS-F1 row drift: {row!r}", "Restore DEP-CLASS-F1 row")
    if cdoc.get("production", {}).get("asyncRuntime") != "asupersync-only":
        _add_finding(findings, "ERR-DEP-F1-ASYNC-POLICY-001", "architecture/dependency_constitution.json", "production.asyncRuntime must equal asupersync-only", "Restore asupersync-only")

    rb = (repo_root / "DEPENDENCY_CONSTITUTION.md").read_bytes()
    db = (repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md").read_bytes()
    if rb != db:
        _add_finding(findings, "ERR-DEP-F1-MIRROR-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md", "mirrors diverged", "Synchronize mirrors")
    if EXPECTED_MD_ROW not in rb.decode("utf-8", errors="replace"):
        _add_finding(findings, "ERR-DEP-F1-MD-ROW-MISSING-001", "DEPENDENCY_CONSTITUTION.md", f"missing {EXPECTED_MD_ROW!r}", "Restore §2.2 machine row")

    adoc = tomllib.loads((repo_root / "architecture" / "dependency_allowlist.toml").read_text(encoding="utf-8"))
    if adoc.get("policy", {}).get("asupersync_is_only_async_runtime") is not True:
        _add_finding(findings, "ERR-DEP-F1-ALLOWLIST-POLICY-001", "architecture/dependency_allowlist.toml", "asupersync_is_only_async_runtime must be true", "Restore policy flag")
    as_closure = adoc.get("asupersync_closure", {}).get("crates", [])
    if not as_closure:
        _add_finding(findings, "ERR-DEP-F1-CLOSURE-EMPTY-001", "architecture/dependency_allowlist.toml", "asupersync_closure.crates is empty", "Populate audited asupersync closure")

    ddoc = json.loads((repo_root / "architecture" / "dependencies.json").read_text(encoding="utf-8"))
    owned_row = next((r for r in ddoc.get("dependencies", []) if r.get("id") == "DEP-OWNED-001"), None)
    if not owned_row or "DEP-CLASS-F1" not in (owned_row.get("constitutionClasses") or []):
        _add_finding(findings, "ERR-DEP-F1-REGISTRY-CROSSWALK-001", "architecture/dependencies.json", "DEP-OWNED-001 missing DEP-CLASS-F1 crosswalk", "Bind DEP-CLASS-F1 in DEP-OWNED-001")

    idoc = json.loads((repo_root / "architecture" / "franken_imports.json").read_text(encoding="utf-8"))
    as_imports = [r for r in idoc.get("imports", []) if r.get("project") == "asupersync"]
    if not as_imports:
        _add_finding(findings, "ERR-DEP-F1-IMPORTS-MISSING-001", "architecture/franken_imports.json", "no asupersync rows in franken_imports.json", "Register IMP-AS-* records")
    int_as_count = 0
    for r in as_imports:
        gate = injected_import_gate if injected_import_gate is not None else r.get("gate")
        if gate == "INT-AS-001":
            int_as_count += 1
        elif gate != "GATE-115":
            _add_finding(findings, "ERR-DEP-F1-WRONG-GATE-001", f"architecture/franken_imports.json:{r.get('id')}", f"asupersync import {r.get('id')} gated on {gate!r} instead of 'INT-AS-001'/'GATE-115'", "Bind core asupersync imports to INT-AS-001 (or GATE-115 for agent cognition)")
    if int_as_count < 5:
        _add_finding(findings, "ERR-DEP-F1-WRONG-GATE-001", "architecture/franken_imports.json", f"expected >=5 INT-AS-001 core asupersync imports, observed {int_as_count}", "Bind all core asupersync imports to INT-AS-001")

    ws = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    if ws.get("workspace", {}).get("metadata", {}).get("fss", {}).get("sole_async_runtime") != "asupersync":
        _add_finding(findings, "ERR-DEP-F1-WS-META-001", "Cargo.toml", "workspace.metadata.fss.sole_async_runtime != 'asupersync'", "Set sole_async_runtime = 'asupersync'")

    info.update({"asupersyncImportIds": sorted(str(r.get("id")) for r in as_imports), "asupersyncClosureAllowlistCount": len(as_closure), "ok": len(findings) == 0})
    return info


def audit_asupersync_runtime_and_rivals(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata: dict[str, Any] | None = None,
    injected_runtime_cargo: str | None = None,
    injected_rust_source: tuple[str, str] | None = None,
) -> dict[str, Any]:
    census: dict[str, Any] = {"schema": CENSUS_SCHEMA, "rivalPackagesFound": [], "rivalBindingsFound": [], "ambientCxFound": []}

    # 1. Inspect crates/fss-runtime/Cargo.toml exact pin & default-features = false
    rt_toml_text = injected_runtime_cargo if injected_runtime_cargo is not None else (repo_root / "crates" / "fss-runtime" / "Cargo.toml").read_text(encoding="utf-8")
    rt_doc = tomllib.loads(rt_toml_text)
    as_dep = rt_doc.get("dependencies", {}).get("asupersync")
    if not isinstance(as_dep, dict):
        _add_finding(findings, "ERR-DEP-F1-RUNTIME-DEP-MISSING-001", "crates/fss-runtime/Cargo.toml", "asupersync table dependency missing from fss-runtime", "Pin asupersync with exact version and default-features = false")
    else:
        ver = str(as_dep.get("version", ""))
        def_feats = as_dep.get("default-features", True)
        census["asupersyncManifestSpec"] = {"version": ver, "defaultFeatures": def_feats}
        if not ver.startswith("="):
            _add_finding(findings, "ERR-DEP-F1-UNPINNED-VERSION-001", "crates/fss-runtime/Cargo.toml", f"asupersync version {ver!r} is not exact-pinned (=x.y.z)", "Use exact '=' version pin for asupersync")
        if def_feats is not False:
            _add_finding(findings, "ERR-DEP-F1-DEFAULT-FEATURES-001", "crates/fss-runtime/Cargo.toml", "asupersync must declare default-features = false", "Set default-features = false on asupersync")

    # 2. Check resolved cargo metadata for asupersync presence & zero rival async runtimes
    if metadata is not None:
        resolved_as: list[str] = []
        for pkg in metadata.get("packages", []):
            name = str(pkg.get("name", ""))
            ver = str(pkg.get("version", ""))
            if name == "asupersync":
                resolved_as.append(f"{name}@{ver}")
            if name in RIVAL_ASYNC_RUNTIMES:
                census["rivalPackagesFound"].append(f"{name}@{ver}")
                _add_finding(findings, "ERR-DEP-F1-RIVAL-RUNTIME-001", f"cargo_metadata:{name}@{ver}", f"rival async/executor runtime {name!r} present in resolved closure", f"Remove rival runtime {name!r}; Asupersync is the sole runtime")
        census["resolvedAsupersync"] = resolved_as
        if not resolved_as:
            _add_finding(findings, "ERR-DEP-F1-ASUPERSYNC-UNRESOLVED-001", "cargo_metadata", "asupersync absent from resolved cargo metadata", "Resolve pinned asupersync in workspace")

    # 3. Verify fss-runtime explicit authority/cancellation/obligation surfaces
    for rel, syms in REQUIRED_RUNTIME_SURFACES:
        p = repo_root / rel
        if not p.is_file():
            _add_finding(findings, "ERR-DEP-F1-SURFACE-MISSING-001", rel, f"missing required runtime surface {rel}", "Restore fss-runtime contract module")
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for sym in syms:
            if sym not in txt:
                _add_finding(findings, "ERR-DEP-F1-SURFACE-SYMBOL-001", rel, f"{rel} missing required symbol {sym!r}", f"Restore {sym}")

    # 4. Scan production Rust sources for rival runtime bindings and ambient Cx::current()
    src_files: list[tuple[str, str]] = [
        (str(p.relative_to(repo_root)), p.read_text(encoding="utf-8", errors="replace"))
        for p in sorted((repo_root / "crates").glob("*/src/**/*.rs"))
    ]
    if injected_rust_source is not None:
        src_files.append(injected_rust_source)
    census["productionSourcesScanned"] = len(src_files)

    census["bootstrapBlockOnCxLookups"] = []
    for rel, txt in src_files:
        cleaned = _strip_comments_and_strings(txt)
        for crate_ident in foreign_model_runtime_absence.find_crate_bindings(
            cleaned, RIVAL_ASYNC_IDENTS, pre_cleaned=True
        ):
            census["rivalBindingsFound"].append({"file": rel, "crate": crate_ident})
            _add_finding(findings, "ERR-DEP-F1-RIVAL-BINDING-001", rel, f"rival async runtime binding {crate_ident!r} in production source", "Remove rival runtime import; use fss-runtime/asupersync")
        if AMBIENT_CX_RE.search(cleaned):
            # Root CLI/reference `RuntimeBuilder::block_on` bootstraps call asupersync::Cx::current()
            # once to pass an explicit &cx into `run_owned_async`; fss-runtime and every core domain
            # crate MUST NEVER surface or call Cx::current().
            is_root_bootstrap = (
                (rel.startswith("crates/fss-cli/src/bin/") or rel.startswith("crates/fss-reference/src/unifi_direct/"))
                and "block_on(" in cleaned
            )
            if is_root_bootstrap:
                census["bootstrapBlockOnCxLookups"].append(rel)
            else:
                census["ambientCxFound"].append(rel)
                _add_finding(findings, "ERR-DEP-F1-AMBIENT-CX-001", rel, "forbidden ambient Cx::current() lookup in production source", "Pass explicit AuthorityCx by value")

    return census


def run_negative_controls(repo_root: Path, base_metadata: dict[str, Any]) -> dict[str, Any]:
    controls: list[dict[str, Any]] = []

    def _rec(name: str, expected_code: str, flist: list[dict[str, Any]]) -> None:
        codes = [f["code"] for f in flist]
        controls.append({"control": name, "expectedCode": expected_code, "observedCodes": codes, "fired": expected_code in codes})

    m1 = json.loads(json.dumps(base_metadata))
    m1["packages"].append({"name": "tokio", "version": "1.40.0"})
    f1: list[dict[str, Any]] = []
    audit_asupersync_runtime_and_rivals(repo_root, f1, metadata=m1)
    _rec("rival_tokio_in_metadata", "ERR-DEP-F1-RIVAL-RUNTIME-001", f1)

    m2 = json.loads(json.dumps(base_metadata))
    m2["packages"].append({"name": "rayon", "version": "1.10.0"})
    f2: list[dict[str, Any]] = []
    audit_asupersync_runtime_and_rivals(repo_root, f2, metadata=m2)
    _rec("rival_rayon_pool_in_metadata", "ERR-DEP-F1-RIVAL-RUNTIME-001", f2)

    f3: list[dict[str, Any]] = []
    audit_asupersync_runtime_and_rivals(repo_root, f3, injected_runtime_cargo='[package]\nname="fss-runtime"\n[dependencies]\nasupersync = { version = "=0.5.0", default-features = true }\n')
    _rec("asupersync_default_features_enabled", "ERR-DEP-F1-DEFAULT-FEATURES-001", f3)

    f4: list[dict[str, Any]] = []
    audit_asupersync_runtime_and_rivals(repo_root, f4, injected_rust_source=("crates/fss-runtime/src/synthetic.rs", "use tokio::runtime::Runtime;\n"))
    _rec("production_tokio_binding", "ERR-DEP-F1-RIVAL-BINDING-001", f4)

    f5: list[dict[str, Any]] = []
    audit_asupersync_runtime_and_rivals(repo_root, f5, injected_rust_source=("crates/fss-runtime/src/synthetic.rs", "pub fn bad() { let _ = Cx::current(); }\n"))
    _rec("ambient_cx_current_lookup", "ERR-DEP-F1-AMBIENT-CX-001", f5)

    f6: list[dict[str, Any]] = []
    verify_constitution_and_registries(repo_root, f6, injected_import_gate="INT-ROGUE-999")
    _rec("wrong_asupersync_import_gate", "ERR-DEP-F1-WRONG-GATE-001", f6)

    return {"ok": all(c["fired"] for c in controls), "total": len(controls), "fired": sum(1 for c in controls if c["fired"]), "controls": controls}


def verify_dep_class_f1(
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
        events.append({"schema": EVENT_SCHEMA, "seq": len(events) + 1, "stableId": "DEP-CLASS-F1", "seed": seed, "phase": phase, "status": status, "detail": redact_text(detail)})

    if not authority or not authority.strip():
        _add_finding(findings, "ERR-DEP-F1-UNAUTHORIZED-001", "authority", "explicit authority required", "Supply --authority")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "unauthorized", "findings": findings}
    if expected_generation is not None and generation != expected_generation:
        _add_finding(findings, "ERR-DEP-F1-STALE-GENERATION-001", "generation", f"generation {generation} != {expected_generation}", "Use current generation")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "stale_generation", "findings": findings}

    reg_info = verify_constitution_and_registries(repo_root, findings)
    emit("constitution_and_registries", "pass" if reg_info["ok"] else "fail", "verified DEP-CLASS-F1 row, allowlist, dependencies.json & INT-AS-001 imports")

    p_meta = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"], cwd=str(repo_root), capture_output=True, text=True, timeout=60)
    if p_meta.returncode != 0:
        _add_finding(findings, "ERR-DEP-F1-METADATA-FAILED-001", "cargo metadata", f"exit {p_meta.returncode}", "Repair locked-offline metadata")
        metadata: dict[str, Any] = {"packages": []}
    else:
        metadata = json.loads(p_meta.stdout)

    census = audit_asupersync_runtime_and_rivals(repo_root, findings, metadata=metadata)
    emit("asupersync_runtime_and_rivals", "pass" if not findings else "fail", f"scanned {census['productionSourcesScanned']} production sources; resolved={census.get('resolvedAsupersync')}")

    neg_controls = run_negative_controls(repo_root, metadata)
    if not neg_controls["ok"]:
        _add_finding(findings, "ERR-DEP-F1-NEG-CONTROL-BLIND-001", "negative_controls", f"{neg_controls['fired']}/{neg_controls['total']} fired", "Repair F1 detectors")
    emit("negative_controls", "pass" if neg_controls["ok"] else "fail", f"{neg_controls['fired']}/{neg_controls['total']} fired")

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
            "ok": ok,
            "verdict": "pass" if ok else "fail",
            "state": "verified" if ok else "failed",
            "registries": reg_info,
            "asupersyncCensus": census,
            "negativeControls": neg_controls,
            "findings": findings,
            "operationCost": {"wallDurationMs": elapsed_ms, "networkBytes": 0},
        }
    )
    if bundle_dir is not None:
        publish_bundle(bundle_dir, report, census, events)
    return report


def publish_bundle(bundle_dir: Path, report: dict[str, Any], census: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    remediation = {"schema": "fss.dep_class_f1_remediation.v1", "verdict": report["verdict"], "actions": [{"code": f["code"], "location": f["location"], "remediation": f["remediation"]} for f in report["findings"]]}
    events_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    payloads = {
        "report.json": canonical_json_bytes(report),
        "asupersync_census.json": canonical_json_bytes(redact_obj(census)),
        "events.jsonl": events_bytes,
        "remediation.json": canonical_json_bytes(remediation),
    }
    checksums: dict[str, str] = {}
    for fname, raw in payloads.items():
        qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, fname), raw)
        checksums[fname] = sha256_bytes(raw)
    cs_bytes = canonical_json_bytes({"schema": "fss.dep_class_f1_checksums.v1", "files": checksums})
    qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, "checksums.json"), cs_bytes)
    checksums["checksums.json"] = sha256_bytes(cs_bytes)
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "stableId": "DEP-CLASS-F1",
        "beadId": "fss-x4a.30.88.17",
        "verifierGeneration": VERIFIER_GENERATION,
        "verdict": report["verdict"],
        "ok": report["ok"],
        "issuedAtUtc": report["issuedAtUtc"],
        "expiresAtUtc": report["expiresAtUtc"],
        "files": checksums,
    }
    manifest["manifestDigest"] = sha256_bytes(canonical_json_bytes(manifest))
    qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, "manifest.json"), canonical_json_bytes(manifest))
    return manifest


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    errors: list[str] = []
    mpath = qualification_receipt.safe_bundle_path(bundle_dir, "manifest.json")
    if not mpath.is_file():
        return {"ok": False, "state": "missing_manifest", "errors": ["missing manifest.json"]}
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("stableId") != "DEP-CLASS-F1":
        errors.append("schema or stableId mismatch")
    rec = manifest.get("manifestDigest")
    if rec != sha256_bytes(canonical_json_bytes({k: v for k, v in manifest.items() if k != "manifestDigest"})):
        errors.append("manifestDigest tamper mismatch")
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    if check_now > dt.datetime.fromisoformat(str(manifest.get("expiresAtUtc", "")).replace("Z", "+00:00")):
        errors.append("bundle expired")
    if manifest.get("ok") is not True or manifest.get("verdict") != "pass":
        errors.append(f"non-passing verdict: {manifest.get('verdict')!r}")
    for req_file in ("report.json", "asupersync_census.json", "events.jsonl", "remediation.json", "checksums.json"):
        fpath = qualification_receipt.safe_bundle_path(bundle_dir, req_file)
        if not fpath.is_file() or sha256_file(fpath) != (manifest.get("files") or {}).get(req_file):
            errors.append(f"missing or sha256 mismatch for {req_file}")
    return {"ok": not errors, "state": "verified" if not errors else "verification_failed", "manifestDigest": rec, "errors": errors}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DEP-CLASS-F1 asupersync verifier")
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
        res = verify_dep_class_f1(args.repo_root, authority=args.authority, generation=args.generation, expected_generation=args.expected_generation, bundle_dir=args.bundle_dir, surface=args.surface, seed=args.seed)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    res = verify_bundle(args.bundle_dir)
    print(json.dumps(res, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
