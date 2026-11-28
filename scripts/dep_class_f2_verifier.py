#!/usr/bin/env python3
"""DEP-CLASS-F2 (fss-x4a.30.88.18): Realize dependency class DEP-CLASS-F2
(franken-suite, admission: per-mechanism-import-gate).

Authoritative machine contract:
  - Stable ID: `DEP-CLASS-F2`
  - Name: `franken-suite`
  - Admission rule: `per-mechanism-import-gate`
  - Sources:
      * `architecture/dependency_constitution.json`
      * `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md` (§2.3)
      * `architecture/dependency_allowlist.toml` (`[in_house]`, `[in_house.projects]`)
      * `architecture/dependencies.json` (`DEP-OWNED-001` covers `DEP-CLASS-F2`)
      * `architecture/franken_imports.json` (per-mechanism `IMP-*` records & `INT-*` gates)
      * `Cargo.toml`, `crates/*/Cargo.toml`, `Cargo.lock`, live `cargo metadata --locked --offline --all-features`

Fails closed on any constitution/mirror drift, `[in_house]` family-to-project mismatch,
duplicate/hollow `IMP-*` record (missing `owner`, `gate`, `substituteProhibition`,
`referenceModel`, `failureBoundary`), Python/PyO3 layer leakage (`pyo3`), unadmitted
direct Franken-suite crate lacking a registered `INT-*` import gate, or tampered/expired
bundle. Publishes 6 secret-redacted bundle files root-last via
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

import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_class_f2_report.v1"
BUNDLE_SCHEMA = "fss.dep_class_f2_bundle.v1"
EVENT_SCHEMA = "fss.dep_class_f2_event.v1"
CENSUS_SCHEMA = "fss.dep_class_f2_franken_suite_census.v1"
VERIFIER_GENERATION = "fss-dep-class-f2-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-CLASS-F2",
    "className": "franken-suite",
    "admissionRule": "per-mechanism-import-gate",
    "beadId": "fss-x4a.30.88.18",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
    "authoritativeImports": "architecture/franken_imports.json",
}

NO_CLAIM_BOUNDARY = (
    "Proves constitutional DEP-CLASS-F2 per-mechanism import-gate governance across "
    "architecture/dependency_constitution.json, architecture/dependency_allowlist.toml, "
    "architecture/dependencies.json, architecture/franken_imports.json, workspace Cargo "
    "manifests, Cargo.lock, and live locked-offline cargo metadata (including zero PyO3/Python "
    "bridge leakage). Individual sibling mechanism qualification remains owned by each INT-* gate."
)

EXPECTED_MD_ROW = "Machine row: `DEP-CLASS-F2` · name `franken-suite` · admission `per-mechanism-import-gate`"
EXPECTED_F2_PROJECTS: frozenset[str] = frozenset(
    {
        "frankensqlite",
        "frankenfs",
        "frankensearch",
        "franken_markdown",
        "frankengraphdb",
        "franken_networkx",
        "frankentorch",
        "fastmcp_rust",
        "eidetic_engine_cli",
        "frankentui",
    }
)
FORBIDDEN_BRIDGE_CRATES: frozenset[str] = frozenset({"pyo3", "pyo3-ffi", "cpython", "maturin"})

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk|pk|hf)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)

BUNDLE_FILES: tuple[str, ...] = (
    "report.json",
    "franken_suite_census.json",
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


def _add_finding(findings: list[dict[str, Any]], code: str, location: str, detail: str, remediation: str) -> None:
    findings.append({"code": code, "location": redact_text(location), "detail": redact_text(detail), "remediation": remediation})


def audit_franken_suite_governance(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata: dict[str, Any] | None = None,
    injected_imports: list[dict[str, Any]] | None = None,
    injected_extra_family: str | None = None,
    injected_direct_crate: tuple[str, str] | None = None,
) -> dict[str, Any]:
    census: dict[str, Any] = {"schema": CENSUS_SCHEMA}

    # 1. Constitution row & byte-identical mirrors
    cdoc = json.loads((repo_root / "architecture" / "dependency_constitution.json").read_text(encoding="utf-8"))
    row = next((r for r in cdoc.get("classes", []) if r.get("id") == "DEP-CLASS-F2"), None)
    if row != {"id": "DEP-CLASS-F2", "name": "franken-suite", "admission": "per-mechanism-import-gate"}:
        _add_finding(findings, "ERR-DEP-F2-ROW-DRIFT-001", "architecture/dependency_constitution.json", f"DEP-CLASS-F2 row drift: {row!r}", "Restore DEP-CLASS-F2 row")

    rb = (repo_root / "DEPENDENCY_CONSTITUTION.md").read_bytes()
    db = (repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md").read_bytes()
    if rb != db:
        _add_finding(findings, "ERR-DEP-F2-MIRROR-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md", "mirrors diverged", "Synchronize constitution mirrors")
    if EXPECTED_MD_ROW not in rb.decode("utf-8", errors="replace"):
        _add_finding(findings, "ERR-DEP-F2-MD-ROW-MISSING-001", "DEPENDENCY_CONSTITUTION.md", f"missing {EXPECTED_MD_ROW!r}", "Restore §2.3 machine row")

    # 2. Allowlist [in_house] family/project bijective mapping
    adoc = tomllib.loads((repo_root / "architecture" / "dependency_allowlist.toml").read_text(encoding="utf-8"))
    in_house = adoc.get("in_house", {})
    allowed_families = list(in_house.get("allowed_families", []))
    if injected_extra_family is not None:
        allowed_families.append(injected_extra_family)
    projects_map: dict[str, list[str]] = dict(in_house.get("projects", {}))
    proj_union = sorted(item for vals in projects_map.values() for item in vals)
    if sorted(allowed_families) != proj_union:
        _add_finding(findings, "ERR-DEP-F2-FAMILY-MISMATCH-001", "architecture/dependency_allowlist.toml", "in_house.allowed_families != union(in_house.projects)", "Reconcile allowed_families and projects")
    missing_f2 = sorted(EXPECTED_F2_PROJECTS - set(projects_map.keys()))
    if missing_f2:
        _add_finding(findings, "ERR-DEP-F2-PROJECTS-MISSING-001", "architecture/dependency_allowlist.toml", f"missing expected F2 projects: {missing_f2}", "Restore missing Franken-suite projects in allowlist")

    # 3. dependencies.json DEP-OWNED-001 crosswalk
    ddoc = json.loads((repo_root / "architecture" / "dependencies.json").read_text(encoding="utf-8"))
    owned_row = next((r for r in ddoc.get("dependencies", []) if r.get("id") == "DEP-OWNED-001"), None)
    if not owned_row or "DEP-CLASS-F2" not in (owned_row.get("constitutionClasses") or []):
        _add_finding(findings, "ERR-DEP-F2-REGISTRY-CROSSWALK-001", "architecture/dependencies.json", "DEP-OWNED-001 missing DEP-CLASS-F2 crosswalk", "Bind DEP-CLASS-F2 in DEP-OWNED-001")

    # 4. Per-mechanism import registry (`architecture/franken_imports.json`)
    idoc = json.loads((repo_root / "architecture" / "franken_imports.json").read_text(encoding="utf-8"))
    imports = injected_imports if injected_imports is not None else list(idoc.get("imports", []))
    seen_ids: set[str] = set()
    gates_by_project: dict[str, set[str]] = {}
    admitted_projects: set[str] = set()
    for rec in imports:
        rid = str(rec.get("id", ""))
        proj = str(rec.get("project", ""))
        gate = str(rec.get("gate", ""))
        if not rid or rid in seen_ids:
            _add_finding(findings, "ERR-DEP-F2-DUPLICATE-IMPORT-ID-001", "architecture/franken_imports.json", f"empty or duplicate import id {rid!r}", "Ensure unique stable IMP-* IDs")
        seen_ids.add(rid)
        if not (gate.startswith("INT-") or gate.startswith("GATE-")):
            _add_finding(findings, "ERR-DEP-F2-MISSING-GATE-001", f"architecture/franken_imports.json:{rid}", f"import {rid} lacks valid INT-*/GATE-* admission gate (observed={gate!r})", "Assign an INT-* or GATE-* integration gate")
        for req_field in ("owner", "substituteProhibition", "referenceModel", "failureBoundary", "mechanism"):
            if not str(rec.get(req_field, "")).strip():
                _add_finding(findings, "ERR-DEP-F2-HOLLOW-RECORD-001", f"architecture/franken_imports.json:{rid}", f"import {rid} missing required field {req_field!r}", f"Populate {req_field} on {rid}")
        if proj:
            gates_by_project.setdefault(proj, set()).add(gate)
            if rec.get("status") == "production-admitted":
                admitted_projects.add(proj)

    # 5. Check direct workspace dependencies on Franken-suite crates have production-admitted gates
    f2_patterns = [
        (proj, pat)
        for proj, pats in projects_map.items()
        if proj != "asupersync"
        for pat in pats
    ]
    def _collect_dep_table(mrel: str, tbl: Any) -> None:
        if not isinstance(tbl, dict):
            return
        for dep_name, dep_spec in tbl.items():
            direct_f2_deps.append((mrel, str(dep_name)))
            if isinstance(dep_spec, dict):
                pkg_alias = dep_spec.get("package")
                if isinstance(pkg_alias, str) and pkg_alias.strip() and pkg_alias != dep_name:
                    direct_f2_deps.append((mrel, pkg_alias))

    direct_f2_deps: list[tuple[str, str]] = []
    root_mf = repo_root / "Cargo.toml"
    if root_mf.is_file():
        root_doc = tomllib.loads(root_mf.read_text(encoding="utf-8"))
        _collect_dep_table(
            "Cargo.toml#workspace.dependencies",
            (root_doc.get("workspace") or {}).get("dependencies"),
        )
    for mf in sorted(repo_root.glob("crates/*/Cargo.toml")):
        mrel = str(mf.relative_to(repo_root))
        mdoc = tomllib.loads(mf.read_text(encoding="utf-8"))
        for sec in ("dependencies", "build-dependencies"):
            _collect_dep_table(mrel, mdoc.get(sec))
        for cfg_expr, cfg_tbl in (mdoc.get("target") or {}).items():
            if isinstance(cfg_tbl, dict):
                for sec in ("dependencies", "build-dependencies"):
                    _collect_dep_table(f"{mrel}#target.{cfg_expr}.{sec}", cfg_tbl.get(sec))
    if injected_direct_crate is not None:
        direct_f2_deps.append(injected_direct_crate)

    observed_f2_direct: list[dict[str, str]] = []
    for mrel, dep_name in direct_f2_deps:
        for proj, pat in f2_patterns:
            if fnmatch.fnmatch(dep_name, pat):
                observed_f2_direct.append({"manifest": mrel, "crate": dep_name, "project": proj})
                if proj not in admitted_projects:
                    _add_finding(
                        findings,
                        "ERR-DEP-F2-UNADMITTED-DIRECT-CRATE-001",
                        f"{mrel}:{dep_name}",
                        f"direct Franken-suite crate {dep_name!r} (project={proj}) lacks production-admitted INT-* gate in franken_imports.json",
                        f"Qualify {proj} through its INT-* admission gate before direct Cargo dependency",
                    )

    # 6. Check cargo metadata for zero Python/PyO3 bridge crates in production closure
    bridge_found: list[str] = []
    if metadata is not None:
        for pkg in metadata.get("packages", []):
            pname = str(pkg.get("name", ""))
            if pname in FORBIDDEN_BRIDGE_CRATES:
                bridge_found.append(f"{pname}@{pkg.get('version')}")
                _add_finding(findings, "ERR-DEP-F2-PYTHON-BRIDGE-LEAK-001", f"cargo_metadata:{pname}", f"forbidden Python/PyO3 bridge crate {pname!r} in resolved closure", "Remove Python bridge crate from production closure")

    census.update(
        {
            "f2ProjectsInAllowlist": sorted(p for p in projects_map if p != "asupersync"),
            "importRecordCount": len(imports),
            "gatesByProject": {k: sorted(v) for k, v in sorted(gates_by_project.items())},
            "productionAdmittedProjects": sorted(admitted_projects),
            "directF2DepsObserved": observed_f2_direct,
            "pythonBridgeCratesFound": bridge_found,
        }
    )
    return census


def run_negative_controls(repo_root: Path, base_metadata: dict[str, Any]) -> dict[str, Any]:
    controls: list[dict[str, Any]] = []
    idoc = json.loads((repo_root / "architecture" / "franken_imports.json").read_text(encoding="utf-8"))
    base_imports = list(idoc.get("imports", []))

    def _rec(name: str, expected_code: str, flist: list[dict[str, Any]]) -> None:
        codes = [f["code"] for f in flist]
        controls.append({"control": name, "expectedCode": expected_code, "observedCodes": codes, "fired": expected_code in codes})

    f1: list[dict[str, Any]] = []
    audit_franken_suite_governance(repo_root, f1, injected_imports=base_imports + [dict(base_imports[0])])
    _rec("duplicate_import_id", "ERR-DEP-F2-DUPLICATE-IMPORT-ID-001", f1)

    f2: list[dict[str, Any]] = []
    bad_gate = [dict(base_imports[0], gate="NO-GATE")] + base_imports[1:]
    audit_franken_suite_governance(repo_root, f2, injected_imports=bad_gate)
    _rec("missing_int_gate", "ERR-DEP-F2-MISSING-GATE-001", f2)

    f3: list[dict[str, Any]] = []
    hollow = [dict(base_imports[0], failureBoundary="")] + base_imports[1:]
    audit_franken_suite_governance(repo_root, f3, injected_imports=hollow)
    _rec("hollow_import_record", "ERR-DEP-F2-HOLLOW-RECORD-001", f3)

    f4: list[dict[str, Any]] = []
    audit_franken_suite_governance(repo_root, f4, injected_extra_family="franken_rogue-*")
    _rec("allowlist_family_project_mismatch", "ERR-DEP-F2-FAMILY-MISMATCH-001", f4)

    m5 = json.loads(json.dumps(base_metadata))
    m5["packages"].append({"name": "pyo3", "version": "0.23.0"})
    f5: list[dict[str, Any]] = []
    audit_franken_suite_governance(repo_root, f5, metadata=m5)
    _rec("pyo3_bridge_leak", "ERR-DEP-F2-PYTHON-BRIDGE-LEAK-001", f5)

    f6: list[dict[str, Any]] = []
    audit_franken_suite_governance(repo_root, f6, injected_direct_crate=("crates/fss-ledger/Cargo.toml", "fsqlite-core"))
    _rec("unadmitted_direct_franken_crate", "ERR-DEP-F2-UNADMITTED-DIRECT-CRATE-001", f6)

    return {"ok": all(c["fired"] for c in controls), "total": len(controls), "fired": sum(1 for c in controls if c["fired"]), "controls": controls}


def verify_dep_class_f2(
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
        events.append({"schema": EVENT_SCHEMA, "seq": len(events) + 1, "stableId": "DEP-CLASS-F2", "seed": seed, "phase": phase, "status": status, "detail": redact_text(detail)})

    if not authority or not authority.strip():
        _add_finding(findings, "ERR-DEP-F2-UNAUTHORIZED-001", "authority", "explicit authority required", "Supply --authority")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "unauthorized", "findings": findings}
    if expected_generation is not None and generation != expected_generation:
        _add_finding(findings, "ERR-DEP-F2-STALE-GENERATION-001", "generation", f"generation {generation} != {expected_generation}", "Use current generation")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "stale_generation", "findings": findings}

    p_meta = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"], cwd=str(repo_root), capture_output=True, text=True, timeout=60)
    metadata = json.loads(p_meta.stdout) if p_meta.returncode == 0 else {"packages": []}
    if p_meta.returncode != 0:
        _add_finding(findings, "ERR-DEP-F2-METADATA-FAILED-001", "cargo metadata", f"exit {p_meta.returncode}", "Repair locked-offline metadata")

    census = audit_franken_suite_governance(repo_root, findings, metadata=metadata)
    emit("franken_suite_governance", "pass" if not findings else "fail", f"audited {census.get('importRecordCount', 0)} import records across {len(census.get('f2ProjectsInAllowlist', []))} F2 projects")

    neg_controls = run_negative_controls(repo_root, metadata)
    if not neg_controls["ok"]:
        _add_finding(findings, "ERR-DEP-F2-NEG-CONTROL-BLIND-001", "negative_controls", f"{neg_controls['fired']}/{neg_controls['total']} fired", "Repair F2 detectors")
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
            "frankenSuiteCensus": census,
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
    remediation = {"schema": "fss.dep_class_f2_remediation.v1", "verdict": report["verdict"], "actions": [{"code": f["code"], "location": f["location"], "remediation": f["remediation"]} for f in report["findings"]]}
    events_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    payloads = {
        "report.json": canonical_json_bytes(report),
        "franken_suite_census.json": canonical_json_bytes(redact_obj(census)),
        "events.jsonl": events_bytes,
        "remediation.json": canonical_json_bytes(remediation),
    }
    checksums: dict[str, str] = {}
    for fname, raw in payloads.items():
        qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, fname), raw)
        checksums[fname] = sha256_bytes(raw)
    cs_bytes = canonical_json_bytes({"schema": "fss.dep_class_f2_checksums.v1", "files": checksums})
    qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, "checksums.json"), cs_bytes)
    checksums["checksums.json"] = sha256_bytes(cs_bytes)
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "stableId": "DEP-CLASS-F2",
        "beadId": "fss-x4a.30.88.18",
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
    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("stableId") != "DEP-CLASS-F2":
        errors.append("schema or stableId mismatch")
    rec = manifest.get("manifestDigest")
    if rec != sha256_bytes(canonical_json_bytes({k: v for k, v in manifest.items() if k != "manifestDigest"})):
        errors.append("manifestDigest tamper mismatch")
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    if check_now > dt.datetime.fromisoformat(str(manifest.get("expiresAtUtc", "")).replace("Z", "+00:00")):
        errors.append("bundle expired")
    if manifest.get("ok") is not True or manifest.get("verdict") != "pass":
        errors.append(f"non-passing verdict: {manifest.get('verdict')!r}")
    for req_file in ("report.json", "franken_suite_census.json", "events.jsonl", "remediation.json", "checksums.json"):
        fpath = qualification_receipt.safe_bundle_path(bundle_dir, req_file)
        if not fpath.is_file() or sha256_file(fpath) != (manifest.get("files") or {}).get(req_file):
            errors.append(f"missing or sha256 mismatch for {req_file}")
    return {"ok": not errors, "state": "verified" if not errors else "verification_failed", "manifestDigest": rec, "errors": errors}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DEP-CLASS-F2 franken-suite verifier")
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
        res = verify_dep_class_f2(args.repo_root, authority=args.authority, generation=args.generation, expected_generation=args.expected_generation, bundle_dir=args.bundle_dir, surface=args.surface, seed=args.seed)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    res = verify_bundle(args.bundle_dir)
    print(json.dumps(res, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
