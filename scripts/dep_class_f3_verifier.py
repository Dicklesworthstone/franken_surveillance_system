#!/usr/bin/env python3
"""DEP-CLASS-F3 (fss-x4a.30.88.19): Realize dependency class DEP-CLASS-F3
(fundamental-rust-data-shape, admission: DEP-record-and-transitive-audit).

Authoritative machine contract:
  - Stable ID: `DEP-CLASS-F3`
  - Name: `fundamental-rust-data-shape`
  - Admission rule: `DEP-record-and-transitive-audit`
  - Sources:
      * `architecture/dependency_constitution.json` (`serdeDurableFormatAuthority == false`)
      * `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md` (§2.4)
      * `architecture/dependency_allowlist.toml` (`[fundamental]`, `[exception_candidates]`,
        `[resolved_drifts]`, `[pending_owner_decisions.fss-ndxis]`, `[asupersync_closure]`,
        `serde_may_not_define_durable_bytes == true`)
      * `architecture/dependencies.json` (`DEP-FUND-001`, `DEP-EXCEPTION-001`, `DEP-CLOSURE-001`)
      * `Cargo.toml`, `crates/*/Cargo.toml`, `crates/{fss-ledger,fss-object,fss-publication}/src/**/*.rs`
      * Live `cargo metadata --format-version 1 --locked --offline --all-features`

Preserves open owner decision `fss-ndxis` (`serde`/`serde_json`/`zmij` control-plane admission
vs FSS-110 blanket ban) honestly WITHOUT silently resolving it. Fails closed on any forbidden
convenience/framework crate (`clap`, `axum`, `actix-web`, `rusqlite`, `sqlx`, `diesel`, `image`,
`petgraph`, `candle-core`, `nom`, `config`, `reqwest`, etc.), any direct FSS crate dependency
on unadmitted `[exception_candidates]` without a DEP record + ADR, any serde durable-byte
derivation in `fss-ledger`/`fss-object`/`fss-publication`, or constitution/mirror/registry drift.
Publishes 6 secret-redacted bundle files root-last via `qualification_receipt.atomic_write_bytes`
and verifies offline via `verify-bundle`.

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

SCHEMA = "fss.dep_class_f3_report.v1"
BUNDLE_SCHEMA = "fss.dep_class_f3_bundle.v1"
EVENT_SCHEMA = "fss.dep_class_f3_event.v1"
CENSUS_SCHEMA = "fss.dep_class_f3_fundamental_census.v1"
VERIFIER_GENERATION = "fss-dep-class-f3-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-CLASS-F3",
    "className": "fundamental-rust-data-shape",
    "admissionRule": "DEP-record-and-transitive-audit",
    "beadId": "fss-x4a.30.88.19",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativePolicy": "architecture/dependency_allowlist.toml",
    "authoritativeRegistry": "architecture/dependencies.json",
    "preservedOwnerDecisions": ["fss-ndxis"],
}

NO_CLAIM_BOUNDARY = (
    "Proves constitutional DEP-CLASS-F3 narrow data-shape discipline: zero forbidden "
    "convenience/framework crates in Cargo.lock/cargo metadata, zero direct FSS crate "
    "dependencies on unadmitted exception candidates, zero serde durable-byte derivations "
    "in canonical ledger/object/publication crates, and exact registry crosswalk across "
    "DEP-FUND-001/DEP-EXCEPTION-001/DEP-CLOSURE-001. Explicitly preserves pending owner "
    "decision fss-ndxis (serde/serde_json/zmij) without resolving it."
)

EXPECTED_MD_ROW = "Machine row: `DEP-CLASS-F3` · name `fundamental-rust-data-shape` · admission `DEP-record-and-transitive-audit`"
REQUIRED_F3_REGISTRY_ROWS: frozenset[str] = frozenset(
    {"DEP-FUND-001", "DEP-EXCEPTION-001", "DEP-CLOSURE-001"}
)

# Non-fundamental convenience/application frameworks explicitly excluded by §2.4.
FORBIDDEN_CONVENIENCE_CRATES: frozenset[str] = frozenset(
    {
        "clap",
        "structopt",
        "argh",
        "axum",
        "actix-web",
        "warp",
        "rocket",
        "poem",
        "tide",
        "diesel",
        "sqlx",
        "rusqlite",
        "sea-orm",
        "rocksdb",
        "sled",
        "redb",
        "image",
        "petgraph",
        "candle-core",
        "tch",
        "ort",
        "nom",
        "pest",
        "config",
        "figment",
        "backoff",
        "retry",
        "reqwest",
        "ureq",
    }
)

DURABLE_CRATES: tuple[str, ...] = (
    "crates/fss-ledger/src",
    "crates/fss-object/src",
    "crates/fss-publication/src",
)
SERDE_DERIVE_RE = re.compile(r"#\s*\[\s*derive\s*\([^)]*\b(?:Serialize|Deserialize)\b")

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk|pk|hf)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)

BUNDLE_FILES: tuple[str, ...] = (
    "report.json",
    "fundamental_census.json",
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


def _strip_comments(text: str) -> str:
    return foreign_model_runtime_absence.lex_rust(text, mask_strings=False)


def audit_fundamental_data_shape_class(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    metadata: dict[str, Any] | None = None,
    injected_serde_durable_flag: bool | None = None,
    injected_direct_dep: tuple[str, str] | None = None,
    injected_durable_source: tuple[str, str] | None = None,
    injected_drop_pending_decision: bool = False,
) -> dict[str, Any]:
    census: dict[str, Any] = {"schema": CENSUS_SCHEMA}

    # 1. Constitution row, serdeDurableFormatAuthority == false, & mirror parity
    cdoc = json.loads((repo_root / "architecture" / "dependency_constitution.json").read_text(encoding="utf-8"))
    row = next((r for r in cdoc.get("classes", []) if r.get("id") == "DEP-CLASS-F3"), None)
    if row != {"id": "DEP-CLASS-F3", "name": "fundamental-rust-data-shape", "admission": "DEP-record-and-transitive-audit"}:
        _add_finding(findings, "ERR-DEP-F3-ROW-DRIFT-001", "architecture/dependency_constitution.json", f"DEP-CLASS-F3 row drift: {row!r}", "Restore DEP-CLASS-F3 row")
    serde_durable = injected_serde_durable_flag if injected_serde_durable_flag is not None else cdoc.get("production", {}).get("serdeDurableFormatAuthority")
    if serde_durable is not False:
        _add_finding(findings, "ERR-DEP-F3-SERDE-DURABLE-POLICY-001", "architecture/dependency_constitution.json", "production.serdeDurableFormatAuthority must be false", "Set serdeDurableFormatAuthority = false")

    rb = (repo_root / "DEPENDENCY_CONSTITUTION.md").read_bytes()
    db = (repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md").read_bytes()
    if rb != db:
        _add_finding(findings, "ERR-DEP-F3-MIRROR-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md", "mirrors diverged", "Synchronize constitution mirrors")
    if EXPECTED_MD_ROW not in rb.decode("utf-8", errors="replace"):
        _add_finding(findings, "ERR-DEP-F3-MD-ROW-MISSING-001", "DEPENDENCY_CONSTITUTION.md", f"missing {EXPECTED_MD_ROW!r}", "Restore §2.4 machine row")

    # 2. Allowlist [fundamental], [exception_candidates], [resolved_drifts], [pending_owner_decisions]
    adoc = tomllib.loads((repo_root / "architecture" / "dependency_allowlist.toml").read_text(encoding="utf-8"))
    if adoc.get("policy", {}).get("serde_may_not_define_durable_bytes") is not True:
        _add_finding(findings, "ERR-DEP-F3-ALLOWLIST-SERDE-001", "architecture/dependency_allowlist.toml", "policy.serde_may_not_define_durable_bytes must be true", "Set serde_may_not_define_durable_bytes = true")
    fundamental_allowed = sorted(str(c) for c in adoc.get("fundamental", {}).get("allowed_subject_to_audit", []))
    asupersync_closure = set(str(c) for c in adoc.get("asupersync_closure", {}).get("crates", []))
    exception_candidates = set(str(c) for c in adoc.get("exception_candidates", {}).get("not_admitted_without_dep_record_adr_and_release_evidence", []))
    pending_decisions = {} if injected_drop_pending_decision else dict(adoc.get("pending_owner_decisions", {}))
    if "fss-ndxis" not in pending_decisions:
        _add_finding(findings, "ERR-DEP-F3-PENDING-DECISION-DROPPED-001", "architecture/dependency_allowlist.toml", "open owner decision fss-ndxis was silently dropped instead of preserved", "Preserve [pending_owner_decisions.fss-ndxis] until owner resolves it")

    # 3. dependencies.json F3 crosswalk
    ddoc = json.loads((repo_root / "architecture" / "dependencies.json").read_text(encoding="utf-8"))
    f3_rows = {
        str(r.get("id"))
        for r in ddoc.get("dependencies", [])
        if "DEP-CLASS-F3" in (r.get("constitutionClasses") or [])
    }
    missing_rows = sorted(REQUIRED_F3_REGISTRY_ROWS - f3_rows)
    if missing_rows:
        _add_finding(findings, "ERR-DEP-F3-REGISTRY-CROSSWALK-001", "architecture/dependencies.json", f"missing DEP-CLASS-F3 rows: {missing_rows}", "Bind DEP-FUND-001, DEP-EXCEPTION-001, DEP-CLOSURE-001 to DEP-CLASS-F3")

    # 4. Direct workspace manifests must not pull unadmitted exception_candidates outside the
    #    exact-pinned DEP-CLOSURE-001 [asupersync_closure]; any direct reuse from [asupersync_closure]
    #    must be exact-pinned ('=x.y.z') and recorded explicitly in the census.
    direct_deps: list[tuple[str, str, Any]] = []
    for mf in sorted(repo_root.glob("crates/*/Cargo.toml")):
        mrel = str(mf.relative_to(repo_root))
        mdoc = tomllib.loads(mf.read_text(encoding="utf-8"))
        for sec in ("dependencies", "build-dependencies"):
            for dep_name, dep_spec in (mdoc.get(sec) or {}).items():
                direct_deps.append((mrel, dep_name, dep_spec))
    if injected_direct_dep is not None:
        direct_deps.append((injected_direct_dep[0], injected_direct_dep[1], "=1.0.0"))

    unadmitted_direct: list[dict[str, str]] = []
    direct_closure_reuse: list[dict[str, str]] = []
    for mrel, dep_name, dep_spec in direct_deps:
        if dep_name in exception_candidates:
            ver_str = dep_spec.get("version", "") if isinstance(dep_spec, dict) else str(dep_spec)
            if dep_name in asupersync_closure and str(ver_str).startswith("="):
                direct_closure_reuse.append({"manifest": mrel, "crate": dep_name, "version": str(ver_str)})
            else:
                unadmitted_direct.append({"manifest": mrel, "crate": dep_name})
                _add_finding(
                    findings,
                    "ERR-DEP-F3-UNADMITTED-EXCEPTION-DIRECT-001",
                    f"{mrel}:{dep_name}",
                    f"direct dependency on unadmitted exception candidate {dep_name!r} without DEP record + ADR",
                    f"Remove direct dependency on {dep_name!r} or obtain reviewed DEP record + ADR",
                )

    # 5. Resolved cargo metadata must contain ZERO forbidden convenience/framework crates
    convenience_found: list[str] = []
    if metadata is not None:
        for pkg in metadata.get("packages", []):
            pname = str(pkg.get("name", ""))
            if pname in FORBIDDEN_CONVENIENCE_CRATES:
                convenience_found.append(f"{pname}@{pkg.get('version')}")
                _add_finding(
                    findings,
                    "ERR-DEP-F3-CONVENIENCE-CRATE-001",
                    f"cargo_metadata:{pname}",
                    f"non-fundamental convenience/framework crate {pname!r} prohibited under DEP-CLASS-F3 §2.4",
                    f"Remove convenience crate {pname!r}; FSS or admitted Franken sibling owns this surface",
                )

    # 6. Durable-format crates (fss-ledger, fss-object, fss-publication) must never derive serde Serialize/Deserialize
    durable_files: list[tuple[str, str]] = []
    for drel in DURABLE_CRATES:
        dpath = repo_root / drel
        if dpath.is_dir():
            for rs in sorted(dpath.rglob("*.rs")):
                durable_files.append((str(rs.relative_to(repo_root)), rs.read_text(encoding="utf-8", errors="replace")))
    if injected_durable_source is not None:
        durable_files.append(injected_durable_source)

    serde_durable_hits: list[str] = []
    for rel, txt in durable_files:
        if SERDE_DERIVE_RE.search(_strip_comments(txt)):
            serde_durable_hits.append(rel)
            _add_finding(
                findings,
                "ERR-DEP-F3-SERDE-DURABLE-DERIVE-001",
                rel,
                f"serde Serialize/Deserialize derive found in canonical durable crate {rel}",
                "Use deterministic CanonicalEncoder/CanonicalDecoder for durable ledger/object/publication formats",
            )

    census.update(
        {
            "fundamentalAllowedSubjectToAudit": fundamental_allowed,
            "exceptionCandidatesCount": len(exception_candidates),
            "f3RegistryRows": sorted(f3_rows),
            "pendingOwnerDecisionsPreserved": sorted(pending_decisions.keys()),
            "directAsupersyncClosureReuse": direct_closure_reuse,
            "unadmittedDirectExceptionsFound": unadmitted_direct,
            "forbiddenConvenienceCratesFound": convenience_found,
            "durableFilesScanned": len(durable_files),
            "serdeDurableDeriveHits": serde_durable_hits,
        }
    )
    return census


def run_negative_controls(repo_root: Path, base_metadata: dict[str, Any]) -> dict[str, Any]:
    controls: list[dict[str, Any]] = []

    def _rec(name: str, expected_code: str, flist: list[dict[str, Any]]) -> None:
        codes = [f["code"] for f in flist]
        controls.append({"control": name, "expectedCode": expected_code, "observedCodes": codes, "fired": expected_code in codes})

    m1 = json.loads(json.dumps(base_metadata))
    m1["packages"].append({"name": "clap", "version": "4.5.0"})
    f1: list[dict[str, Any]] = []
    audit_fundamental_data_shape_class(repo_root, f1, metadata=m1)
    _rec("forbidden_convenience_crate_clap", "ERR-DEP-F3-CONVENIENCE-CRATE-001", f1)

    m2 = json.loads(json.dumps(base_metadata))
    m2["packages"].append({"name": "axum", "version": "0.8.0"})
    f2: list[dict[str, Any]] = []
    audit_fundamental_data_shape_class(repo_root, f2, metadata=m2)
    _rec("forbidden_framework_crate_axum", "ERR-DEP-F3-CONVENIENCE-CRATE-001", f2)

    f3: list[dict[str, Any]] = []
    audit_fundamental_data_shape_class(repo_root, f3, injected_direct_dep=("crates/fss-core/Cargo.toml", "blake3"))
    _rec("direct_unadmitted_exception_candidate_blake3", "ERR-DEP-F3-UNADMITTED-EXCEPTION-DIRECT-001", f3)

    f4: list[dict[str, Any]] = []
    audit_fundamental_data_shape_class(repo_root, f4, injected_durable_source=("crates/fss-ledger/src/synthetic.rs", "#[derive(Serialize, Deserialize)]\npub struct BadDurable;\n"))
    _rec("serde_derive_in_durable_ledger_crate", "ERR-DEP-F3-SERDE-DURABLE-DERIVE-001", f4)

    f5: list[dict[str, Any]] = []
    audit_fundamental_data_shape_class(repo_root, f5, injected_serde_durable_flag=True)
    _rec("serde_durable_policy_weakened", "ERR-DEP-F3-SERDE-DURABLE-POLICY-001", f5)

    f6: list[dict[str, Any]] = []
    audit_fundamental_data_shape_class(repo_root, f6, injected_drop_pending_decision=True)
    _rec("pending_owner_decision_silently_dropped", "ERR-DEP-F3-PENDING-DECISION-DROPPED-001", f6)

    return {"ok": all(c["fired"] for c in controls), "total": len(controls), "fired": sum(1 for c in controls if c["fired"]), "controls": controls}


def verify_dep_class_f3(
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
        events.append({"schema": EVENT_SCHEMA, "seq": len(events) + 1, "stableId": "DEP-CLASS-F3", "seed": seed, "phase": phase, "status": status, "detail": redact_text(detail)})

    if not authority or not authority.strip():
        _add_finding(findings, "ERR-DEP-F3-UNAUTHORIZED-001", "authority", "explicit authority required", "Supply --authority")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "unauthorized", "findings": findings}
    if expected_generation is not None and generation != expected_generation:
        _add_finding(findings, "ERR-DEP-F3-STALE-GENERATION-001", "generation", f"generation {generation} != {expected_generation}", "Use current generation")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "stale_generation", "findings": findings}

    p_meta = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"], cwd=str(repo_root), capture_output=True, text=True, timeout=60)
    metadata = json.loads(p_meta.stdout) if p_meta.returncode == 0 else {"packages": []}
    if p_meta.returncode != 0:
        _add_finding(findings, "ERR-DEP-F3-METADATA-FAILED-001", "cargo metadata", f"exit {p_meta.returncode}", "Repair locked-offline metadata")

    census = audit_fundamental_data_shape_class(repo_root, findings, metadata=metadata)
    emit("fundamental_data_shape_audit", "pass" if not findings else "fail", f"scanned {census.get('durableFilesScanned', 0)} durable files; preserved pending={census.get('pendingOwnerDecisionsPreserved')}")

    neg_controls = run_negative_controls(repo_root, metadata)
    if not neg_controls["ok"]:
        _add_finding(findings, "ERR-DEP-F3-NEG-CONTROL-BLIND-001", "negative_controls", f"{neg_controls['fired']}/{neg_controls['total']} fired", "Repair F3 detectors")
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
            "fundamentalCensus": census,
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
    remediation = {"schema": "fss.dep_class_f3_remediation.v1", "verdict": report["verdict"], "actions": [{"code": f["code"], "location": f["location"], "remediation": f["remediation"]} for f in report["findings"]]}
    events_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    payloads = {
        "report.json": canonical_json_bytes(report),
        "fundamental_census.json": canonical_json_bytes(redact_obj(census)),
        "events.jsonl": events_bytes,
        "remediation.json": canonical_json_bytes(remediation),
    }
    checksums: dict[str, str] = {}
    for fname, raw in payloads.items():
        qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, fname), raw)
        checksums[fname] = sha256_bytes(raw)
    cs_bytes = canonical_json_bytes({"schema": "fss.dep_class_f3_checksums.v1", "files": checksums})
    qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, "checksums.json"), cs_bytes)
    checksums["checksums.json"] = sha256_bytes(cs_bytes)
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "stableId": "DEP-CLASS-F3",
        "beadId": "fss-x4a.30.88.19",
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
    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("stableId") != "DEP-CLASS-F3":
        errors.append("schema or stableId mismatch")
    rec = manifest.get("manifestDigest")
    if rec != sha256_bytes(canonical_json_bytes({k: v for k, v in manifest.items() if k != "manifestDigest"})):
        errors.append("manifestDigest tamper mismatch")
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    if check_now > dt.datetime.fromisoformat(str(manifest.get("expiresAtUtc", "")).replace("Z", "+00:00")):
        errors.append("bundle expired")
    if manifest.get("ok") is not True or manifest.get("verdict") != "pass":
        errors.append(f"non-passing verdict: {manifest.get('verdict')!r}")
    for req_file in ("report.json", "fundamental_census.json", "events.jsonl", "remediation.json", "checksums.json"):
        fpath = qualification_receipt.safe_bundle_path(bundle_dir, req_file)
        if not fpath.is_file() or sha256_file(fpath) != (manifest.get("files") or {}).get(req_file):
            errors.append(f"missing or sha256 mismatch for {req_file}")
    return {"ok": not errors, "state": "verified" if not errors else "verification_failed", "manifestDigest": rec, "errors": errors}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DEP-CLASS-F3 fundamental-rust-data-shape verifier")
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
        res = verify_dep_class_f3(args.repo_root, authority=args.authority, generation=args.generation, expected_generation=args.expected_generation, bundle_dir=args.bundle_dir, surface=args.surface, seed=args.seed)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    res = verify_bundle(args.bundle_dir)
    print(json.dumps(res, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
