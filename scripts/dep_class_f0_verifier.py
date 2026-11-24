#!/usr/bin/env python3
"""DEP-CLASS-F0 (fss-x4a.30.88.16): Realize dependency class DEP-CLASS-F0
(rust-language-and-stdlib, admission: constitutional).

Authoritative machine contract:
  - Stable ID: `DEP-CLASS-F0`
  - Name: `rust-language-and-stdlib`
  - Admission rule: `constitutional`
  - Sources:
      * `architecture/dependency_constitution.json`
      * `DEPENDENCY_CONSTITUTION.md` & `docs/DEPENDENCY_CONSTITUTION.md` (§2.1)
      * `architecture/local_qualification.toml` (`[toolchain]`)
      * `rust-toolchain.toml` (single-sourced pinned nightly, minimal profile, components)
      * `architecture/unstable_features.toml` (per-file allowlist of `#![feature(...)]`)
      * `Cargo.toml`, `crates/*/Cargo.toml`, `crates/**/*.rs`, `.cargo/config*`
      * Live `rustc -Vv`, `cargo -V`, `cargo metadata --format-version 1 --locked --offline --all-features`

Fails closed on any constitution/mirror drift, floating or non-nightly toolchain channel,
legacy `rust-toolchain` override, `rustc -Vv` release/commit/date/host-triple drift vs
`architecture/local_qualification.toml`, workspace member deviating from `edition = "2024"`
or missing `#![forbid(unsafe_code)]`, unrecorded `#![feature(...)]` anywhere under `crates/`,
or forbidden `-Z` flags in `.cargo/config*`. Publishes 6 secret-redacted bundle files
root-last via `qualification_receipt.atomic_write_bytes` and verifies offline via
`verify-bundle`.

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

import qualification_receipt  # noqa: E402

SCHEMA = "fss.dep_class_f0_report.v1"
BUNDLE_SCHEMA = "fss.dep_class_f0_bundle.v1"
EVENT_SCHEMA = "fss.dep_class_f0_event.v1"
CENSUS_SCHEMA = "fss.dep_class_f0_toolchain_census.v1"
VERIFIER_GENERATION = "fss-dep-class-f0-verifier:v1"

CONTRACT_BASIS = {
    "stableId": "DEP-CLASS-F0",
    "className": "rust-language-and-stdlib",
    "admissionRule": "constitutional",
    "beadId": "fss-x4a.30.88.16",
    "authoritativeConstitution": "architecture/dependency_constitution.json",
    "authoritativeToolchainPin": "architecture/local_qualification.toml",
    "authoritativeUnstableRegistry": "architecture/unstable_features.toml",
}

NO_CLAIM_BOUNDARY = (
    "Proves constitutional DEP-CLASS-F0 toolchain pinning (rust-toolchain.toml vs "
    "architecture/local_qualification.toml vs live rustc -Vv and cargo -V), workspace "
    "Rust 2024 edition & #![forbid(unsafe_code)] posture across all workspace crates, "
    "complete per-file unstable #![feature(...)] accounting against "
    "architecture/unstable_features.toml, and zero -Z flags in .cargo/config*. "
    "Does not claim cross-compilation verification on absent macOS/Windows hosts."
)

EXPECTED_MD_ROW = "Machine row: `DEP-CLASS-F0` · name `rust-language-and-stdlib` · admission `constitutional`"
PINNED_NIGHTLY_RE = re.compile(r"^nightly-\d{4}-\d{2}-\d{2}$")
FEATURE_ATTR_RE = re.compile(r"#!\s*\[\s*(?:cfg_attr\s*\([^,]+,\s*)?feature\s*\(([^)]+)\)")

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk|pk|hf)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)

BUNDLE_FILES: tuple[str, ...] = (
    "report.json",
    "toolchain_census.json",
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


def _strip_rust_comments_and_strings(text: str) -> str:
    # Remove line comments and block comments so comment examples don't false-trigger `#![feature(...)]`.
    text = re.sub(r"/\*[\s\S]*?\*/", "", text)
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)


def parse_rustc_vv(output: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    if lines:
        parsed["banner"] = lines[0]
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def verify_constitution_and_row(
    repo_root: Path, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    const_path = repo_root / "architecture" / "dependency_constitution.json"
    root_md = repo_root / "DEPENDENCY_CONSTITUTION.md"
    docs_md = repo_root / "docs" / "DEPENDENCY_CONSTITUTION.md"
    info: dict[str, Any] = {"ok": False}

    if not const_path.is_file():
        _add_finding(findings, "ERR-DEP-F0-CONST-MISSING-001", str(const_path), "missing dependency_constitution.json", "Restore dependency_constitution.json")
        return info

    cdoc = json.loads(const_path.read_text(encoding="utf-8"))
    info["constitutionSha256"] = sha256_file(const_path)
    row = next((r for r in cdoc.get("classes", []) if r.get("id") == "DEP-CLASS-F0"), None)
    if row != {"id": "DEP-CLASS-F0", "name": "rust-language-and-stdlib", "admission": "constitutional"}:
        _add_finding(
            findings,
            "ERR-DEP-F0-ROW-DRIFT-001",
            "architecture/dependency_constitution.json",
            f"DEP-CLASS-F0 row drift: observed={row!r}",
            "Restore exact DEP-CLASS-F0 constitutional row",
        )
    prod = cdoc.get("production", {})
    if prod.get("language") != "rust-2024" or prod.get("toolchain") != "latest-accepted-pinned-nightly":
        _add_finding(
            findings,
            "ERR-DEP-F0-PROD-POSTURE-001",
            "architecture/dependency_constitution.json",
            f"unexpected production language/toolchain posture: {prod!r}",
            "Restore rust-2024 and latest-accepted-pinned-nightly",
        )
    if prod.get("unsafe") != "forbidden-in-all-fss-crates":
        _add_finding(
            findings,
            "ERR-DEP-F0-UNSAFE-POLICY-001",
            "architecture/dependency_constitution.json",
            "production.unsafe must equal forbidden-in-all-fss-crates",
            "Restore forbidden-in-all-fss-crates",
        )

    if not root_md.is_file() or not docs_md.is_file():
        _add_finding(findings, "ERR-DEP-F0-MIRROR-MISSING-001", "DEPENDENCY_CONSTITUTION.md", "missing constitution markdown mirrors", "Restore both mirrors")
    else:
        rb = root_md.read_bytes()
        db = docs_md.read_bytes()
        info["mirrorSha256"] = sha256_bytes(rb)
        if rb != db:
            _add_finding(findings, "ERR-DEP-F0-MIRROR-DRIFT-001", "docs/DEPENDENCY_CONSTITUTION.md", "root and docs mirrors diverged", "Synchronize mirrors byte-for-byte")
        if EXPECTED_MD_ROW not in rb.decode("utf-8", errors="replace"):
            _add_finding(findings, "ERR-DEP-F0-MD-ROW-MISSING-001", "DEPENDENCY_CONSTITUTION.md", f"missing exact machine row {EXPECTED_MD_ROW!r}", "Restore Section 2.1 machine row")

    info["ok"] = len(findings) == 0
    return info


def audit_toolchain_pin_and_runtime(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    injected_toolchain_toml: str | None = None,
    injected_legacy_toolchain: bool = False,
    injected_rustc_vv: str | None = None,
) -> dict[str, Any]:
    lq_path = repo_root / "architecture" / "local_qualification.toml"
    rt_path = repo_root / "rust-toolchain.toml"
    legacy_rt = repo_root / "rust-toolchain"

    census: dict[str, Any] = {"schema": CENSUS_SCHEMA}
    if not lq_path.is_file():
        _add_finding(findings, "ERR-DEP-F0-LOCAL-QUAL-MISSING-001", "architecture/local_qualification.toml", "missing local_qualification.toml", "Restore local_qualification.toml")
        return census

    lq = tomllib.loads(lq_path.read_text(encoding="utf-8"))
    tc = lq.get("toolchain", {})
    exp_channel = str(tc.get("channel", ""))
    exp_release = str(tc.get("rustc_release", ""))
    exp_commit = str(tc.get("rustc_commit_hash", ""))
    exp_date = str(tc.get("rustc_commit_date", ""))
    exp_components = sorted(str(c) for c in tc.get("components", []))
    host_triples = dict(tc.get("host_triples", {}))
    census["expectedToolchain"] = {
        "channel": exp_channel,
        "rustcRelease": exp_release,
        "rustcCommitHash": exp_commit,
        "rustcCommitDate": exp_date,
        "components": exp_components,
        "acceptedHostTriples": sorted(host_triples.keys()),
    }

    if legacy_rt.exists() or injected_legacy_toolchain:
        _add_finding(
            findings,
            "ERR-DEP-F0-LEGACY-TOOLCHAIN-001",
            "rust-toolchain",
            "legacy rust-toolchain override file present alongside rust-toolchain.toml",
            "Delete legacy rust-toolchain file so root rust-toolchain.toml is sole pin",
        )

    rt_text = injected_toolchain_toml if injected_toolchain_toml is not None else (
        rt_path.read_text(encoding="utf-8") if rt_path.is_file() else None
    )
    if rt_text is None:
        _add_finding(findings, "ERR-DEP-F0-TOOLCHAIN-MISSING-001", "rust-toolchain.toml", "missing root rust-toolchain.toml", "Restore root rust-toolchain.toml")
    else:
        rtdoc = tomllib.loads(rt_text)
        r_tc = rtdoc.get("toolchain", {})
        obs_channel = str(r_tc.get("channel", ""))
        obs_profile = str(r_tc.get("profile", ""))
        obs_components = sorted(str(c) for c in r_tc.get("components", []))
        census["rustToolchainToml"] = {
            "channel": obs_channel,
            "profile": obs_profile,
            "components": obs_components,
        }
        if not PINNED_NIGHTLY_RE.match(obs_channel):
            _add_finding(
                findings,
                "ERR-DEP-F0-UNPINNED-CHANNEL-001",
                "rust-toolchain.toml",
                f"channel {obs_channel!r} is not a dated nightly pin (nightly-YYYY-MM-DD)",
                "Pin rust-toolchain.toml channel to an exact dated nightly",
            )
        if obs_channel != exp_channel:
            _add_finding(
                findings,
                "ERR-DEP-F0-CHANNEL-DRIFT-001",
                "rust-toolchain.toml",
                f"rust-toolchain.toml channel {obs_channel!r} != local_qualification.toml {exp_channel!r}",
                "Synchronize rust-toolchain.toml and architecture/local_qualification.toml",
            )
        if obs_profile != "minimal":
            _add_finding(
                findings,
                "ERR-DEP-F0-PROFILE-DRIFT-001",
                "rust-toolchain.toml",
                f"rust-toolchain.toml profile {obs_profile!r} != 'minimal'",
                "Set profile = 'minimal' in rust-toolchain.toml",
            )
        if obs_components != exp_components:
            _add_finding(
                findings,
                "ERR-DEP-F0-COMPONENTS-DRIFT-001",
                "rust-toolchain.toml",
                f"components {obs_components!r} != expected {exp_components!r}",
                "Synchronize rust-toolchain.toml components with local_qualification.toml",
            )

    # Live rustc -Vv & cargo -V
    if injected_rustc_vv is not None:
        rustc_info = parse_rustc_vv(injected_rustc_vv)
        cargo_ver = "cargo synthetic"
    else:
        p_rc = subprocess.run(
            ["rustc", "-Vv"], cwd=str(repo_root), capture_output=True, text=True, timeout=30
        )
        p_cg = subprocess.run(
            ["cargo", "-V"], cwd=str(repo_root), capture_output=True, text=True, timeout=30
        )
        if p_rc.returncode != 0:
            _add_finding(findings, "ERR-DEP-F0-RUSTC-EXEC-001", "rustc -Vv", f"rustc -Vv failed (rc={p_rc.returncode})", "Install pinned nightly toolchain")
            return census
        rustc_info = parse_rustc_vv(p_rc.stdout)
        cargo_ver = p_cg.stdout.strip() if p_cg.returncode == 0 else "unavailable"

    census["observedRustc"] = rustc_info
    census["observedCargo"] = cargo_ver
    if rustc_info.get("release") != exp_release:
        _add_finding(
            findings,
            "ERR-DEP-F0-RUSTC-RELEASE-DRIFT-001",
            "rustc -Vv",
            f"rustc release {rustc_info.get('release')!r} != expected {exp_release!r}",
            "Run qualification under exact pinned nightly toolchain",
        )
    if rustc_info.get("commit-hash") != exp_commit:
        _add_finding(
            findings,
            "ERR-DEP-F0-RUSTC-COMMIT-DRIFT-001",
            "rustc -Vv",
            f"rustc commit-hash {rustc_info.get('commit-hash')!r} != expected {exp_commit!r}",
            "Match rustc commit hash to local_qualification.toml",
        )
    if rustc_info.get("commit-date") != exp_date:
        _add_finding(
            findings,
            "ERR-DEP-F0-RUSTC-DATE-DRIFT-001",
            "rustc -Vv",
            f"rustc commit-date {rustc_info.get('commit-date')!r} != expected {exp_date!r}",
            "Match rustc commit date to local_qualification.toml",
        )
    obs_host = rustc_info.get("host", "")
    if obs_host not in host_triples:
        _add_finding(
            findings,
            "ERR-DEP-F0-UNREGISTERED-HOST-001",
            "rustc -Vv",
            f"host triple {obs_host!r} not registered in local_qualification.toml [toolchain.host_triples]",
            "Run on a registered qualification host triple",
        )

    # Record any non-workspace experiment subtree rust-toolchain.toml honestly as advisory
    sub_pins = sorted(
        str(p.relative_to(repo_root))
        for p in repo_root.glob("**/rust-toolchain.toml")
        if p.parent != repo_root and "target" not in p.parts and ".rch-" not in str(p)
    )
    census["advisorySubtreeToolchains"] = sub_pins
    return census


def audit_workspace_rust2024_unsafe_and_unstable_features(
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    injected_rust_file: tuple[str, str] | None = None,
    injected_cargo_config: str | None = None,
    injected_member_edition: tuple[str, str] | None = None,
) -> dict[str, Any]:
    # 1. Load architecture/unstable_features.toml registry
    uf_path = repo_root / "architecture" / "unstable_features.toml"
    allowed_features_by_file: dict[str, set[str]] = {}
    if not uf_path.is_file():
        _add_finding(findings, "ERR-DEP-F0-UNSTABLE-REG-MISSING-001", "architecture/unstable_features.toml", "missing unstable_features.toml", "Restore unstable_features.toml")
    else:
        uf_doc = tomllib.loads(uf_path.read_text(encoding="utf-8"))
        for row in uf_doc.get("rows", []):
            feat = str(row.get("feature", "")).strip()
            for rel_f in row.get("files", []):
                allowed_features_by_file.setdefault(str(rel_f), set()).add(feat)

    # 2. Check workspace Cargo.toml & member Cargo.toml editions + #![forbid(unsafe_code)]
    root_toml = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    ws_edition = str(root_toml.get("workspace", {}).get("package", {}).get("edition", ""))
    ws_unsafe = root_toml.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code")
    if ws_edition != "2024":
        _add_finding(findings, "ERR-DEP-F0-EDITION-DRIFT-001", "Cargo.toml", f"workspace.package.edition={ws_edition!r} != '2024'", "Set workspace.package.edition = '2024'")
    if ws_unsafe != "forbid":
        _add_finding(findings, "ERR-DEP-F0-WS-LINT-UNSAFE-001", "Cargo.toml", f"workspace.lints.rust.unsafe_code={ws_unsafe!r} != 'forbid'", "Set unsafe_code = 'forbid'")

    members_checked = 0
    for mf in sorted(repo_root.glob("crates/*/Cargo.toml")):
        members_checked += 1
        rel = str(mf.relative_to(repo_root))
        doc = tomllib.loads(mf.read_text(encoding="utf-8"))
        ed = doc.get("package", {}).get("edition")
        if ed != "2024" and ed != {"workspace": True}:
            _add_finding(findings, "ERR-DEP-F0-MEMBER-EDITION-001", rel, f"member edition {ed!r} is not Rust 2024", "Set edition = '2024' or edition.workspace = true")
        lib_rs = mf.parent / "src" / "lib.rs"
        if lib_rs.is_file() and "#![forbid(unsafe_code)]" not in lib_rs.read_text(encoding="utf-8", errors="replace"):
            _add_finding(findings, "ERR-DEP-F0-FORBID-UNSAFE-MISSING-001", str(lib_rs.relative_to(repo_root)), "missing #![forbid(unsafe_code)]", "Add #![forbid(unsafe_code)]")

    if injected_member_edition is not None:
        mrel, med = injected_member_edition
        if med != "2024":
            _add_finding(findings, "ERR-DEP-F0-MEMBER-EDITION-001", mrel, f"member edition {med!r} is not Rust 2024", "Set edition = '2024'")

    # 3. Scan every .rs file under crates/ for #![feature(...)] not in architecture/unstable_features.toml
    observed_unstable: list[dict[str, str]] = []
    rs_files: list[tuple[str, str]] = [
        (str(p.relative_to(repo_root)), p.read_text(encoding="utf-8", errors="replace"))
        for p in sorted((repo_root / "crates").rglob("*.rs"))
    ]
    if injected_rust_file is not None:
        rs_files.append(injected_rust_file)

    for rel, text in rs_files:
        cleaned = _strip_rust_comments_and_strings(text)
        for m in FEATURE_ATTR_RE.finditer(cleaned):
            for raw_feat in m.group(1).split(","):
                feat = raw_feat.strip()
                if not feat:
                    continue
                observed_unstable.append({"file": rel, "feature": feat})
                if feat not in allowed_features_by_file.get(rel, set()):
                    _add_finding(
                        findings,
                        "ERR-DEP-F0-UNRECORDED-UNSTABLE-FEATURE-001",
                        rel,
                        f"unrecorded unstable #![feature({feat})] absent from architecture/unstable_features.toml",
                        "Remove unstable feature or register it with justification in architecture/unstable_features.toml",
                    )

    # 4. Scan .cargo/config* for forbidden -Z flags
    cargo_configs: list[tuple[str, str]] = []
    for cfg in sorted(repo_root.glob(".cargo/config*")):
        if cfg.is_file():
            cargo_configs.append((str(cfg.relative_to(repo_root)), cfg.read_text(encoding="utf-8", errors="replace")))
    if injected_cargo_config is not None:
        cargo_configs.append((".cargo/config.synthetic.toml", injected_cargo_config))
    for rel, cfg_txt in cargo_configs:
        if re.search(r'(?:^|\s|")-Z\b|\[unstable\]', cfg_txt):
            _add_finding(
                findings,
                "ERR-DEP-F0-FORBIDDEN-Z-FLAG-001",
                rel,
                f"forbidden -Z or [unstable] directive detected in {rel}",
                "Remove unstable cargo flags from .cargo/config*",
            )

    return {
        "membersChecked": members_checked,
        "rustFilesScanned": len(rs_files),
        "recordedUnstableFeatures": observed_unstable,
        "cargoConfigsScanned": len(cargo_configs),
    }


def run_negative_controls(repo_root: Path) -> dict[str, Any]:
    controls: list[dict[str, Any]] = []

    def _rec(name: str, expected_code: str, flist: list[dict[str, Any]]) -> None:
        codes = [f["code"] for f in flist]
        controls.append({"control": name, "expectedCode": expected_code, "observedCodes": codes, "fired": expected_code in codes})

    f1: list[dict[str, Any]] = []
    audit_toolchain_pin_and_runtime(repo_root, f1, injected_toolchain_toml='[toolchain]\nchannel = "stable"\nprofile = "minimal"\ncomponents = ["rustfmt", "clippy", "rust-src"]\n')
    _rec("unpinned_stable_channel", "ERR-DEP-F0-UNPINNED-CHANNEL-001", f1)

    f2: list[dict[str, Any]] = []
    audit_toolchain_pin_and_runtime(repo_root, f2, injected_legacy_toolchain=True)
    _rec("legacy_rust_toolchain_override", "ERR-DEP-F0-LEGACY-TOOLCHAIN-001", f2)

    f3: list[dict[str, Any]] = []
    audit_toolchain_pin_and_runtime(repo_root, f3, injected_rustc_vv="rustc 1.80.0\nrelease: 1.80.0\ncommit-hash: 0000\ncommit-date: 2024-01-01\nhost: wasm32-unknown-unknown\n")
    _rec("rustc_release_and_host_drift", "ERR-DEP-F0-RUSTC-RELEASE-DRIFT-001", f3)

    f4: list[dict[str, Any]] = []
    audit_workspace_rust2024_unsafe_and_unstable_features(repo_root, f4, injected_member_edition=("crates/synthetic/Cargo.toml", "2021"))
    _rec("wrong_rust_edition_2021", "ERR-DEP-F0-MEMBER-EDITION-001", f4)

    f5: list[dict[str, Any]] = []
    audit_workspace_rust2024_unsafe_and_unstable_features(repo_root, f5, injected_rust_file=("crates/fss-core/src/synthetic.rs", "#![feature(arbitrary_self_types)]\n"))
    _rec("unrecorded_unstable_feature", "ERR-DEP-F0-UNRECORDED-UNSTABLE-FEATURE-001", f5)

    f6: list[dict[str, Any]] = []
    audit_workspace_rust2024_unsafe_and_unstable_features(repo_root, f6, injected_cargo_config='[build]\nrustflags = ["-Z", "unstable-options"]\n')
    _rec("forbidden_cargo_z_flag", "ERR-DEP-F0-FORBIDDEN-Z-FLAG-001", f6)

    return {
        "ok": all(c["fired"] for c in controls),
        "total": len(controls),
        "fired": sum(1 for c in controls if c["fired"]),
        "controls": controls,
    }


def verify_dep_class_f0(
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
        events.append({"schema": EVENT_SCHEMA, "seq": len(events) + 1, "stableId": "DEP-CLASS-F0", "seed": seed, "phase": phase, "status": status, "detail": redact_text(detail)})

    if not authority or not authority.strip():
        _add_finding(findings, "ERR-DEP-F0-UNAUTHORIZED-001", "authority", "explicit authority required", "Supply --authority")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "unauthorized", "findings": findings}
    if expected_generation is not None and generation != expected_generation:
        _add_finding(findings, "ERR-DEP-F0-STALE-GENERATION-001", "generation", f"generation {generation} != {expected_generation}", "Use current generation")
        return {"schema": SCHEMA, "ok": False, "verdict": "fail", "state": "stale_generation", "findings": findings}

    const_info = verify_constitution_and_row(repo_root, findings)
    emit("constitution_and_row", "pass" if const_info["ok"] else "fail", "verified DEP-CLASS-F0 row & mirrors")

    tc_census = audit_toolchain_pin_and_runtime(repo_root, findings)
    emit("toolchain_pin_and_rustc", "pass" if not findings else "fail", f"verified rustc {tc_census.get('observedRustc', {}).get('release')}")

    ws_audit = audit_workspace_rust2024_unsafe_and_unstable_features(repo_root, findings)
    emit("workspace_edition_unsafe_unstable", "pass" if not findings else "fail", f"audited {ws_audit['membersChecked']} crates, {ws_audit['rustFilesScanned']} rs files")

    neg_controls = run_negative_controls(repo_root)
    if not neg_controls["ok"]:
        _add_finding(findings, "ERR-DEP-F0-NEG-CONTROL-BLIND-001", "negative_controls", f"{neg_controls['fired']}/{neg_controls['total']} fired", "Repair F0 detectors")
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
            "constitution": const_info,
            "toolchainCensus": tc_census,
            "workspaceAudit": ws_audit,
            "negativeControls": neg_controls,
            "findings": findings,
            "operationCost": {"wallDurationMs": elapsed_ms, "networkBytes": 0},
        }
    )
    if bundle_dir is not None:
        publish_bundle(bundle_dir, report, tc_census, events)
    return report


def publish_bundle(
    bundle_dir: Path,
    report: dict[str, Any],
    tc_census: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    remediation = {"schema": "fss.dep_class_f0_remediation.v1", "verdict": report["verdict"], "actions": [{"code": f["code"], "location": f["location"], "remediation": f["remediation"]} for f in report["findings"]]}
    events_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    payloads = {
        "report.json": canonical_json_bytes(report),
        "toolchain_census.json": canonical_json_bytes(redact_obj(tc_census)),
        "events.jsonl": events_bytes,
        "remediation.json": canonical_json_bytes(remediation),
    }
    checksums: dict[str, str] = {}
    for fname, raw in payloads.items():
        qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, fname), raw)
        checksums[fname] = sha256_bytes(raw)
    cs_bytes = canonical_json_bytes({"schema": "fss.dep_class_f0_checksums.v1", "files": checksums})
    qualification_receipt.atomic_write_bytes(qualification_receipt.safe_bundle_path(bundle_dir, "checksums.json"), cs_bytes)
    checksums["checksums.json"] = sha256_bytes(cs_bytes)
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "stableId": "DEP-CLASS-F0",
        "beadId": "fss-x4a.30.88.16",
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
    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("stableId") != "DEP-CLASS-F0":
        errors.append("schema or stableId mismatch")
    rec = manifest.get("manifestDigest")
    if rec != sha256_bytes(canonical_json_bytes({k: v for k, v in manifest.items() if k != "manifestDigest"})):
        errors.append("manifestDigest tamper mismatch")
    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    if check_now > dt.datetime.fromisoformat(str(manifest.get("expiresAtUtc", "")).replace("Z", "+00:00")):
        errors.append("bundle expired")
    if manifest.get("ok") is not True or manifest.get("verdict") != "pass":
        errors.append(f"non-passing verdict: {manifest.get('verdict')!r}")
    for req_file in ("report.json", "toolchain_census.json", "events.jsonl", "remediation.json", "checksums.json"):
        fpath = qualification_receipt.safe_bundle_path(bundle_dir, req_file)
        if not fpath.is_file() or sha256_file(fpath) != (manifest.get("files") or {}).get(req_file):
            errors.append(f"missing or sha256 mismatch for {req_file}")
    return {"ok": not errors, "state": "verified" if not errors else "verification_failed", "manifestDigest": rec, "errors": errors}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DEP-CLASS-F0 rust-language-and-stdlib verifier")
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
        res = verify_dep_class_f0(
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
