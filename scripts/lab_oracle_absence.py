#!/usr/bin/env python3
"""FSS-024 production-absence harness for the laboratory-oracle surface.

Proves three facts, failing closed:
  1. The `lab-oracle` feature of `fss-runtime` is NOT a default feature and
     no workspace member enables it outside dev/test contexts.
  2. No production source file (crates/*/src/**.rs) references the lab
     module (`fss_runtime::lab`, `runtime::lab`, `lab::`, `mod lab`,
     `LabSession`, `LabOracleExecutor`, `LabTaint`, `LabOutput`) unless the
     reference sits inside the module itself or the single cfg-gated
     registration line in fss-runtime/src/lib.rs.
  3. The workspace policy stays `foreign_runtime_role =
     "sealed_laboratory_oracle_only"`.

Exit 0 = production absence proven. Exit 1 = violation, with the evidence
list on stdout. Secret-free: only paths and policy strings are printed.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

LAB_SYMBOLS = re.compile(
    r"fss_runtime::lab\b|runtime::lab\b|\blab::|\bmod lab\b|"
    r"\bLabSession\b|\bLabOracleExecutor\b|\bLabTaint\b|\bLabOutput\b"
)

GATE_LINE = re.compile(
    r'#\[cfg\(any\(feature = "lab-oracle", test\)\)\]'
)

VIOLATIONS: list[str] = []


def violation(msg: str) -> None:
    VIOLATIONS.append(msg)


def _load_toml(path: Path) -> dict | None:
    try:
        with path.open("rb") as fh:
            doc = tomllib.load(fh)
    except Exception as exc:
        violation(f"{path}: failed to parse Cargo.toml: {exc}")
        return None
    if not isinstance(doc, dict):
        violation(f"{path}: Cargo.toml top-level document is not a table")
        return None
    return doc


def _check_dep_table(mf: Path, section: str, table: object) -> None:
    if not isinstance(table, dict):
        return
    for name, dep in table.items():
        if not isinstance(dep, dict):
            continue
        feats = dep.get("features")
        if feats is None:
            continue
        if not isinstance(feats, list):
            violation(f"{mf}: [{section}] dependency '{name}' has non-list features ({type(feats).__name__})")
            continue
        if "lab-oracle" in feats:
            violation(f"{mf}: [{section}] dependency '{name}' enables 'lab-oracle'")


def check_feature_default(repo: Path | None = None) -> None:
    root = REPO if repo is None else repo
    manifest = root / "crates" / "fss-runtime" / "Cargo.toml"
    if not manifest.is_file():
        violation(f"{manifest}: missing fss-runtime Cargo.toml")
        return
    doc = _load_toml(manifest)
    if doc is None:
        return
    features = doc.get("features", {})
    default = features.get("default", [])
    if isinstance(default, list) and "lab-oracle" in default:
        violation(f"{manifest}: 'lab-oracle' listed in default features")
    elif not isinstance(default, list):
        violation(f"{manifest}: 'default' feature list is malformed")
    if not isinstance(features, dict) or "lab-oracle" not in features:
        violation(f"{manifest}: 'lab-oracle' feature missing entirely")

    # Root [workspace.dependencies] may not enable lab-oracle either.
    root_manifest = root / "Cargo.toml"
    if root_manifest.is_file():
        ws_doc = _load_toml(root_manifest)
        if ws_doc is not None:
            _check_dep_table(
                root_manifest,
                "workspace.dependencies",
                ws_doc.get("workspace", {}).get("dependencies", {}),
            )

    # No workspace member may enable or re-export the feature outside dev-dependencies.
    for member in sorted((root / "crates").iterdir()):
        mf = member / "Cargo.toml"
        if not mf.is_file():
            continue
        doc = _load_toml(mf)
        if doc is None:
            continue
        _check_dep_table(mf, "dependencies", doc.get("dependencies", {}))
        _check_dep_table(mf, "build-dependencies", doc.get("build-dependencies", {}))
        targets = doc.get("target", {})
        if isinstance(targets, dict):
            for cfg_expr, cfg_tbl in targets.items():
                if not isinstance(cfg_tbl, dict):
                    continue
                _check_dep_table(mf, f"target.{cfg_expr}.dependencies", cfg_tbl.get("dependencies", {}))
                _check_dep_table(mf, f"target.{cfg_expr}.build-dependencies", cfg_tbl.get("build-dependencies", {}))
        pkg_features = doc.get("features", {})
        if isinstance(pkg_features, dict):
            is_runtime = member.name == "fss-runtime"
            for feat_name, entries in pkg_features.items():
                if is_runtime and feat_name in ("lab-oracle", "default"):
                    continue
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if isinstance(entry, str) and (
                        entry == "lab-oracle" or entry.endswith("/lab-oracle")
                    ):
                        violation(
                            f"{mf}: feature '{feat_name}' propagates 'lab-oracle' via '{entry}'"
                        )


def check_sources(repo: Path | None = None) -> None:
    root = (REPO if repo is None else repo).resolve()
    src_root = root / "crates" / "fss-runtime" / "src"
    lab_dir = src_root / "lab"
    candidates: set[Path] = set()
    candidates.update(p.resolve() for p in (root / "crates").glob("*/src/**/*.rs"))
    candidates.update(p.resolve() for p in (root / "crates").glob("*/examples/**/*.rs"))
    candidates.update(p.resolve() for p in (root / "crates").glob("*/build.rs"))
    for mf in sorted((root / "crates").glob("*/Cargo.toml")):
        doc = _load_toml(mf)
        if doc is None:
            continue
        custom_build = doc.get("package", {}).get("build")
        if isinstance(custom_build, str) and custom_build.strip():
            build_path = (mf.parent / custom_build).resolve()
            if build_path.is_file():
                candidates.add(build_path)
    for rs in sorted(candidates):
        text = rs.read_text(encoding="utf-8")
        if not LAB_SYMBOLS.search(text):
            continue
        if rs == src_root / "lab.rs" or lab_dir in rs.parents:
            continue  # the module itself
        if rs == src_root / "lib.rs":
            # Only a cfg-gated registration may mention the module: the gate
            # attribute on the same line as, or immediately above, the
            # `pub mod lab;` declaration.
            lines = text.splitlines()
            for n, line in enumerate(lines, 1):
                if not LAB_SYMBOLS.search(line):
                    continue
                gated = bool(GATE_LINE.search(line)) or (
                    n >= 2 and GATE_LINE.search(lines[n - 2])
                )
                if not gated:
                    violation(f"{rs}:{n}: ungated lab reference: {line.strip()}")
            continue
        violation(f"{rs}: references the lab surface outside fss-runtime")


def check_policy(repo: Path | None = None) -> None:
    root = REPO if repo is None else repo
    ws = root / "Cargo.toml"
    if not ws.is_file():
        violation(f"{ws}: missing workspace Cargo.toml")
        return
    try:
        with ws.open("rb") as fh:
            doc = tomllib.load(fh)
    except Exception as exc:
        violation(f"{ws}: failed to parse Cargo.toml: {exc}")
        return
    role = (
        doc.get("workspace", {})
        .get("metadata", {})
        .get("fss", {})
        .get("foreign_runtime_role")
    )
    if role != "sealed_laboratory_oracle_only":
        violation(
            f"{ws}: foreign_runtime_role policy changed or missing (expected 'sealed_laboratory_oracle_only', got {role!r})"
        )


def main() -> int:
    check_feature_default()
    check_sources()
    check_policy()
    if VIOLATIONS:
        print("LAB-ORACLE ABSENCE: FAILED (production surface reachable)")
        for v in VIOLATIONS:
            print(f"  - {v}")
        return 1
    print("LAB-ORACLE ABSENCE: proven (feature off by default, no ungated references, policy intact)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
