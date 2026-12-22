#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import sys
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "MANIFEST.sha256"
DELTA = ROOT / "MANIFEST.delta.sha256"
LAYER_NAMES = (BASE.name, DELTA.name)
MANIFEST_FILES = {Path(name) for name in LAYER_NAMES}
EXCLUDED_TOP_LEVEL = {
    ".git",
    ".ee",
    ".beads",
    ".claude",
    ".ntm",
    ".pytest_cache",
    ".ruff_cache",
    ".agent_mail.db",
    "target",
    "dist",
    "secrets",
    "credentials",
    "captures",
    "archive-spool",
    "model-cache",
}
EXCLUDED_PREFIXES = {
    Path("device-fixtures/private"),
    Path("qualification-artifacts"),
    # The standalone web showcase retains its source and films, not local JS dependencies or builds.
    *(Path("website") / name for name in ("node_modules", ".next", "out", ".wrangler", ".ruff_cache")),
    Path("website/art/estate/assets"),
    Path("website/art/estate/build"),
}


def is_excluded_transient(relative: Path) -> bool:
    if relative.parts and relative.parts[0].startswith("storage.sqlite3"):
        return True
    if len(relative.parts) >= 2 and relative.parts[0] == "website" and relative.parts[1].startswith(".next"):
        return True
    return False
LINE = re.compile(r"([0-9a-f]{64})  ([^\r\n]+)")


class ManifestError(ValueError):
    """Fail-closed audit failure carrying every finding from one run, sorted."""

    def __init__(self, findings: list[str] | str) -> None:
        if isinstance(findings, str):
            findings = [findings]
        self.findings: list[str] = sorted(set(findings))
        super().__init__("\n".join(self.findings))


def within_source_tree(relative: Path) -> bool:
    """Directory exclusions apply to the whole subtree. File suffixes do not."""
    if "__pycache__" in relative.parts:
        return False
    if relative.parts and relative.parts[0] in EXCLUDED_TOP_LEVEL:
        return False
    if is_excluded_transient(relative):
        return False
    return not any(relative == prefix or prefix in relative.parents for prefix in EXCLUDED_PREFIXES)


def is_source_path(relative: Path) -> bool:
    """Source inventory policy shared by mounted trees and committed Git objects."""
    return (relative not in MANIFEST_FILES and relative.name != ".DS_Store"
            and relative.suffix not in {".pyc", ".pyo"} and within_source_tree(relative))


def included(path: Path) -> bool:
    return is_source_path(path.relative_to(ROOT))


def source_paths() -> set[str]:
    def walk_error(exc: OSError) -> None:
        raise ManifestError(f"unreadable source directory: {exc}") from exc

    paths: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(ROOT, onerror=walk_error):
        current = Path(dirpath)
        rel_dir = current.relative_to(ROOT)
        pruned: list[str] = []
        for name in dirnames:
            rel_child = rel_dir / name
            if not within_source_tree(rel_child):
                continue
            if (current / name).is_symlink():
                raise ManifestError(f"symlink in source directories: {rel_child}")
            pruned.append(name)
        dirnames[:] = pruned
        for name in filenames:
            candidate = current / name
            if not included(candidate):
                continue
            if not stat.S_ISREG(candidate.lstat().st_mode):
                raise ManifestError(f"not a regular source file: {candidate.relative_to(ROOT)}")
            paths.add(candidate.relative_to(ROOT).as_posix())
    return paths


def parse_manifest_text(name: str, text: str, findings: list[str]) -> dict[str, str]:
    """Apply ADR-0013 equally to disk files and immutable Git blobs, retaining every finding."""
    rows: dict[str, str] = {}
    duplicates: set[str] = set()
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = LINE.fullmatch(line)
        if match is None:
            findings.append(f"malformed {name} line {line_number}")
            continue
        digest, relative_text = match.groups()
        relative = Path(relative_text)
        if (not relative.parts or relative.is_absolute() or ".." in relative.parts
                or relative.as_posix() != relative_text or "\0" in relative_text
                or "\\" in relative_text or PureWindowsPath(relative_text).drive
                or not is_source_path(relative)):
            findings.append(f"unsafe/self-referential or excluded manifest path in {name}: {relative_text}")
            continue
        if relative_text in rows:
            duplicates.add(relative_text)
            continue
        rows[relative_text] = digest
    findings.extend(f"duplicate path in {name}: {relative_text}" for relative_text in sorted(duplicates))
    return rows


def read_manifest_layer(path: Path) -> str:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ManifestError(f"not a regular manifest layer: {path.name}")
    return path.read_text(encoding="utf-8")


def parse_manifest_rows(path: Path, findings: list[str]) -> dict[str, str]:
    try:
        text = read_manifest_layer(path)
    except FileNotFoundError:
        findings.append(f"missing manifest layer: {path.name}")
    except ManifestError as exc:
        findings.extend(exc.findings)
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(f"unreadable manifest layer {path.name}: {exc}")
    else:
        return parse_manifest_text(path.name, text, findings)
    return {}


def parse_manifest(path: Path) -> dict[str, str]:
    findings: list[str] = []
    rows = parse_manifest_rows(path, findings)
    if findings:
        raise ManifestError(findings)
    return rows


def merge_layers(base_rows: dict[str, str], delta_rows: dict[str, str], findings: list[str]) -> dict[str, str]:
    for relative, digest in delta_rows.items():
        if base_rows.get(relative) == digest:
            findings.append(f"redundant unchanged delta entry: {relative}")
    if not base_rows and not delta_rows:
        findings.append("empty effective manifest")
    return base_rows | delta_rows


def compute_manifest_root(entries: dict[str, str]) -> str:
    """BuildProvenance v1 hashes sorted checksum lines. Audit v1 uses binary digests below."""
    canonical = "".join(f"{entries[name]}  {name}\n" for name in sorted(entries))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def audit(base: Path = BASE, delta: Path = DELTA) -> dict[str, object]:
    findings: list[str] = []
    base_rows = parse_manifest_rows(base, findings)
    delta_rows = parse_manifest_rows(delta, findings)
    merged = merge_layers(base_rows, delta_rows, findings)

    expected = source_paths()
    missing = sorted(expected - set(merged))
    stale = sorted(set(merged) - expected)
    if missing:
        findings.append("source files missing from layered manifest: " + ", ".join(missing))
    if stale:
        findings.append("layered manifest lists excluded/unknown files: " + ", ".join(stale))

    for relative in sorted(expected & set(merged)):
        path = ROOT / relative
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != merged[relative]:
            layer = "delta" if relative in delta_rows else "base"
            findings.append(
                f"{layer} manifest digest mismatch: {relative}: expected {merged[relative]}, observed {actual}"
            )

    if findings:
        raise ManifestError(findings)

    root_hasher = hashlib.sha256()
    for relative in sorted(merged):
        root_hasher.update(bytes.fromhex(merged[relative]))
        root_hasher.update(b"\0")
        root_hasher.update(relative.encode("utf-8"))
        root_hasher.update(b"\n")
    return {
        "schema": "fss.repository_manifest_audit.v1",
        "baseEntries": len(base_rows),
        "deltaEntries": len(delta_rows),
        "changedEntries": len(delta_rows.keys() & base_rows.keys()),
        "addedEntries": len(delta_rows.keys() - base_rows.keys()),
        "effectiveEntries": len(merged),
        "effectiveRoot": "sha256:" + root_hasher.hexdigest(),
        "status": "passed",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate the base + incremental FSS repository SHA-256 manifest")
    parser.add_argument("--base", type=Path, default=BASE)
    parser.add_argument("--delta", type=Path, default=DELTA)
    args = parser.parse_args()
    try:
        report = audit(args.base, args.delta)
    except ManifestError as exc:
        for finding in exc.findings:
            print(f"layered manifest audit failed: {finding}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"layered manifest audit failed: {exc}", file=sys.stderr)
        return 1
    for key, value in report.items():
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
