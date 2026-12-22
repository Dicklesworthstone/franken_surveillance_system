#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "MANIFEST.sha256"
DELTA = ROOT / "MANIFEST.delta.sha256"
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


def included(path: Path) -> bool:
    relative = path.relative_to(ROOT)
    if path.name == ".DS_Store" or "__pycache__" in relative.parts or path.suffix in {".pyc", ".pyo"}:
        return False
    if relative in {Path("MANIFEST.sha256"), Path("MANIFEST.delta.sha256")}:
        return False
    if relative.parts and relative.parts[0] in EXCLUDED_TOP_LEVEL:
        return False
    if is_excluded_transient(relative):
        return False
    return not any(relative == prefix or prefix in relative.parents for prefix in EXCLUDED_PREFIXES)


def covered_paths() -> list[Path]:
    paths: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        current = Path(dirpath)
        rel_dir = current.relative_to(ROOT)
        is_root = rel_dir == Path(".")
        pruned: list[str] = []
        for name in dirnames:
            if is_root and name in EXCLUDED_TOP_LEVEL:
                continue
            if name == "__pycache__":
                continue
            rel_child = Path(name) if is_root else rel_dir / name
            if rel_child in EXCLUDED_PREFIXES or is_excluded_transient(rel_child):
                continue
            pruned.append(name)
        dirnames[:] = pruned
        for name in filenames:
            candidate = current / name
            if candidate.is_file() and included(candidate):
                paths.append(candidate)
    return sorted(paths)


entries: list[str] = []
for path in covered_paths():
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    entries.append(f"{digest}  {path.relative_to(ROOT).as_posix()}")
OUTPUT.write_text("\n".join(entries) + "\n", encoding="utf-8")
DELTA.write_text("", encoding="utf-8")
print(f"compacted {OUTPUT.relative_to(ROOT)} with {len(entries)} entries; cleared {DELTA.name}")
