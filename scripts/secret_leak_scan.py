#!/usr/bin/env python3
"""Shared marker check and bounded local scanner for qualification outputs.

Run with PATH... or --path PATH. Use --source only for source trees that
contain the checker definitions. Exit 0 for clean, 1 for a finding and 2
for an incomplete scan. Reports never contain paths or matched bytes.
Scan stable POSIX inputs after writers finish. This byte-pattern check
does not decode archives or certify that arbitrary data is secret-free.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

# Declare the scanner and its safe diagnostic vocabulary together. Only
# symbolic class names belong in failure events and qualification receipts.
TOKEN_CLASSES = (
    ("ghp_", "gh_token_classic"),
    ("github_pat_", "gh_token_fine_grained"),
    ("BEGIN OPENSSH PRIVATE KEY", "openssh_key_header"),
    ("BEGIN PRIVATE KEY", "pkcs8_key_header"),
    ("untrusted comment: minisign secret key", "minisign_key_header"),
    ("RWQ", "minisign_key_prefix"),
)
FORBIDDEN_SECRET_TOKENS = tuple(marker for marker, _ in TOKEN_CLASSES)


def scan_for_secret_leaks(payload: Any) -> list[str]:
    """Return any forbidden secret-token markers found in serialized payload."""
    text = json.dumps(payload, sort_keys=True)
    return [tok for tok in FORBIDDEN_SECRET_TOKENS if tok in text]


MAX_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 32_768
MAX_DEPTH = 64
BLOCK = 64 * 1024
MARKERS = tuple(token.encode("ascii") for token in FORBIDDEN_SECRET_TOKENS)
# Source files declare the forbidden prefixes themselves. Look for actual
# token shapes there. Artifact scans additionally reject every bare marker.
# All patterns have a bounded witness shorter than the retained overlap.
SHAPES = re.compile(
    rb"gh[pousr]_[a-zA-Z0-9_]{20}|github_pat_[A-Za-z0-9_]{20}|AKIA[A-Z0-9]{16}"
    rb"|-----BEGIN [A-Z0-9 ]{0,48}PRIVATE KEY-----|RWQ[A-Za-z0-9+/]{20}"
    rb"|untrusted comment: minisign (?:encrypted )?secret key[\r\n]"
)
# Include credential classes checked in ql_security_lane in raw artifacts.
# Limit field widths so even a match split across reads fits in the overlap.
ARTIFACT_CREDENTIALS = re.compile(
    rb"rtsps?://[^/\s:@]{1,255}:[^/\s@]{1,255}@"
    rb"|authorization\s{0,32}:\s{0,32}(?:bearer|basic)\s{1,32}[a-z0-9._+/\-]{8}"
    rb"|cookie\s{0,32}:\s{0,32}[^;\r\n]{0,512}session=[a-z0-9._\-]{8}"
    rb"|(?:secret_access_key|api_secret)\s{0,32}[:=]\s{0,32}[a-z0-9/+_-]{12}"
    rb"|untrusted comment:\s{0,32}minisign encrypted secret key"
)
OVERLAP = 1024


class _Finding(Exception):
    pass


def scan_paths(roots: list[Path], *, source: bool = False) -> tuple[int, dict[str, Any]]:
    """Scan regular files through pinned directory descriptors, without following links."""
    entries = files = consumed = 0

    def result(code: int, reason: str) -> tuple[int, dict[str, Any]]:
        return code, {
            "clean": code == 0, "reason": reason, "filesScanned": files,
            "bytesScanned": consumed, "scope": "source" if source else "artifacts",
        }

    def check_file(fd: int, size: int) -> None:
        nonlocal consumed, files
        if size > MAX_BYTES - consumed:
            raise ValueError("budget")
        remaining = size
        tail = b""
        while remaining:
            data = os.read(fd, min(BLOCK, remaining))
            if not data:
                raise OSError("short read")
            consumed += len(data)
            remaining -= len(data)
            window = tail + data
            if SHAPES.search(window):
                raise _Finding
            if not source and (any(m in window for m in MARKERS)
                               or ARTIFACT_CREDENTIALS.search(window.lower())):
                raise _Finding
            tail = window[-OVERLAP:]
        if os.read(fd, 1):
            raise OSError("input grew")
        files += 1

    def identity(info: os.stat_result) -> tuple[int, ...]:
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    def visit(parent: int, name: str, depth: int) -> None:
        nonlocal entries
        entries += 1
        if depth > MAX_DEPTH or entries > MAX_ENTRIES:
            raise ValueError("budget")
        initial = os.stat(name, dir_fd=parent, follow_symlinks=False)
        directory = stat.S_ISDIR(initial.st_mode)
        if not directory and not stat.S_ISREG(initial.st_mode):
            raise OSError("invalid input type")
        if source and directory and depth and name == "__pycache__":
            return
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        fd = os.open(name, flags, dir_fd=parent)
        try:
            if identity(os.fstat(fd)) != identity(initial):
                raise OSError("changed input")
            if directory:
                with os.scandir(fd) as children:
                    for child in children:
                        visit(fd, child.name, depth + 1)
            else:
                check_file(fd, initial.st_size)
            if (identity(os.fstat(fd)) != identity(initial)
                    or identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity(initial)):
                raise OSError("changed input")
        finally:
            os.close(fd)

    try:
        if not roots:
            return result(2, "missing_input")
        if os.name != "posix" or os.scandir not in os.supports_fd:
            return result(2, "unsupported_filesystem")
        for root in roots:
            before = consumed
            parts = root.parts[1:] if root.anchor else root.parts
            if len(parts) > MAX_DEPTH:
                return result(2, "budget_exceeded")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
            parent = os.open(root.anchor or ".", flags)
            try:
                for part in parts[:-1]:
                    child = os.open(part, flags, dir_fd=parent)
                    os.close(parent)
                    parent = child
                visit(parent, parts[-1] if parts else ".", 0)
            finally:
                os.close(parent)
            if consumed == before:
                return result(2, "empty_input")
    except _Finding:
        return result(1, "forbidden_marker")
    except ValueError:
        return result(2, "budget_exceeded")
    except OSError:
        return result(2, "unsafe_unreadable_or_changed_input")
    return result(0, "clean")


def main(args: list[str]) -> int:
    source = args[:1] == ["--source"]
    roots = []
    words = iter(args[1:] if source else args)
    for word in words:
        if word == "--path":
            word = next(words, "")
        if not word or word.startswith("-"):
            roots = []
            break
        roots.append(Path(word))
    code, report = scan_paths(roots, source=source)
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
