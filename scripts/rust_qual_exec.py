#!/usr/bin/env python3
"""Shared real-Cargo compiled-Rust execution helper for FSS qualification lanes (`RC-18`).

Runs actual `cargo` commands (`--locked --offline`) with hermetic env hygiene and returns
structured execution records (argv, exitCode, durationMs, stdoutDigest, stderrDigest,
status) so qualification lanes never synthesize passing verdicts without compiled Rust.

Zero external dependencies (Python stdlib only).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def run_cargo_verification(
    repo_root: Path,
    cargo_args: list[str],
    *,
    timeout: int = 300,
    target_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute a real locked, offline Cargo command and return a digested verification record."""
    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        return {
            "status": "unavailable",
            "command": ["cargo", *cargo_args],
            "exitCode": 127,
            "durationMs": 0,
            "stdoutDigest": sha256_bytes(b""),
            "stderrDigest": sha256_bytes(b"cargo binary not found in PATH"),
            "detail": "cargo binary not found in PATH",
        }

    argv = [cargo_bin, *cargo_args]
    if target_dir is not None and "--target-dir" not in argv:
        argv.extend(["--target-dir", str(target_dir)])

    env = os.environ.copy()
    env["RCH_ENABLED"] = "false"
    env["CARGO_NET_OFFLINE"] = "true"
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        return {
            "status": "passed" if proc.returncode == 0 else "failed",
            "command": argv,
            "exitCode": proc.returncode,
            "durationMs": duration_ms,
            "stdoutDigest": sha256_bytes(proc.stdout.encode("utf-8", errors="replace")),
            "stderrDigest": sha256_bytes(proc.stderr.encode("utf-8", errors="replace")),
            "stderrTail": proc.stderr[-600:] if proc.returncode != 0 else "",
        }
    except subprocess.TimeoutExpired:
        duration_ms = int((time.monotonic() - t0) * 1000)
        return {
            "status": "failed",
            "command": argv,
            "exitCode": 124,
            "durationMs": duration_ms,
            "stdoutDigest": sha256_bytes(b""),
            "stderrDigest": sha256_bytes(b"cargo verification timed out"),
            "stderrTail": f"timed out after {timeout}s",
        }
