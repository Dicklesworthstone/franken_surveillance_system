#!/usr/bin/env python3
"""scripts/capacity_check.py — host capacity and quarantine preflight for
qualification lanes (FSS-186, bead fss-x4a.26.6).

A qualification lane that runs under disk pressure corrupts evidence and
produces non-reproducible builds (the 2026-08-14 incident class). This check
gives every lane a typed capacity state instead of silent corruption:

  sufficient   — the capacity probe (sbh, the machine's disk-pressure
                 authority) reports the needed headroom is present;
  insufficient — pressure: the lane must refuse with reclaim guidance (the
                 receipt records the typed non-pass state);
  unavailable  — no capacity authority exists on this host (sbh missing):
                 the lane continues but the receipt records capacity as
                 UNPROVEN — never silently treated as proven;
  error        — the authority itself failed: fail closed for heavy lanes.

Output is one JSON object (the typed state + evidence) on stdout. Exit codes:
0 sufficient, 1 insufficient, 2 unavailable, 3 error. These are stable
identities — callers must not parse prose.
"""

import json
import os
import shutil
import subprocess
import sys

SCHEMA = "fss.capacity_check.v1"


def probe_sbh(need_bytes: int, check_path: str | None = None) -> dict:
    """Runs the host's disk-pressure authority (sbh) and maps the result to a
    typed capacity state. sbh is the sanctioned tool for this machine class;
    other hosts report unavailable rather than pretending a probe ran."""
    if shutil.which("sbh") is None:
        return {
            "state": "unavailable",
            "evidence": "sbh not installed on this host; capacity unproven",
        }
    target_path = (check_path or os.environ.get("FSS_CAPACITY_PATH", "")).strip()
    cmd = ["sbh", "check", "--json", "--need", str(need_bytes)]
    target_free = os.environ.get("FSS_CAPACITY_TARGET_FREE", "").strip()
    if target_free:
        cmd += ["--target-free", target_free]
    if target_path:
        cmd.append(target_path)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"state": "error", "evidence": f"sbh probe failed: {exc}"}
    # sbh --json prints one JSON record on stdout (with optional config banners on stderr/stdout).
    available = None
    mount_point = None
    free_pct = None
    threshold_pct = None
    for raw_line in reversed(proc.stdout.strip().splitlines()):
        raw_line = raw_line.strip()
        if not raw_line.startswith("{"):
            continue
        try:
            report = json.loads(raw_line)
            if isinstance(report, dict):
                available = (
                    report.get("container_available_bytes")
                    if report.get("container_available_bytes") is not None
                    else report.get("volume_available_bytes")
                    if report.get("volume_available_bytes") is not None
                    else report.get("free_bytes")
                )
                mount_point = report.get("mount_point")
                free_pct = report.get("free_pct")
                threshold_pct = report.get("threshold_pct")
                break
        except ValueError:
            continue
    telemetry: dict = {"availableBytes": available}
    if target_path:
        telemetry["path"] = target_path
    if mount_point is not None:
        telemetry["mountPoint"] = mount_point
    if free_pct is not None:
        telemetry["freePct"] = round(float(free_pct), 2)
    if threshold_pct is not None:
        telemetry["thresholdPct"] = round(float(threshold_pct), 2)
    if proc.returncode == 0:
        return {
            "state": "sufficient",
            "evidence": f"sbh reports headroom for {need_bytes} bytes"
            + (f" on {mount_point}" if mount_point else ""),
            **telemetry,
        }
    return {
        "state": "insufficient",
        "evidence": (
            f"sbh check --need {need_bytes} refused"
            + (f" on {mount_point} ({telemetry.get('freePct')}% free < {telemetry.get('thresholdPct')}% threshold)" if mount_point and free_pct is not None else "")
            + ": insufficient headroom; reclaim before qualifying or pass --target-dir on a high-free-space volume"
        ),
        **telemetry,
    }


def main() -> int:
    check_path = None
    if len(sys.argv) > 1:
        raw_need = sys.argv[1]
        try:
            need = int(raw_need)
        except ValueError:
            need = -1
        if need <= 0:
            payload = {
                "schema": SCHEMA,
                "state": "error",
                "needBytes": raw_need,
                "evidence": f"invalid need_bytes argument {raw_need!r}: must be a positive integer",
            }
            print(json.dumps(payload, sort_keys=True))
            return 3
        if len(sys.argv) > 2:
            check_path = sys.argv[2]
    else:
        need = 10 * 1024**3
    result = probe_sbh(need, check_path=check_path)
    result["schema"] = SCHEMA
    result["needBytes"] = need
    print(json.dumps(result, sort_keys=True))
    return {"sufficient": 0, "insufficient": 1, "unavailable": 2, "error": 3}[result["state"]]


if __name__ == "__main__":
    sys.exit(main())
