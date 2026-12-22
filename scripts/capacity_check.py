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
identities — callers must not parse prose. In --qualification mode only,
an explicitly unproven capacity result may continue the lane. The separate
--verify-cargo step checks both Cargo output directories before compiling.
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
    target_path = check_path or os.environ.get("FSS_CAPACITY_PATH", "")
    location = {"path": target_path} if target_path else {}
    if shutil.which("sbh") is None:
        return {
            "state": "unavailable",
            "evidence": "sbh not installed on this host; capacity unproven",
            **location,
        }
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
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        return {"state": "error", "evidence": f"sbh probe failed: {exc}", **location}
    # Permit config banners, never pick one of two conflicting measurements.
    invalid = {"state": "error", "evidence": "invalid sbh capacity report or path", **location}
    try:
        line, = (s for s in proc.stdout.splitlines() if s.lstrip().startswith("{"))
        report = json.loads(line)
    except (ValueError, RecursionError):
        return invalid
    available = next((report[key] for key in (
        "container_available_bytes", "volume_available_bytes", "free_bytes"
    ) if report.get(key) is not None), None)
    mount_point = report.get("mount_point")
    free_pct = report.get("free_pct")
    threshold_pct = report.get("threshold_pct")
    reported_exit = report.get("exit_code", proc.returncode)
    if (
        proc.returncode not in (0, 1)
        or type(reported_exit) is not int or reported_exit != proc.returncode
        or report.get("command", "check") != "check"
        or type(available) is not int or available < 0
        or (target_path and report.get("path", target_path) != target_path)
        or (mount_point is not None and not isinstance(mount_point, str))
        or any(
            value is not None
            and (type(value) not in (int, float) or not 0 <= value <= 100)
            for value in (free_pct, threshold_pct)
        )
    ):
        return invalid
    telemetry: dict = {"availableBytes": available, **location}
    if mount_point is not None:
        telemetry["mountPoint"] = mount_point
    if free_pct is not None:
        telemetry["freePct"] = round(float(free_pct), 2)
    if threshold_pct is not None:
        telemetry["thresholdPct"] = round(float(threshold_pct), 2)
    below_floor = threshold_pct is not None and free_pct is not None and free_pct < threshold_pct
    if proc.returncode == 0 and available >= need_bytes and not below_floor:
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
            + (f" on {mount_point}" if mount_point else "")
            + (f" ({telemetry['freePct']}% free < {telemetry['thresholdPct']}% threshold)"
               if below_floor else "")
            + ": insufficient headroom; reclaim before qualifying or pass --target-dir on a high-free-space volume"
        ),
        **telemetry,
    }


def verify_cargo_directories(path: str) -> int:
    """Require the nested Cargo process itself to witness the checked volume."""
    record = {"checked_path": path}
    try:
        proc = subprocess.run(
            ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
            check=True, stdout=subprocess.PIPE, timeout=60,
        )
        metadata = json.loads(proc.stdout)
        for key in ("target_directory", "build_directory"):
            record[key] = metadata[key]
        if not os.path.isabs(path) or any(value != path for value in record.values()):
            record["error"] = "Cargo output differs from the capacity preflight path"
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError) as exc:
        record["error"] = f"Cargo output directories unavailable: {exc}"
    print(json.dumps(record, sort_keys=True))
    return 3 if "error" in record else 0


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--verify-cargo":
        return verify_cargo_directories(args[1])
    qualifying = args[:1] == ["--qualification"]
    if qualifying:
        args = args[1:]
        if len(args) != 2 or not os.path.isabs(args[1]):
            print(json.dumps({"schema": SCHEMA, "state": "error",
                              "evidence": "qualification requires need_bytes and an absolute output directory"}))
            return 3
    check_path = None
    if args:
        raw_need = args[0]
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
        if len(args) > 1:
            check_path = args[1]
    else:
        need = 10 * 1024**3
    result = probe_sbh(need, check_path=check_path)
    result["schema"] = SCHEMA
    result["needBytes"] = need
    print(json.dumps(result, sort_keys=True))
    if qualifying and result["state"] == "unavailable":
        return 0
    return {"sufficient": 0, "insufficient": 1, "unavailable": 2, "error": 3}[result["state"]]


if __name__ == "__main__":
    sys.exit(main())
