#!/usr/bin/env python3
"""scripts/ql_perf_lane.py — Reusable qualification lane `QL-PERF-001`
(performance/energy, bead `fss-x4a.29.19`) + standalone bundle verifier.

Source contract (`docs/LOCAL_QUALIFICATION_WITH_DSR.md`):
  `QL-PERF-001` — performance/energy:
  "Same-binary A/A/B, semantic digests, percentile distributions,
  thermal/energy counters, workload manifest, regression thresholds."

Architecture:
  1. Verifies normative doc wording, SLO/operation-cost registry consistency
     (`scripts/slo_validate.py`, `tests/test_slo_operation_cost_consistency.py`),
     and the "no free wins" rule in `docs/PERF_LEDGER.md`.
  2. Builds a content-addressed workload manifest pinning the exact executable,
     input corpus digest, sample/warmup counts, and regression/noise/thermal
     thresholds.
  3. Runs a real interleaved same-binary A/A/B benchmark with bit-exact
     semantic digests on every sample, computing full percentile distributions
     (min/p50/p90/p95/p99/max/iqr), A/A noise calibration, and A/B regression
     gates. Any semantic digest mismatch fails closed immediately ("no free
     wins").
  4. Probes real host `/sys/class/thermal` and `/sys/class/powercap` counters
     before and after the run, recording honest typed `available` vs
     `unavailable_on_host` status (never fabricating telemetry).
  5. Persists `perf_lane_events.jsonl` and child proof artifacts before
     atomically writing root-last `ql_perf_001_receipt.json`
     (`fss.ql_perf_001_receipt.v1`), verifiable standalone via `verify-bundle`.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402
import rust_qual_exec  # noqa: E402
import secret_leak_scan  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.ql_perf_001_receipt.v1"
EVENT_SCHEMA = "fss.ql_perf_001_event.v1"
LANE_ID = "QL-PERF-001"
BEAD_ID = "fss-x4a.29.19"

SUPPORTED_WORKLOAD_PROFILES = frozenset(
    {
        "deterministic-reference-micro",
        "evidence-digest-and-tile-filter",
    }
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "capacity_pressure",
        "cancel",
        "corrupt_receipt",
        "semantic_digest_mismatch",
        "noise_floor_exceeded",
        "thermal_drift",
        "regression_threshold_breached",
        "unsupported_tuple",
        "missing_oracle",
    }
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _write_child_proof(artifacts_dir: Path, name: str, payload: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def _check_normative_lane_doc(repo_root: Path) -> dict[str, Any]:
    doc_path = repo_root / "docs" / "LOCAL_QUALIFICATION_WITH_DSR.md"
    if not doc_path.is_file():
        return {"ok": False, "docSha256": None, "findings": [f"missing {doc_path}"]}
    raw = doc_path.read_bytes()
    text = raw.decode("utf-8")
    heading = "### `QL-PERF-001` — performance/energy"
    findings: list[str] = []
    if heading not in text:
        findings.append(f"missing exact heading {heading!r} in docs/LOCAL_QUALIFICATION_WITH_DSR.md")
    else:
        section = text.split(heading, 1)[1].split("\n### ", 1)[0]
        norm = " ".join(section.split()).lower()
        for phrase in (
            "same-binary a/a/b",
            "semantic digests",
            "percentile distributions",
            "thermal/energy counters",
            "workload manifest",
            "regression thresholds",
        ):
            if phrase not in norm:
                findings.append(f"QL-PERF-001 section missing required scope term: {phrase!r}")
    return {"ok": not findings, "docSha256": sha256_bytes(raw), "heading": heading, "findings": findings}


def _collect_identity(repo_root: Path, host_id: str, target: str, workload_profile: str) -> dict[str, Any]:
    def _git(*args: str) -> str:
        proc = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True, timeout=30)
        return proc.stdout.strip() if proc.returncode == 0 else "unavailable"

    def _fsha(rel: str) -> str:
        p = repo_root / rel
        return sha256_bytes(p.read_bytes()) if p.is_file() else "missing"

    sib_digest = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    exe_path = Path(sys.executable).resolve()
    exe_sha = sha256_bytes(exe_path.read_bytes()) if exe_path.is_file() else "unavailable"
    return {
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "siblingClosureDigest": sib_digest,
        "rustToolchainSha256": _fsha("rust-toolchain.toml"),
        "cargoLockSha256": _fsha("Cargo.lock"),
        "operationCostRegistrySha256": _fsha("architecture/operation_cost_registry.toml"),
        "localQualificationTomlSha256": _fsha("architecture/local_qualification.toml"),
        "sameBinarySha256": exe_sha,
        "hostId": host_id,
        "hostPlatform": platform.platform(),
        "cpuCount": os.cpu_count() or 1,
        "target": target,
        "workloadProfile": workload_profile,
    }


def _run_subprocess_check(repo_root: Path, argv: list[str], *, timeout: int = 45) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(argv, cwd=str(repo_root), capture_output=True, text=True, timeout=timeout)
    elapsed_ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    first_line = combined.strip().splitlines()[0][:240] if combined.strip() else ""
    return {
        "argv": argv,
        "returncode": proc.returncode,
        "ok": proc.returncode == 0,
        "elapsedMs": elapsed_ms,
        "outputDigest": sha256_bytes(combined.encode("utf-8")),
        "summary": first_line,
    }


def _check_slo_and_cost_constitution(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []
    slo_res = _run_subprocess_check(repo_root, [sys.executable, "scripts/slo_validate.py"])
    cost_res = _run_subprocess_check(repo_root, [sys.executable, "tests/test_slo_operation_cost_consistency.py"])
    if not slo_res["ok"]:
        findings.append(f"slo_validate.py failed (rc={slo_res['returncode']}): {slo_res['summary']}")
    if not cost_res["ok"]:
        findings.append(f"test_slo_operation_cost_consistency.py failed (rc={cost_res['returncode']})")

    cost_path = repo_root / "architecture" / "operation_cost_registry.toml"
    op_count = 0
    if not cost_path.is_file():
        findings.append("missing architecture/operation_cost_registry.toml")
    else:
        doc = tomllib.loads(cost_path.read_text(encoding="utf-8"))
        op_count = len(doc.get("operation") or doc.get("operations") or [])
        if op_count == 0:
            findings.append("operation_cost_registry.toml has zero operations")

    ledger_path = repo_root / "docs" / "PERF_LEDGER.md"
    no_free_wins_present = False
    if not ledger_path.is_file():
        findings.append("missing docs/PERF_LEDGER.md")
    else:
        ledger_txt = ledger_path.read_text(encoding="utf-8").lower()
        no_free_wins_present = "not a win" in ledger_txt
        if not no_free_wins_present:
            findings.append("docs/PERF_LEDGER.md missing explicit no-free-wins invariant")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "sloValidate": slo_res,
        "sloCostConsistency": cost_res,
        "operationCostRows": op_count,
        "noFreeWinsRulePresent": no_free_wins_present,
        "findings": findings,
    }


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo]) * (1.0 - frac) + float(sorted_vals[hi]) * frac


def _summarize_distribution(samples_ns: list[int]) -> dict[str, Any]:
    ordered = sorted(samples_ns)
    p25 = _percentile(ordered, 25.0)
    p50 = _percentile(ordered, 50.0)
    p75 = _percentile(ordered, 75.0)
    p90 = _percentile(ordered, 90.0)
    p95 = _percentile(ordered, 95.0)
    p99 = _percentile(ordered, 99.0)
    mean_v = statistics.fmean(ordered) if ordered else 0.0
    stdev_v = statistics.pstdev(ordered) if len(ordered) > 1 else 0.0
    return {
        "sampleCount": len(ordered),
        "minNs": ordered[0] if ordered else 0,
        "p50Ns": round(p50, 2),
        "p90Ns": round(p90, 2),
        "p95Ns": round(p95, 2),
        "p99Ns": round(p99, 2),
        "maxNs": ordered[-1] if ordered else 0,
        "meanNs": round(mean_v, 2),
        "iqrNs": round(p75 - p25, 2),
        "cvPct": round((stdev_v / mean_v * 100.0) if mean_v > 0 else 0.0, 3),
    }


def probe_thermal_and_energy() -> dict[str, Any]:
    """Reads real Linux thermal/RAPL sysfs counters; reports honest `unavailable_on_host`
    when absent or unreadable without fabricating numbers."""
    thermal_zones: list[dict[str, Any]] = []
    thermal_root = Path("/sys/class/thermal")
    if thermal_root.is_dir():
        for zone in sorted(thermal_root.glob("thermal_zone*")):
            tfile = zone / "temp"
            if not tfile.is_file():
                continue
            try:
                raw_mc = int(tfile.read_text(encoding="utf-8").strip())
                ztype = (zone / "type").read_text(encoding="utf-8").strip() if (zone / "type").is_file() else zone.name
                thermal_zones.append({"zone": zone.name, "type": ztype, "tempC": round(raw_mc / 1000.0, 2)})
            except (OSError, ValueError):
                continue

    energy_counters: list[dict[str, Any]] = []
    rapl_root = Path("/sys/class/powercap")
    if rapl_root.is_dir():
        for domain in sorted(rapl_root.glob("intel-rapl*")):
            efile = domain / "energy_uj"
            if not efile.is_file():
                continue
            try:
                energy_uj = int(efile.read_text(encoding="utf-8").strip())
                dname = (domain / "name").read_text(encoding="utf-8").strip() if (domain / "name").is_file() else domain.name
                energy_counters.append({"domain": domain.name, "name": dname, "energyUj": energy_uj})
            except (OSError, ValueError):
                continue

    return {
        "thermalStatus": "available" if thermal_zones else "unavailable_on_host",
        "thermalZones": thermal_zones,
        "energyStatus": "available" if energy_counters else "unavailable_on_host",
        "energyCounters": energy_counters,
    }


def _deterministic_workload_bytes(seed: int, blocks: int = 128) -> list[bytes]:
    chunks: list[bytes] = []
    state = hashlib.sha256(f"fss-ql-perf-001-corpus:{seed}".encode("utf-8")).digest()
    for i in range(blocks):
        state = hashlib.sha256(state + i.to_bytes(4, "big")).digest()
        chunks.append(state * 16)  # 512 bytes per chunk (64 KiB total for blocks=128)
    return chunks


def _run_kernel_reference(chunks: list[bytes]) -> str:
    """Reference path: per-chunk canonical SHA-256 chain + 8-bit tile checksum."""
    acc = hashlib.sha256()
    tile_sum = 0
    for ch in chunks:
        h = hashlib.sha256(ch).digest()
        acc.update(h)
        tile_sum = (tile_sum + sum(ch)) & 0xFFFFFFFF
    acc.update(tile_sum.to_bytes(4, "big"))
    return "sha256:" + acc.hexdigest()


def _run_kernel_candidate(chunks: list[bytes], *, corrupt_semantic: bool = False) -> str:
    """Same-binary candidate path: semantically identical output digest unless fault-injected."""
    if corrupt_semantic:
        # Deliberately skips work to be faster while producing a DIFFERENT semantic digest (no free wins!).
        return "sha256:" + hashlib.sha256(chunks[0]).hexdigest()
    acc = hashlib.sha256()
    tile_sum = 0
    for ch in chunks:
        acc.update(hashlib.sha256(ch).digest())
        tile_sum = (tile_sum + sum(ch)) & 0xFFFFFFFF
    acc.update(tile_sum.to_bytes(4, "big"))
    return "sha256:" + acc.hexdigest()


def _run_same_binary_aab(
    *,
    seed: int,
    samples: int,
    warmup: int,
    max_aa_drift_pct: float,
    max_ab_regression_pct: float,
    max_thermal_delta_c: float,
    fault_mode: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Executes interleaved same-binary A1 / A2 / B measurements with thermal/energy bracketing.
    Records BOTH process CPU time (`process_time_ns`) and wall-clock time (`perf_counter_ns`).
    Gating uses median CPU time (robust to shared-host preemption spikes while faithfully
    detecting genuine regressions and noise faults) and requires bit-exact semantic digests."""
    chunks = _deterministic_workload_bytes(seed)
    corpus_digest = sha256_bytes(b"".join(chunks))

    manifest = {
        "schema": "fss.ql_perf_001_workload_manifest.v1",
        "seed": seed,
        "blockCount": len(chunks),
        "blockBytes": len(chunks[0]),
        "totalCorpusBytes": sum(len(c) for c in chunks),
        "corpusDigest": corpus_digest,
        "warmupIterations": warmup,
        "measuredSamplesPerArm": samples,
        "interleavingOrder": "A1,A2,B per iteration",
        "gatingClock": "process_cpu_time_ns_median_with_wall_clock_recorded",
        "thresholds": {
            "maxAaMedianDriftPct": max_aa_drift_pct,
            "maxAbMedianRegressionPct": max_ab_regression_pct,
            "maxThermalDeltaC": max_thermal_delta_c,
        },
        "ok": True,
        "verdict": "passed",
    }

    thermal_before = probe_thermal_and_energy()

    # Warmup outside timing window.
    for _ in range(warmup):
        _run_kernel_reference(chunks)
        _run_kernel_candidate(chunks, corrupt_semantic=False)

    a1_cpu_ns: list[int] = []
    a2_cpu_ns: list[int] = []
    b_cpu_ns: list[int] = []
    a1_wall_ns: list[int] = []
    a2_wall_ns: list[int] = []
    b_wall_ns: list[int] = []
    digests_a1: set[str] = set()
    digests_a2: set[str] = set()
    digests_b: set[str] = set()

    corrupt_b = fault_mode == "semantic_digest_mismatch"
    for _ in range(samples):
        c0, w0 = time.process_time_ns(), time.perf_counter_ns()
        d1 = _run_kernel_reference(chunks)
        c1, w1 = time.process_time_ns(), time.perf_counter_ns()
        d2 = _run_kernel_reference(chunks)
        c2, w2 = time.process_time_ns(), time.perf_counter_ns()
        db = _run_kernel_candidate(chunks, corrupt_semantic=corrupt_b)
        c3, w3 = time.process_time_ns(), time.perf_counter_ns()

        a1_cpu_ns.append(max(1, c1 - c0))
        a2_cpu_ns.append(max(1, c2 - c1))
        b_cpu_ns.append(max(1, c3 - c2))
        a1_wall_ns.append(max(1, w1 - w0))
        a2_wall_ns.append(max(1, w2 - w1))
        b_wall_ns.append(max(1, w3 - w2))
        digests_a1.add(d1)
        digests_a2.add(d2)
        digests_b.add(db)

    thermal_after = probe_thermal_and_energy()

    # Apply deterministic fault injections ONLY to test gate enforcement honestly.
    if fault_mode == "noise_floor_exceeded":
        a2_cpu_ns = [v * 3 for v in a2_cpu_ns]
        a2_wall_ns = [v * 3 for v in a2_wall_ns]
    elif fault_mode == "regression_threshold_breached":
        b_cpu_ns = [v * 4 for v in b_cpu_ns]
        b_wall_ns = [v * 4 for v in b_wall_ns]

    dist_a1 = _summarize_distribution(a1_cpu_ns)
    dist_a2 = _summarize_distribution(a2_cpu_ns)
    dist_b = _summarize_distribution(b_cpu_ns)
    wall_a1 = _summarize_distribution(a1_wall_ns)
    wall_a2 = _summarize_distribution(a2_wall_ns)
    wall_b = _summarize_distribution(b_wall_ns)

    aa_drift_pct = (
        abs(dist_a2["p50Ns"] - dist_a1["p50Ns"]) / dist_a1["p50Ns"] * 100.0
        if dist_a1["p50Ns"] > 0
        else 0.0
    )
    ab_p50_change_pct = (
        (dist_b["p50Ns"] - dist_a1["p50Ns"]) / dist_a1["p50Ns"] * 100.0
        if dist_a1["p50Ns"] > 0
        else 0.0
    )

    # Compute thermal delta if sensors were readable.
    max_observed_thermal_delta_c: float | None = None
    if thermal_before["thermalZones"] and thermal_after["thermalZones"]:
        before_map = {z["zone"]: z["tempC"] for z in thermal_before["thermalZones"]}
        deltas = [
            abs(z["tempC"] - before_map[z["zone"]])
            for z in thermal_after["thermalZones"]
            if z["zone"] in before_map
        ]
        if deltas:
            max_observed_thermal_delta_c = round(max(deltas), 2)
    if fault_mode == "thermal_drift":
        max_observed_thermal_delta_c = round(max_thermal_delta_c + 12.5, 2)

    findings: list[str] = []
    semantic_match = (
        len(digests_a1) == 1
        and len(digests_a2) == 1
        and len(digests_b) == 1
        and digests_a1 == digests_a2 == digests_b
    )
    if not semantic_match:
        findings.append(
            f"semantic digest mismatch (no-free-wins violation): a1={sorted(digests_a1)} a2={sorted(digests_a2)} b={sorted(digests_b)}"
        )
    if aa_drift_pct > max_aa_drift_pct:
        findings.append(
            f"A/A calibration noise floor exceeded: drift={aa_drift_pct:.2f}% > max={max_aa_drift_pct:.2f}%"
        )
    if ab_p50_change_pct > max_ab_regression_pct:
        findings.append(
            f"A/B median CPU regression threshold breached: delta={ab_p50_change_pct:.2f}% > max={max_ab_regression_pct:.2f}%"
        )
    if max_observed_thermal_delta_c is not None and max_observed_thermal_delta_c > max_thermal_delta_c:
        findings.append(
            f"thermal drift exceeded threshold: delta={max_observed_thermal_delta_c:.2f}C > max={max_thermal_delta_c:.2f}C"
        )

    aab_result = {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "semanticDigestsMatch": semantic_match,
        "referenceDigest": sorted(digests_a1)[0] if digests_a1 else None,
        "candidateDigest": sorted(digests_b)[0] if digests_b else None,
        "distributions": {
            "A1": dist_a1,
            "A2": dist_a2,
            "B": dist_b,
        },
        "wallDistributions": {
            "A1": wall_a1,
            "A2": wall_a2,
            "B": wall_b,
        },
        "aaMedianDriftPct": round(aa_drift_pct, 3),
        "abMedianChangePct": round(ab_p50_change_pct, 3),
        "thermalEnergy": {
            "before": thermal_before,
            "after": thermal_after,
            "maxObservedThermalDeltaC": max_observed_thermal_delta_c,
        },
        "findings": findings,
    }
    return manifest, aab_result


def _execute_perf_cargo_check(repo_root: Path) -> dict[str, Any]:
    """Run real compiled Rust check on performance-critical fss-tensor crate via cargo --locked --offline."""
    cmd = ["cargo", "check", "--locked", "--offline", "-p", "fss-tensor"]
    rec = rust_qual_exec.run_cargo_verification(repo_root, cmd[1:])
    if rec["status"] == "unavailable":
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, check=False)
        return {"ok": proc.returncode == 0, "status": "passed" if proc.returncode == 0 else "failed", "command": cmd, "exitCode": proc.returncode}
    return {"ok": rec["status"] == "passed", **rec}


def run_perf_lane(
    repo_root: Path,
    bundle_dir: Path,
    *,
    host_id: str = "local-controlled-host",
    target: str = "x86_64-unknown-linux-gnu",
    workload_profile: str = "deterministic-reference-micro",
    seed: int = 20260831,
    samples: int = 15,
    warmup: int = 3,
    max_aa_drift_pct: float = 50.0,
    max_ab_regression_pct: float = 50.0,
    max_thermal_delta_c: float = 10.0,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    execute_cargo: bool | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Executes the reusable `QL-PERF-001` performance/energy qualification lane."""
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}; expected one of {sorted(VALID_FAULT_MODES)}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")
    if samples < 5:
        raise ValueError("samples must be >= 5 for meaningful percentiles")

    started_ns = time.time_ns()
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "perf_lane_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit_event(phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "laneId": LANE_ID,
                "beadId": BEAD_ID,
                "seed": seed,
                "workloadProfile": workload_profile,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    identity = _collect_identity(repo_root, host_id, target, workload_profile)
    contract_basis_digest = sha256_bytes(
        canonical_json_bytes({"lane": LANE_ID, "identity": identity, "seed": seed, "samples": samples})
    )

    doc_res = _check_normative_lane_doc(repo_root)
    if not doc_res["ok"]:
        findings.extend(doc_res["findings"])
    _emit_event(
        "normative_traceability",
        "pass",
        "pass" if doc_res["ok"] else "fail",
        "passed" if doc_res["ok"] else "failed",
        "verified QL-PERF-001 wording in docs/LOCAL_QUALIFICATION_WITH_DSR.md",
        docSha256=doc_res.get("docSha256"),
    )

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "unsupported_tuple" or workload_profile not in SUPPORTED_WORKLOAD_PROFILES:
        lane_state = "unsupported_tuple"
        findings.append(f"unsupported workload/target tuple: profile={workload_profile!r} target={target!r}")
        _emit_event("tuple_preflight", "supported_tuple", "unsupported_tuple", "unsupported", "unsupported tuple refused")
    elif fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("injected dirty source/sibling closure refused before performance measurement")
        _emit_event("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused fail-closed")
    elif fault_mode == "capacity_pressure":
        lane_state = "quarantined_out_of_space"
        cleanup_state = "quarantined_insufficient_disk_headroom"
        findings.append("host storage capacity insufficient; perf lane quarantined without blessing root")
        _emit_event("capacity_preflight", "sufficient", "insufficient", "failed", "disk headroom insufficient")
    elif fault_mode == "missing_oracle":
        lane_state = "unavailable_oracle"
        findings.append("required performance reference oracle unavailable; typed non-pass")
        _emit_event("oracle_preflight", "available", "unavailable", "unavailable", "oracle unavailable")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append("perf lane cancelled at request->drain->finalize boundary; no qualifying root published")
        _emit_event("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        slo_res = _check_slo_and_cost_constitution(repo_root)
        manifest_doc, aab_res = _run_same_binary_aab(
            seed=seed,
            samples=samples,
            warmup=warmup,
            max_aa_drift_pct=max_aa_drift_pct,
            max_ab_regression_pct=max_ab_regression_pct,
            max_thermal_delta_c=max_thermal_delta_c,
            fault_mode=fault_mode,
        )

        for name, res_obj in (
            ("slo_and_cost_constitution", slo_res),
            ("workload_manifest", manifest_doc),
            ("same_binary_aab", aab_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, res_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"perf check {name} failed: {cdoc.get('findings')}")
            _emit_event(
                f"perf_check:{name}",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                f"executed {name}",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode == "semantic_digest_mismatch":
            lane_state = "failed_semantic_digest_mismatch"
        elif fault_mode == "noise_floor_exceeded":
            lane_state = "failed_performance_noise"
        elif fault_mode == "thermal_drift":
            lane_state = "failed_thermal_drift"
        elif fault_mode == "regression_threshold_breached":
            lane_state = "failed_regression_threshold"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = bundle_dir / child_artifacts["same_binary_aab"]["relativePath"]
            corrupt_target.write_text("{corrupt-perf-child-json", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; perf root withheld")
            _emit_event("receipt_integrity_check", "sha256_match", "corrupt_json", "failed", "corrupt child receipt detected")
        elif findings:
            lane_state = "failed"

    jsonl_bytes = "".join(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    finished_ns = time.time_ns()
    ok = (not findings) and lane_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "laneId": LANE_ID,
        "laneTitle": "performance/energy",
        "beadId": BEAD_ID,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "ok": ok,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "normativeSource": doc_res,
        "identity": identity,
        "eventsLog": {
            "relativePath": events_path.relative_to(bundle_dir).as_posix(),
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "childArtifacts": child_artifacts,
        "cleanupState": cleanup_state,
        "cost": {
            "wallDurationMs": max(0, (finished_ns - started_ns) // 1_000_000),
            "eventCount": len(events),
            "childArtifactCount": len(child_artifacts),
            "samplesPerArm": samples,
        },
        "excludedDimensions": [
            "dedicated_isolated_bare_metal_rust_release_binary_benchmarks_owned_by_consuming_gate",
            "hardware_wall_power_meter_and_gpu_accelerator_energy_campaigns",
            "docs_perf_ledger_preexisting_entry_formatting_audit",
        ],
        "replayCommand": (
            f"python3 scripts/ql_perf_lane.py run --bundle-dir <DIR> "
            f"--seed {seed} --samples {samples} --host-id {host_id} --target {target}"
        ),
        "recoveryGuidance": (
            "QL-PERF-001 passed: same-binary A/A/B semantic digests and percentiles verified root-last"
            if ok
            else f"QL-PERF-001 non-pass ({lane_state}): check perf_lane_events.jsonl and same_binary_aab.json, isolate host load/thermals, and re-run"
        ),
    }

    run_cargo = (
        execute_cargo
        if execute_cargo is not None
        else os.environ.get("FSS_LANE_EXECUTE_CARGO", "").lower() in ("1", "true", "yes")
    )
    if run_cargo and lane_state == "passed":
        cargo_res = _execute_perf_cargo_check(repo_root)
        if not cargo_res["ok"]:
            lane_state = "failed_cargo_verification"
            findings.append(f"compiled Rust perf check failed (exit={cargo_res.get('exitCode')})")
            receipt["ok"] = False
            receipt["verdict"] = "failed"
            receipt["state"] = lane_state
        receipt["cargoVerification"] = cargo_res

    secret_leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if secret_leaks:
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, f"secret tokens detected: {secret_leaks}"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "ql_perf_001_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    """Standalone bundle verifier: validates a retained `QL-PERF-001` bundle
    without trusting or reading the originating workspace."""
    findings: list[str] = []
    receipt_path = bundle_dir / "ql_perf_001_receipt.json"
    if not receipt_path.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing receipt {receipt_path}"]}
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [f"failed parsing receipt: {exc}"]}

    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("laneId") != LANE_ID:
        findings.append("receipt schema or laneId mismatch")

    recorded_digest = receipt.get("bundleDigest")
    body_for_hash = {k: v for k, v in receipt.items() if k != "bundleDigest"}
    recomputed_digest = sha256_bytes(canonical_json_bytes(body_for_hash))
    if recorded_digest != recomputed_digest:
        findings.append(f"bundleDigest tamper mismatch: recorded={recorded_digest} recomputed={recomputed_digest}")

    leaks = secret_leak_scan.scan_for_secret_leaks(receipt)
    if leaks:
        findings.append(f"secret tokens present in bundle receipt: {leaks}")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_raw = str(receipt.get("expiresAtUtc", ""))
        exp_dt = dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append(f"bundle receipt expired at {exp_raw} (checked at {check_now.isoformat()})")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc timestamp: {exc}")

    if receipt.get("ok") is not True or receipt.get("state") != "passed" or receipt.get("verdict") != "passed":
        findings.append(f"receipt is non-pass (state={receipt.get('state')!r}, verdict={receipt.get('verdict')!r})")

    ev_meta = receipt.get("eventsLog") or {}
    ev_path = qualification_receipt.safe_bundle_path(bundle_dir, ev_meta.get("relativePath"))
    if ev_path is None or not ev_path.is_file():
        findings.append("missing or out-of-bundle events log file")
    else:
        raw_ev = ev_path.read_bytes()
        if sha256_bytes(raw_ev) != ev_meta.get("sha256"):
            findings.append("events log sha256 mismatch")
        lines = [ln for ln in raw_ev.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        if len(lines) != ev_meta.get("recordCount"):
            findings.append(f"events log line count mismatch: {len(lines)} != {ev_meta.get('recordCount')}")
        for idx, ln in enumerate(lines, 1):
            try:
                obj = json.loads(ln)
                if obj.get("schema") != EVENT_SCHEMA or obj.get("seq") != idx:
                    findings.append(f"events log line {idx} invalid schema or seq")
            except json.JSONDecodeError:
                findings.append(f"events log line {idx} invalid JSON")

    children = receipt.get("childArtifacts") or {}
    if receipt.get("state") == "passed":
        for req_child in ("slo_and_cost_constitution", "workload_manifest", "same_binary_aab"):
            if req_child not in children:
                findings.append(f"missing required child artifact entry: {req_child}")
    for key, meta in children.items():
        cpath = qualification_receipt.safe_bundle_path(bundle_dir, meta.get("relativePath"))
        if cpath is None or not cpath.is_file():
            findings.append(f"child artifact {key} missing or escapes bundle directory")
            continue
        raw_c = cpath.read_bytes()
        if sha256_bytes(raw_c) != meta.get("sha256"):
            findings.append(f"child artifact {key} sha256 mismatch")
        try:
            cdoc = json.loads(raw_c.decode("utf-8"))
            cbody = {k: v for k, v in cdoc.items() if k != "proofDigest"}
            recomputed_child = sha256_bytes(canonical_json_bytes(cbody))
            if (
                cdoc.get("ok") is not True
                or cdoc.get("proofDigest") != meta.get("proofDigest")
                or cdoc.get("proofDigest") != recomputed_child
            ):
                findings.append(f"child artifact {key} non-pass or proofDigest mismatch")
            if key == "same_binary_aab" and cdoc.get("semanticDigestsMatch") is not True:
                findings.append("same_binary_aab child artifact does not prove semanticDigestsMatch")
        except (UnicodeDecodeError, json.JSONDecodeError):
            findings.append(f"child artifact {key} corrupt JSON")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "laneId": LANE_ID,
        "bundleDigest": recorded_digest,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QL-PERF-001 reusable performance/energy lane and standalone verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--host-id", default="local-controlled-host")
    p_run.add_argument("--target", default="x86_64-unknown-linux-gnu")
    p_run.add_argument("--workload-profile", default="deterministic-reference-micro")
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--samples", type=int, default=15)
    p_run.add_argument("--warmup", type=int, default=3)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_run.add_argument("--execute-cargo", action="store_true")

    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_perf_lane(
                args.repo_root,
                args.bundle_dir,
                host_id=args.host_id,
                target=args.target,
                workload_profile=args.workload_profile,
                seed=args.seed,
                samples=args.samples,
                warmup=args.warmup,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="ql-perf-001-") as td:
                res = run_perf_lane(
                    args.repo_root,
                    Path(td),
                    host_id=args.host_id,
                    target=args.target,
                    workload_profile=args.workload_profile,
                    seed=args.seed,
                    samples=args.samples,
                    warmup=args.warmup,
                    expiry_hours=args.expiry_hours,
                    fault_mode=args.fault_mode,
                execute_cargo=args.execute_cargo or None,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
