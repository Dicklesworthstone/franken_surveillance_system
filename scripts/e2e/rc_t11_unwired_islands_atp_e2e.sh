#!/usr/bin/env bash
set -euo pipefail

# RC-T11 — Unwired Islands Differential, Scale, SSI & Remote ATP/RaptorQ/PoR TLS 1.3 E2E Suite
# Verifies all 5 RC-17 / RC-T11 deliverables and validates every emitted 14-field JSONL record.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

RUN_ID="${FSS_RUN_ID:-rc-t11-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
LOG_DIR="${FSS_TEST_LOG_DIR:-$ROOT_DIR/target/rc-t11-e2e/$RUN_ID}"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
export RCH_ENABLED=false

echo "[RC-T11] Run ID: $RUN_ID"
echo "[RC-T11] Structured JSONL log dir: $LOG_DIR"

echo "[RC-T11] Step 1/6: Verify production wiring of all 4 previously unwired islands..."
python3 - <<'PY'
from pathlib import Path
checks = [
    ("crates/fss-daemon/src/perception.rs", "LiveCoverageTopologyTracker"),
    ("crates/fss-daemon/src/perception.rs", "gomory_hu::gomory_hu_tree"),
    ("crates/fss-daemon/src/perception.rs", "dominators::dominators"),
    ("crates/fss-daemon/src/supervisor.rs", "reconcile_with_drift_guard"),
    ("crates/fss-reference/src/deployment_session/orient.rs", "AgentStoreIndex::open_with_corrupt_index_rebuild"),
    ("crates/fss-reference/src/deployment_session/follow.rs", "AgentStoreIndex::open_with_corrupt_index_rebuild"),
    ("crates/fss-projection-store/src/combiner.rs", "submit_ssi_round"),
    ("crates/fss-daemon/src/storage.rs", "AtpArchiveReplicationCoordinator"),
    ("crates/fss-daemon/src/storage.rs", "PostRepairDigestGate::reconstruct_and_verify"),
    ("crates/fss-daemon/src/storage.rs", "DeletionClosureExecutor::execute_and_verify"),
]
for rel, needle in checks:
    text = Path(rel).read_text(encoding="utf-8")
    if needle not in text:
        raise SystemExit(f"FAIL: missing production wiring `{needle}` in {rel}")
print(f"[RC-T11] Verified {len(checks)}/{len(checks)} production island wiring anchors.")
PY

echo "[RC-T11] Step 2/6: Island 1 — DBSP 1,000-trace oracle (ALG-ZSET + BRIDGE + DOM + GH) + drift fallback..."
cargo test --locked --offline -j 8 -p fss-daemon --test dbsp_graph_oracle_tests -- --nocapture

echo "[RC-T11] Step 3/6: Island 2 — INT-FNX-001 36/36 differential + /data/projects/franken_networkx CGSE parity..."
cargo test --locked --offline -j 8 -p fss-graph-algorithms --test int_fnx_001_diff_tests -- --nocapture

echo "[RC-T11] Step 4/6: Island 3 — AgentStoreIndex 12,000-root <10ms p95 pagination + 1-byte corruption rebuild..."
cargo test --locked --offline -j 8 -p fss-projection-store --test agent_store_index_scale_tests -- --nocapture

echo "[RC-T11] Step 5/6: Island 4 — DeterministicCommitCombiner SSI write-skew, phantom & 200-round linearizable oracle..."
cargo test --locked --offline -j 8 -p fss-ledger --test ssi_combiner_fault_tests -- --nocapture

echo "[RC-T11] Step 6/6: Island 5 — Remote ATP / RaptorQ GF(256) / PoR eviction guard / cold-host restore / deletion closure over TLS 1.3..."
cargo test --locked --offline -j 8 -p fss-daemon --test atp_raptorq_por_tls13_e2e -- --nocapture

echo "[RC-T11] Validating all emitted 14-field structured JSONL records in $LOG_DIR..."
python3 - "$LOG_DIR" <<'PY'
import json
import sys
from pathlib import Path

log_dir = Path(sys.argv[1])
required_fields = {
    "ts_ms",
    "bead_id",
    "test_name",
    "step_id",
    "correlation_id",
    "plane",
    "seed",
    "latency_ms",
    "obligations_open",
    "input_digest",
    "output_digest",
    "outcome",
    "error_code",
    "detail",
}
expected_globs = [
    "rc_t11_dbsp_*.jsonl",
    "RC-T11_int_fnx_001.jsonl",
    "RC-T11_agent_store_index.jsonl",
    "RC-T11_ssi_combiner.jsonl",
    "RC-T11_atp_raptorq_por_tls13.jsonl",
]

total_records = 0
for pattern in expected_globs:
    matches = sorted(log_dir.glob(pattern))
    if not matches:
        raise SystemExit(f"FAIL: expected structured JSONL log missing for pattern: {log_dir / pattern}")
    for fpath in matches:
        lines = [l for l in fpath.read_text(encoding="utf-8").splitlines() if l.strip()]
        if not lines:
            raise SystemExit(f"FAIL: empty JSONL log: {fpath}")
        for idx, line in enumerate(lines, 1):
            rec = json.loads(line)
            missing = required_fields - set(rec.keys())
            if missing:
                raise SystemExit(f"FAIL: {fpath.name}:{idx} missing fields {sorted(missing)}")
            if rec["outcome"] != "pass":
                raise SystemExit(f"FAIL: {fpath.name}:{idx} non-pass outcome: {rec}")
            total_records += 1

print(f"[RC-T11] PASS: Validated {total_records} structured 14-field JSONL records across {len(expected_globs)} suites.")
PY

echo "[RC-T11] ALL 5 UNWIRED ISLANDS + REMOTE ATP/RAPTORQ/PoR TLS 1.3 E2E PASSED!"
