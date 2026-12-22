#!/usr/bin/env bash
# E2E admission qualification for fastmcp_rust integration gates:
#   - INT-FMCP-001 (`fss-x4a.27.56.10`): members [IMP-FMCP-BOUNDARY-001, IMP-FMCP-REQUEST-001]
#   - INT-FMCP-002 (`fss-x4a.27.56.11`): member  [IMP-FMCP-SCHEMA-001]
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/int-fmcp-gates/run_${STAMP}"
mkdir -p "$OUT_DIR"
BOUNDARY_LOG="$OUT_DIR/imp_fmcp_boundary.log"
REQUEST_LOG="$OUT_DIR/imp_fmcp_request.log"
SCHEMA_LOG="$OUT_DIR/imp_fmcp_schema.log"

echo "[int-fmcp] Stage 1/5: IMP-FMCP-BOUNDARY-001 (no MCP escape hatches & bounded capability-scoped control plane)"
cargo test -p fss-runtime \
  --test fss_180_no_mcp_escape_hatches_contract \
  --locked --offline -j 8 -- --nocapture > "$BOUNDARY_LOG" 2>&1

echo "[int-fmcp] Stage 2/5: IMP-FMCP-REQUEST-001 (request-owned regions, durable task projection & cancellation drain)"
cargo test -p fss-runtime \
  --test fss_178_durable_mcp_task_projection_contract \
  --locked --offline -j 8 -- --nocapture > "$REQUEST_LOG" 2>&1
cargo test -p fss-cli \
  --test fss_177_mcp_request_regions_contract \
  --test fss_177_180_mcp_control_plane_conformance \
  --locked --offline -j 8 -- --nocapture >> "$REQUEST_LOG" 2>&1

echo "[int-fmcp] Stage 3/5: IMP-FMCP-SCHEMA-001 (registry-derived schemas, compact schema, control & session lifecycle)"
cargo test -p fss-cli \
  --test mcp_compact_schema_tests \
  --test mcp_control_contract \
  --test mcp_session_lifecycle_contract \
  --locked --offline -j 8 -- --nocapture > "$SCHEMA_LOG" 2>&1

echo "[int-fmcp] Stage 4/5: Validate compiled Rust test counts & write member summaries"
python3 - "$ROOT" "$OUT_DIR" "$BOUNDARY_LOG" "$REQUEST_LOG" "$SCHEMA_LOG" "$STAMP" <<'PY'
import hashlib, json, os, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
b_log, r_log, s_log = [pathlib.Path(a) for a in sys.argv[3:6]]
stamp = sys.argv[6]

def check_log(p: pathlib.Path, expected_suites: int) -> int:
    txt = p.read_text(encoding="utf-8", errors="replace")
    ms = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", txt)
    if len(ms) < expected_suites:
        raise SystemExit(f"{p.name}: expected {expected_suites} ok suites, got {len(ms)}")
    passed = sum(int(m[0]) for m in ms)
    failed = sum(int(m[1]) for m in ms)
    ignored = sum(int(m[2]) for m in ms)
    if passed == 0 or failed > 0 or ignored > 0:
        raise SystemExit(f"{p.name}: invalid counts passed={passed} failed={failed} ignored={ignored}")
    return passed

specs = [
    ("IMP-FMCP-BOUNDARY-001", "fss-x4a.27.27", "INT-FMCP-001", "fss-mcp", "qualification-artifacts/imp-fmcp-boundary-001", check_log(b_log, 1), 1, b_log),
    ("IMP-FMCP-REQUEST-001", "fss-x4a.27.28", "INT-FMCP-001", "fss-mcp", "qualification-artifacts/imp-fmcp-request-001", check_log(r_log, 3), 3, r_log),
    ("IMP-FMCP-SCHEMA-001", "fss-x4a.27.29", "INT-FMCP-002", "fss-api", "qualification-artifacts/imp-fmcp-schema-001", check_log(s_log, 3), 3, s_log),
]

for imp_id, bead_id, gate_id, owner, rel_dir, n_passed, n_suites, lp in specs:
    d = root / rel_dir
    d.mkdir(parents=True, exist_ok=True)
    sp = d / f"summary_{stamp}.json"
    summary = {
        "importId": imp_id,
        "beadId": bead_id,
        "gateId": gate_id,
        "owner": owner,
        "siblingProject": "fastmcp_rust",
        "pinnedSiblingCommit": "17802a32958193883b4417a30ac9ca9809914472",
        "status": "passed",
        "timestampUtc": stamp,
        "testsPassed": n_passed,
        "suitesPassed": n_suites,
        "logSha256": "sha256:" + hashlib.sha256(lp.read_bytes()).hexdigest(),
        "reproCmd": "bash scripts/e2e/int_fmcp_001_002_gates.sh --working-tree",
    }
    tmp = sp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(sp)
    print(f"[int-fmcp] Member PASS {imp_id} ({bead_id}): {n_passed} Rust tests across {n_suites} suites -> {sp}")
PY

echo "[int-fmcp] Stage 5/5: Verify INT-FMCP-001 & INT-FMCP-002 gates + production closure + secret scan"
python3 -m unittest discover -s "$ROOT/tests" -p "test_int_admission_gates.py" -v
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet
python3 "$ROOT/scripts/asupersync_concurrency_guard.py"

for GATE in INT-FMCP-001 INT-FMCP-002; do
  SLUG="$(printf '%s' "$GATE" | tr '[:upper:]' '[:lower:]')"
  USLUG="${SLUG//-/_}"
  G_OUT="$ROOT/qualification-artifacts/${SLUG}/run_${STAMP}"
  mkdir -p "$G_OUT"
  python3 "$ROOT/scripts/int_gate_verifier.py" --gate "$GATE" --repo-root "$ROOT" --out-dir "$G_OUT"
  python3 - "$G_OUT" "$ROOT/qualification-artifacts/${SLUG}/summary_${STAMP}.json" "$GATE" "$USLUG" "$STAMP" <<'PY'
import hashlib, json, pathlib, sys
g_out, summary_path, gate_id, uslug, stamp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
jsonl = g_out / f"{uslug}_events.jsonl"
receipt_path = g_out / f"{uslug}_gate_receipt.json"
req = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
recs = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
for i, r in enumerate(recs, 1):
    miss = sorted(req - set(r))
    if miss or r["failure_identity"] != "none":
        raise SystemExit(f"{gate_id} invalid record {i}: miss={miss} fail={r.get('failure_identity')}")
rec_doc = json.loads(receipt_path.read_text(encoding="utf-8"))
summary = {
    "gateId": gate_id,
    "beadId": rec_doc["beadId"],
    "status": "admitted",
    "timestampUtc": stamp,
    "exactMemberIds": rec_doc["exactMemberIds"],
    "fenceDigest": rec_doc["fenceDigest"],
    "aggregateGateRoot": rec_doc["aggregateGateRoot"],
    "jsonlRecordCount": len(recs),
    "receiptPath": str(receipt_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/int_fmcp_001_002_gates.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[{gate_id}] PASS: {len(recs)} 14-field JSONL records; aggregateGateRoot={rec_doc['aggregateGateRoot']} -> {summary_path}")
PY
  python3 "$ROOT/scripts/secret_leak_scan.py" --path "$G_OUT"
done
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
