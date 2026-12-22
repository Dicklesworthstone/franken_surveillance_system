#!/usr/bin/env bash
# E2E admission qualification for all three INT-FNX-001 member imports in fss-graph-algorithms:
#   - IMP-FNX-ALG-001     (`fss-x4a.27.22`)
#   - IMP-FNX-CGSE-001    (`fss-x4a.27.23`)
#   - IMP-FNX-WITNESS-001 (`fss-x4a.27.24`)
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/imp-fnx-admission/run_${STAMP}"
mkdir -p "$OUT_DIR"
JSONL_OUT="$OUT_DIR/imp_fnx_events.jsonl"
DIFF_LOG="$OUT_DIR/int_fnx_001_diff_tests.log"
CONTRACT_LOG="$OUT_DIR/imp_fnx_admission_contracts.log"
: > "$JSONL_OUT"

echo "[imp-fnx] Stage 1/3: Clippy -D warnings on fss-graph-algorithms admission & differential suites"
cargo clippy -p fss-graph-algorithms \
  --test int_fnx_001_diff_tests \
  --test imp_fnx_admission_contracts \
  --locked --offline -j 8 -- -D warnings

echo "[imp-fnx] Stage 2/3: Run 36/36 franken_networkx differential/CGSE corpus + 3-member admission contracts"
cargo test -p fss-graph-algorithms --test int_fnx_001_diff_tests --locked --offline -j 8 -- --nocapture \
  | tee "$DIFF_LOG"
IMP_FNX_JSONL_OUT="$JSONL_OUT" \
  cargo test -p fss-graph-algorithms --test imp_fnx_admission_contracts --locked --offline -j 8 -- --nocapture \
  | tee "$CONTRACT_LOG"

echo "[imp-fnx] Stage 3/3: Validate non-zero test counts, 14-field JSONL & emit 3 member summaries"
python3 - "$ROOT" "$JSONL_OUT" "$DIFF_LOG" "$CONTRACT_LOG" "$STAMP" <<'PY'
import hashlib, json, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
jsonl_path = pathlib.Path(sys.argv[2])
diff_log = pathlib.Path(sys.argv[3])
contract_log = pathlib.Path(sys.argv[4])
stamp = sys.argv[5]

def parse_passed(p: pathlib.Path) -> int:
    txt = p.read_text(encoding="utf-8", errors="replace")
    ms = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", txt)
    if not ms:
        raise SystemExit(f"no ok test result in {p}")
    passed = sum(int(m[0]) for m in ms)
    failed = sum(int(m[1]) for m in ms)
    ignored = sum(int(m[2]) for m in ms)
    if passed == 0 or failed > 0 or ignored > 0:
        raise SystemExit(f"invalid counts in {p}: passed={passed} failed={failed} ignored={ignored}")
    return passed

diff_passed = parse_passed(diff_log)
contract_passed = parse_passed(contract_log)

req_fields = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root", "authority_scope",
    "generations", "expected_outcome", "actual_outcome", "duration_ms",
    "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
recs = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
if len(recs) < 3:
    raise SystemExit(f"expected >= 3 14-field JSONL records, got {len(recs)}")
for idx, r in enumerate(recs, 1):
    miss = sorted(req_fields - set(r))
    if miss or r["failure_identity"] != "none":
        raise SystemExit(f"invalid JSONL record {idx}: miss={miss} fail={r.get('failure_identity')}")

jsonl_sha = "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest()
diff_sha = "sha256:" + hashlib.sha256(diff_log.read_bytes()).hexdigest()
contract_sha = "sha256:" + hashlib.sha256(contract_log.read_bytes()).hexdigest()

members = [
    ("IMP-FNX-ALG-001", "fss-x4a.27.22", "qualification-artifacts/imp-fnx-alg-001"),
    ("IMP-FNX-CGSE-001", "fss-x4a.27.23", "qualification-artifacts/imp-fnx-cgse-001"),
    ("IMP-FNX-WITNESS-001", "fss-x4a.27.24", "qualification-artifacts/imp-fnx-witness-001"),
]
for imp_id, bead_id, rel_dir in members:
    out_dir = root / rel_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "importId": imp_id,
        "beadId": bead_id,
        "gateId": "INT-FNX-001",
        "owner": "fss-graph-algorithms",
        "siblingProject": "franken_networkx",
        "pinnedSiblingCommit": "d44946cc88fe76cfac18e0d1a1f48d0dc7a1b127",
        "status": "passed",
        "timestampUtc": stamp,
        "diffSuiteTestsPassed": diff_passed,
        "admissionContractTestsPassed": contract_passed,
        "jsonlRecordCount": len(recs),
        "jsonlSha256": jsonl_sha,
        "diffLogSha256": diff_sha,
        "contractLogSha256": contract_sha,
        "reproCmd": "bash scripts/e2e/imp_fnx_admission.sh --working-tree",
    }
    sp = out_dir / f"summary_{stamp}.json"
    tmp = sp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(sp)
    print(f"[imp-fnx] PASS {imp_id} ({bead_id}): diff={diff_passed} contract={contract_passed} -> {sp}")
PY
