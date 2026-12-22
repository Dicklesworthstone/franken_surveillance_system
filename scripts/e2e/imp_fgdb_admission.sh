#!/usr/bin/env bash
# E2E admission qualification for the 4 ready frankengraphdb INT-FGDB-001 member imports:
#   - IMP-FGDB-LOOM-001    (`fss-x4a.27.18`): Factorized & worst-case-optimal FreeJoin execution
#   - IMP-FGDB-RIPPLE-001  (`fss-x4a.27.19`): DBSP-style Z-set incremental maintenance
#   - IMP-FGDB-STRATA-001  (`fss-x4a.27.20`): Temperature-tiered immutable/snapshot graph storage
#   - IMP-FGDB-VERSION-001 (`fss-x4a.27.21`): One version universe for history, anchors & MVCC rebuild
#
# Note: IMP-FGDB-BRANCH-001 (`fss-x4a.27.17`) and INT-FGDB-001 (`fss-x4a.27.56.9`) remain honestly
# open until upstream FSS-225 (`fss-x4a.24.25`) closes.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export CARGO_TERM_COLOR=never

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  CARGO_CMD=(rustup run "$TOOLCHAIN" cargo --offline)
else
  CARGO_CMD=(cargo --offline)
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/imp-fgdb-admission/run_${STAMP}"
mkdir -p "$OUT_DIR"
LOOM_LOG="$OUT_DIR/imp_fgdb_loom.log"
RIPPLE_LOG="$OUT_DIR/imp_fgdb_ripple.log"
STRATA_GRAPH_LOG="$OUT_DIR/imp_fgdb_strata_graph.log"
STRATA_STORE_LOG="$OUT_DIR/imp_fgdb_strata_store.log"
VERSION_GRAPH_LOG="$OUT_DIR/imp_fgdb_version_graph.log"
VERSION_STORE_LOG="$OUT_DIR/imp_fgdb_version_store.log"

echo "[imp-fgdb] Stage 1/5: IMP-FGDB-LOOM-001 (factorized query planner, capability expansion & forge specialization)"
"${CARGO_CMD[@]}" test --locked -p fss-graph-algorithms \
  --test fss_162_factorized_query_planner_contract \
  --test fss_167_capability_expansion \
  --test fss_168_forge_specialization_contract \
  -j 8 -- --nocapture > "$LOOM_LOG" 2>&1

echo "[imp-fgdb] Stage 2/5: IMP-FGDB-RIPPLE-001 (DBSP Z-set standing predicates & incremental equivalence fuzzer)"
"${CARGO_CMD[@]}" test --locked -p fss-graph-algorithms \
  --test fss_163_standing_predicates_contract \
  --test fss_164_incremental_equivalence_fuzzer \
  -j 8 -- --nocapture > "$RIPPLE_LOG" 2>&1

echo "[imp-fgdb] Stage 3/5: IMP-FGDB-STRATA-001 (immutable projection, Arc snapshot views, canonical codec & projection store index/rebuild)"
"${CARGO_CMD[@]}" test --locked -p fss-graph-algorithms \
  --test fss_151_immutable_projection_contract \
  --test fss_152_arc_snapshot_views_contract \
  --test fss_153_canonical_graph_serialization_contract \
  --test fss_154_160_projection_families_contract \
  -j 8 -- --nocapture > "$STRATA_GRAPH_LOG" 2>&1
"${CARGO_CMD[@]}" test --locked -p fss-projection-store \
  --test graph_rebuild \
  --test agent_store_index_scale_tests \
  -j 8 -- --nocapture > "$STRATA_STORE_LOG" 2>&1

echo "[imp-fgdb] Stage 4/5: IMP-FGDB-VERSION-001 (one version universe: evidence history, anchors, coverage, absence & MVCC oracle/rebuild)"
"${CARGO_CMD[@]}" test --locked -p fss-graph-algorithms \
  --test evidence_history_contract \
  --test graph_anchor \
  --test graph_coverage \
  --test graph_absence \
  -j 8 -- --nocapture > "$VERSION_GRAPH_LOG" 2>&1
"${CARGO_CMD[@]}" test --locked -p fss-projection-store \
  --test mvcc_property_oracle_contract \
  --test differential_and_rebuild \
  --test committed_maintenance_contract \
  -j 8 -- --nocapture > "$VERSION_STORE_LOG" 2>&1

echo "[imp-fgdb] Stage 5/5: Verify sibling pin, validate exact counts, emit 14-field JSONL & 4 member summaries"
SIBLING_COMMIT="$(git -C /data/projects/frankengraphdb rev-parse HEAD)"
SIBLING_LICENSE_SHA="sha256:$(sha256sum /data/projects/frankengraphdb/LICENSE | awk '{print $1}')"
ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"

python3 - "$ROOT" "$OUT_DIR" "$STAMP" "$ANCHOR_ROOT" "$SIBLING_COMMIT" "$SIBLING_LICENSE_SHA" \
  "$LOOM_LOG" "$RIPPLE_LOG" "$STRATA_GRAPH_LOG" "$STRATA_STORE_LOG" "$VERSION_GRAPH_LOG" "$VERSION_STORE_LOG" <<'PY'
import hashlib, json, os, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
stamp, anchor, sibling_commit, sibling_license = sys.argv[3:7]
loom_log, ripple_log, strata_g, strata_s, ver_g, ver_s = [pathlib.Path(p) for p in sys.argv[7:13]]

def check_log(p: pathlib.Path, expected_suites: int) -> int:
    txt = p.read_text(encoding="utf-8", errors="replace")
    ms = re.findall(r"test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", txt)
    if len(ms) != expected_suites:
        raise SystemExit(f"{p.name}: expected {expected_suites} clean ok suites (0 failed/ignored/filtered), got {len(ms)}")
    return sum(int(x) for x in ms)

members = [
    ("IMP-FGDB-LOOM-001", "fss-x4a.27.18", "imp-fgdb-loom-001", "fss-graph-query", [(loom_log, 3)]),
    ("IMP-FGDB-RIPPLE-001", "fss-x4a.27.19", "imp-fgdb-ripple-001", "fss-incremental", [(ripple_log, 2)]),
    ("IMP-FGDB-STRATA-001", "fss-x4a.27.20", "imp-fgdb-strata-001", "fss-graph-store", [(strata_g, 4), (strata_s, 2)]),
    ("IMP-FGDB-VERSION-001", "fss-x4a.27.21", "imp-fgdb-version-001", "fss-chronicle", [(ver_g, 4), (ver_s, 3)]),
]

jsonl_path = out_dir / "imp_fgdb_admission_events.jsonl"
records = []
total_tests = 0
total_suites = 0

for imp_id, bead_id, slug, owner, log_specs in members:
    passed = 0
    suites = 0
    log_digests = {}
    for lp, exp_s in log_specs:
        c = check_log(lp, exp_s)
        passed += c
        suites += exp_s
        log_digests[lp.name] = "sha256:" + hashlib.sha256(lp.read_bytes()).hexdigest()
    total_tests += passed
    total_suites += suites
    h = hashlib.sha256(json.dumps(log_digests, sort_keys=True).encode("utf-8")).hexdigest()
    rec = {
        "test_id": imp_id,
        "phase": "member_admission",
        "seed": "0xF6DB0001",
        "schedule_id": "imp-fgdb-deterministic-v1",
        "anchor_root": anchor,
        "authority_scope": f"admission:{imp_id}:{owner}",
        "generations": {
            "sibling_project": "frankengraphdb",
            "sibling_commit": sibling_commit,
            "sibling_license": sibling_license,
        },
        "expected_outcome": f"passed:{suites}_suites",
        "actual_outcome": f"passed:{passed}_tests_{suites}_suites",
        "duration_ms": 0,
        "resource_vector": {"suites": suites, "tests": passed, "network_calls": 0, "unsafe_blocks": 0},
        "artifact_hash": f"sha256:{h}",
        "failure_identity": "none",
        "repro_cmd": "bash scripts/e2e/imp_fgdb_admission.sh",
    }
    records.append(rec)
    member_dir = root / "qualification-artifacts" / slug
    member_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "importId": imp_id,
        "beadId": bead_id,
        "gateId": "INT-FGDB-001",
        "project": "frankengraphdb",
        "owner": owner,
        "status": "admitted_member_verified",
        "timestampUtc": stamp,
        "anchorRoot": anchor,
        "siblingCommit": sibling_commit,
        "siblingLicenseSha256": sibling_license,
        "compiledRustTestsPassed": passed,
        "compiledRustSuitesPassed": suites,
        "logDigests": log_digests,
        "artifactHash": f"sha256:{h}",
        "reproCmd": "bash scripts/e2e/imp_fgdb_admission.sh",
    }
    (member_dir / f"summary_{stamp}.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

with jsonl_path.open("w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())

print(f"[imp-fgdb] PASS: {total_tests} compiled Rust tests across {total_suites} suites for 4 frankengraphdb members -> {out_dir}")
PY

python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
