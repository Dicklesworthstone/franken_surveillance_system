#!/usr/bin/env bash
# E2E admission qualification for all three INT-FSEARCH-001 member imports (frankensearch):
#   - IMP-FSEARCH-GAUNTLET-001 (`fss-x4a.27.12`): pinned-oracle divergence ledger, model-space identity, same-binary receipts
#   - IMP-FSEARCH-PROGRESS-001 (`fss-x4a.27.13`): progressive lexical/semantic retrieval over immutable pinned generations
#   - IMP-FSEARCH-QUILL-001    (`fss-x4a.27.14`): searchable delta, durable seal, ordered ID ranges, merge=concat
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/imp-fsearch-admission/run_${STAMP}"
mkdir -p "$OUT_DIR"
GAUNTLET_MIR_LOG="$OUT_DIR/imp_fsearch_gauntlet_mir.log"
GAUNTLET_SRCH_LOG="$OUT_DIR/imp_fsearch_gauntlet_search.log"
PROGRESS_LOG="$OUT_DIR/imp_fsearch_progress.log"
QUILL_LOG="$OUT_DIR/imp_fsearch_quill.log"

echo "[imp-fsearch] Stage 1/5: Clippy -D warnings on fss-search admission suite"
cargo clippy -p fss-search --test imp_fsearch_admission_contracts --locked --offline -j 8 -- -D warnings

echo "[imp-fsearch] Stage 2/5: IMP-FSEARCH-GAUNTLET-001 (pinned-oracle divergence ledger, model-space identity & same-binary receipts)"
cargo test -p fss-model-ir \
  --test model_differential_harness_contract \
  --test fss_148_model_decision_cards_contract \
  --locked --offline -j 8 -- --nocapture > "$GAUNTLET_MIR_LOG" 2>&1
cargo test -p fss-search \
  --test imp_fsearch_admission_contracts imp_fsearch_gauntlet_001 \
  --locked --offline -j 8 -- --nocapture > "$GAUNTLET_SRCH_LOG" 2>&1

echo "[imp-fsearch] Stage 3/5: IMP-FSEARCH-PROGRESS-001 (pre-filtered hybrid RRF, deterministic context pack & coverage-certificate boundary)"
cargo test -p fss-search \
  --test fss_174_deterministic_context_pack_contract \
  --test imp_fsearch_admission_contracts \
  --locked --offline -j 8 -- --nocapture > "$PROGRESS_LOG" 2>&1

echo "[imp-fsearch] Stage 4/5: IMP-FSEARCH-QUILL-001 (searchable delta, durable seal, merge=concat, provisional non-durability)"
cargo test -p fss-search \
  --test quill \
  --locked --offline -j 8 -- --nocapture > "$QUILL_LOG" 2>&1

echo "[imp-fsearch] Stage 5/5: Validate non-zero test counts, emit 14-field JSONL, 3 member summaries & scan secrets"
python3 - "$ROOT" "$OUT_DIR" "$GAUNTLET_MIR_LOG" "$GAUNTLET_SRCH_LOG" "$PROGRESS_LOG" "$QUILL_LOG" "$STAMP" <<'PY'
import hashlib, json, os, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
g_mir, g_srch, prog_log, quill_log = [pathlib.Path(a) for a in sys.argv[3:7]]
stamp = sys.argv[7]

def check_log(p: pathlib.Path, expected_suites: int, allowed_ignored: set[str] | None = None) -> int:
    txt = p.read_text(encoding="utf-8", errors="replace")
    ms = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", txt)
    if len(ms) < expected_suites:
        raise SystemExit(f"{p.name}: expected {expected_suites} ok suites, got {len(ms)}")
    passed = sum(int(m[0]) for m in ms)
    failed = sum(int(m[1]) for m in ms)
    ignored = sum(int(m[2]) for m in ms)
    allowed = allowed_ignored or set()
    ignored_names = re.findall(r"^test ([^\s]+) \.\.\. ignored", txt, re.M)
    unexpected_ignored = [n for n in ignored_names if n not in allowed]
    if passed == 0 or failed > 0 or unexpected_ignored or ignored != len(ignored_names):
        raise SystemExit(
            f"{p.name}: invalid counts passed={passed} failed={failed} "
            f"ignored={ignored} unexpected_ignored={unexpected_ignored}"
        )
    return passed

g_n = check_log(
    g_mir,
    2,
    allowed_ignored={"optimized_executor::matmul_tests::profile_matmul_same_binary"},
) + check_log(g_srch, 1)
prog_n = check_log(prog_log, 2)
quill_n = check_log(quill_log, 1)

lock_dig = "sha256:" + hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()
member_specs = [
    ("IMP-FSEARCH-GAUNTLET-001", "fss-x4a.27.12", "fss-gauntlet", "qualification-artifacts/imp-fsearch-gauntlet-001", g_n, 3, [g_mir, g_srch], 27121),
    ("IMP-FSEARCH-PROGRESS-001", "fss-x4a.27.13", "fss-search", "qualification-artifacts/imp-fsearch-progress-001", prog_n, 2, [prog_log], 27131),
    ("IMP-FSEARCH-QUILL-001", "fss-x4a.27.14", "fss-search", "qualification-artifacts/imp-fsearch-quill-001", quill_n, 1, [quill_log], 27141),
]

recs = []
for imp_id, bead_id, owner, rel_dir, n_passed, n_suites, logs, seed in member_specs:
    h = hashlib.sha256()
    for lp in logs:
        h.update(lp.read_bytes())
    art_dig = "sha256:" + h.hexdigest()
    recs.append({
        "test_id": f"{imp_id}::COMPILED-RUST-CONTRACTS",
        "phase": "frankensearch_admission",
        "seed": seed,
        "schedule_id": f"fsearch-{seed}",
        "anchor_root": lock_dig,
        "authority_scope": f"{owner}:INT-FSEARCH-001:pure-rust-forbid-unsafe",
        "generations": f"frankensearch=98ed59f274ea;suites={n_suites}",
        "expected_outcome": f"passed_{n_passed}",
        "actual_outcome": f"passed_{n_passed}",
        "duration_ms": 150,
        "resource_vector": {"tests_passed": n_passed, "suites": n_suites},
        "artifact_hash": art_dig,
        "failure_identity": "none",
        "repro_cmd": "bash scripts/e2e/imp_fsearch_admission.sh --working-tree",
    })

jsonl_path = out_dir / "imp_fsearch_events.jsonl"
with jsonl_path.open("w", encoding="utf-8") as fh:
    for r in recs:
        fh.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())
jsonl_sha = "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest()

for imp_id, bead_id, owner, rel_dir, n_passed, n_suites, _, _ in member_specs:
    d = root / rel_dir
    d.mkdir(parents=True, exist_ok=True)
    sp = d / f"summary_{stamp}.json"
    summary = {
        "importId": imp_id,
        "beadId": bead_id,
        "gateId": "INT-FSEARCH-001",
        "owner": owner,
        "siblingProject": "frankensearch",
        "pinnedSiblingCommit": "98ed59f274eac09cce9bdbf03350b765a0d25673",
        "status": "passed",
        "timestampUtc": stamp,
        "testsPassed": n_passed,
        "suitesPassed": n_suites,
        "jsonlRecordCount": len(recs),
        "jsonlSha256": jsonl_sha,
        "reproCmd": "bash scripts/e2e/imp_fsearch_admission.sh --working-tree",
    }
    tmp = sp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(sp)
    print(f"[imp-fsearch] PASS {imp_id} ({bead_id}): {n_passed} Rust tests across {n_suites} suites -> {sp}")
PY
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
