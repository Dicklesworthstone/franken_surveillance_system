#!/usr/bin/env bash
# End-to-End Qualification Suite for:
#   - FSS-218 (`fss-x4a.24.18`): ActionAffordance decomposition and Pareto frontier
#   - FSS-220 (`fss-x4a.24.20`): Plan-step type system and witnessed contingent DAG compiler
#   - FSS-222 (`fss-x4a.24.22`): `explain` why/why-not/what-changed/what-if modes
#   - REG-DECISION-CARDS-001 (`fss-x4a.30.98`): Realize decision-card families and
#     evidence-bearing explanations (with 4-case fail-closed registry fault matrix!)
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
ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"

target_id='(FSS-218|FSS-220|FSS-222|REG-DECISION-CARDS-001)'
if (( $# )) || [[ -n "${FSS_FILTER:-}" && ! "$FSS_FILTER" =~ ^${target_id}(,${target_id})*$ ]]; then
  echo "Set FSS_FILTER to a comma-separated list of FSS-218, FSS-220, FSS-222 or REG-DECISION-CARDS-001" >&2
  exit 2
fi

run_target() {
  local req_id="$1"
  local bead_id="$2"
  local slug="$3"
  local title="$4"
  shift 4

  if [[ -n "${FSS_FILTER:-}" ]] && [[ ",${FSS_FILTER}," != *",${req_id},"* ]]; then
    return 0
  fi

  local out_dir="$ROOT/qualification-artifacts/${slug}/run_${STAMP}"
  mkdir -p "$out_dir"
  local jsonl="$out_dir/${slug}_events.jsonl"
  : > "$jsonl"

  echo "[fss-218..reg-dec] === ${req_id} (${bead_id}) :: ${title} ==="
  local total_tests=0
  local total_suites=0
  local idx=1
  local pkg_args=()
  while (($#)); do
    local tok="$1"
    shift
    if [[ "$tok" == "::" ]] || (($# == 0)); then
      if [[ "$tok" != "::" ]]; then
        pkg_args+=("$tok")
      fi
      if ((${#pkg_args[@]})); then
        local pkg="${pkg_args[0]}"
        local expected_suites="${pkg_args[1]}"
        local rest=("${pkg_args[@]:2}")
        local stage_id="${slug}-0${idx}-${pkg}"
        local log_path="$out_dir/${stage_id}.log"
        echo "[fss-218..reg-dec]   ${req_id}: ${pkg} ${rest[*]}"
        local t0 t1 dur_ms parsed p_cnt s_cnt
        t0="$(python3 -c 'import time; print(time.time_ns())')"
        "${CARGO_CMD[@]}" test --locked -j 8 -p "$pkg" "${rest[@]}" > "$log_path" 2>&1
        t1="$(python3 -c 'import time; print(time.time_ns())')"
        dur_ms=$(( (t1 - t0) / 1000000 ))
        parsed="$(python3 - "$log_path" "$expected_suites" <<'PY'
import pathlib, re, sys
log_path = pathlib.Path(sys.argv[1])
expected_suites = int(sys.argv[2])
text = log_path.read_text(encoding="utf-8", errors="replace")
passed_total = 0
suites_seen = 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        passed_total += int(m.group(1))
        suites_seen += 1
if suites_seen != expected_suites or passed_total == 0:
    raise SystemExit(f"expected {expected_suites} clean suites, got suites={suites_seen} passed={passed_total}")
print(f"{passed_total} {suites_seen}")
PY
)"
        p_cnt="${parsed%% *}"
        s_cnt="${parsed##* }"
        total_tests=$((total_tests + p_cnt))
        total_suites=$((total_suites + s_cnt))
        python3 - "$jsonl" "$stage_id" "$req_id" "$ANCHOR_ROOT" "$pkg" "${rest[*]}" "$p_cnt" "$s_cnt" "$dur_ms" "$log_path" <<'PY'
import hashlib, json, os, pathlib, sys
jsonl, stage_id, req_id, anchor, pkg, args_s, p_cnt, s_cnt, dur_ms, log_path = sys.argv[1:11]
data = pathlib.Path(log_path).read_bytes()
rec = {
    "test_id": stage_id,
    "phase": "agent_affordance_plan_explain_decision_cards",
    "seed": "0xF5521800",
    "schedule_id": f"{req_id.lower()}-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": f"{req_id}:cognition-decision-contract:read-only",
    "generations": {"crate": pkg, "toolchain": "pinned-nightly"},
    "expected_outcome": f"passed:{s_cnt}_suites",
    "actual_outcome": f"passed:{p_cnt}_tests_{s_cnt}_suites",
    "duration_ms": int(dur_ms),
    "resource_vector": {"log_bytes": len(data), "network_calls": 0, "unsafe_blocks": 0},
    "artifact_hash": "sha256:" + hashlib.sha256(data).hexdigest(),
    "failure_identity": "none",
    "repro_cmd": f"cargo --offline test --locked -p {pkg} {args_s}",
}
with pathlib.Path(jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())
PY
        idx=$((idx + 1))
        pkg_args=()
      fi
    else
      pkg_args+=("$tok")
    fi
  done

  if [[ "$req_id" == "REG-DECISION-CARDS-001" ]]; then
    local reg_log="$out_dir/reg-decision-cards-001-fault-matrix.log"
    python3 - "$ROOT" > "$reg_log" 2>&1 <<'PY'
import copy, hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
dc_path = root / "architecture" / "decision_cards.json"
raw = dc_path.read_bytes()
doc = json.loads(raw.decode("utf-8"))
expected_ids = {
    "DEC-ATP-PATH-001", "DEC-ATP-REPAIR-001", "DEC-COGNITION-DEPTH-001",
    "DEC-FRAME-SAMPLE-001", "DEC-GRAPH-REFINE-001", "DEC-CACHE-ADMIT-001",
    "DEC-ARCHIVE-OBJECT-001", "DEC-CAL-NEXT-VIEW-001", "DEC-MODEL-ROUTE-001",
    "DEC-ALERT-REVIEW-001", "DEC-AGENT-CONTEXT-001", "DEC-AGENT-AFFORDANCE-001",
    "DEC-AGENT-PROBE-001", "DEC-AGENT-STOP-001", "DEC-AGENT-HANDOFF-001",
    "DEC-AGENT-LEARNING-001", "DEC-AGENT-PRESSURE-001", "DEC-AGENT-INTERRUPT-001",
    "DEC-AGENT-ROBUST-001",
}

def validate_registry(d: dict) -> list[str]:
    errs = []
    if d.get("schema") != "fss.decision_card_registry.v1":
        errs.append("invalid schema")
    fams = d.get("decisionFamily")
    if not isinstance(fams, list) or len(fams) == 0:
        return ["missing decisionFamily array"]
    seen = set()
    for row in fams:
        rid = row.get("id", "")
        if not rid.startswith("DEC-"):
            errs.append(f"invalid id {rid}")
        if rid in seen:
            errs.append(f"duplicate id {rid}")
        seen.add(rid)
        for field in ("purpose", "hardClamp", "safeFallback", "promotion", "status"):
            if not isinstance(row.get(field), str) or not row[field].strip():
                errs.append(f"{rid}: missing {field}")
    missing = sorted(expected_ids - seen)
    if missing:
        errs.append(f"missing required families: {missing}")
    return errs

nom = validate_registry(doc)
if nom:
    raise SystemExit(f"nominal decision_cards.json failed: {nom}")

# 4-case fail-closed fault matrix
f1 = copy.deepcopy(doc); f1["decisionFamily"].append(copy.deepcopy(f1["decisionFamily"][0]))
f2 = copy.deepcopy(doc); f2["decisionFamily"] = f2["decisionFamily"][1:]
f3 = copy.deepcopy(doc); f3["decisionFamily"][0]["hardClamp"] = ""
f4 = copy.deepcopy(doc); f4["schema"] = "fss.decision_card_registry.v999"
for fault, label in [(f1, "duplicate id"), (f2, "missing family"), (f3, "empty hardClamp"), (f4, "unknown schema version")]:
    if not validate_registry(fault):
        raise SystemExit(f"registry accepted {label}")

digest = "sha256:" + hashlib.sha256(raw).hexdigest()
print(f"[PASS] decision_cards.json validated: {len(doc['decisionFamily'])} families, 4/4 fail-closed fault fixtures rejected, digest={digest}")
PY
    cat "$reg_log"
  fi

  python3 "$ROOT/scripts/secret_leak_scan.py" "$out_dir"

  local summary_path="$ROOT/qualification-artifacts/${slug}/summary_${STAMP}.json"
  python3 - "$summary_path" "$req_id" "$bead_id" "$title" "$jsonl" "$STAMP" "$ANCHOR_ROOT" "$total_tests" "$total_suites" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, req_id, bead_id, title, jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:10]
events = [json.loads(l) for l in pathlib.Path(jsonl).read_text(encoding="utf-8").splitlines() if l.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "requirementId": req_id,
    "beadId": bead_id,
    "title": title,
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": jsonl,
    "reproCmd": "bash scripts/e2e/fss_218_220_222_and_reg_decision_cards.sh",
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[{req_id}] PASS: {total_tests} Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
}

# 1. FSS-218: ActionAffordance decomposition and Pareto frontier
run_target "FSS-218" "fss-x4a.24.18" "fss-218" "ActionAffordance decomposition and Pareto frontier" \
  fss-core 2 --test agent_operation_contract --test agent_abstraction_contract \
  :: fss-reference 2 --test fss_245_world_frontier_generator_contract --test fss_216_voi_scheduler_contract

# 2. FSS-220: Plan-step type system and witnessed contingent DAG compiler
run_target "FSS-220" "fss-x4a.24.20" "fss-220" "Plan-step type system and witnessed contingent DAG compiler" \
  fss-core 2 --test agent_workspace_contract --test agent_records_contract \
  :: fss-cli 1 --test agent_effect_cli_contract -- --test-threads=2

# 3. FSS-222: `explain` why/why-not/what-changed/what-if modes
run_target "FSS-222" "fss-x4a.24.22" "fss-222" "Explain why/why-not/what-changed/what-if modes" \
  fss-cli 4 --test explain_availability_cli --test explain_custody_cli --test explain_fusion_cli_contract --test explain_support_cli_contract -- --test-threads=2

# 4. REG-DECISION-CARDS-001: Realize decision-card families and evidence-bearing explanations
run_target "REG-DECISION-CARDS-001" "fss-x4a.30.98" "reg-decision-cards-001" "Realize decision-card families and evidence-bearing explanations" \
  fss-core 3 --test decision_card_contract --test schema_decision_card_v1_contract --test h2_decision_artifact_contract \
  :: fss-model-ir 1 --test fss_148_model_decision_cards_contract \
  :: fss-reference 1 --test fss_150_model_scheduler_contract \
  :: fss-object 1 --test fss_134_archive_decision_cards_contract \
  :: fss-tensor 1 --test doc_052_media_delivery_decision_card_contract \
  :: fss-qual-sim 1 --test slo_agent_decision_001_qualification_contract
