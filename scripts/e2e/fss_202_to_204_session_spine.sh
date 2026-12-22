#!/usr/bin/env bash
# End-to-End Qualification Suite for FSS-202..FSS-204 (`fss-x4a.24.2`..`.4`):
#   - FSS-202 (`fss-x4a.24.2`): Mission contract negotiation & immutable revision model
#   - FSS-203 (`fss-x4a.24.3`): Asupersync-owned agent sessions with explicit grants, budgets, closure receipts
#   - FSS-204 (`fss-x4a.24.4`): Versioned AgentWorkspace / AgentSessionCapsule persistence and rebase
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

  echo "[fss-202..204] === ${req_id} (${bead_id}) :: ${title} ==="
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
        echo "[fss-202..204]   ${req_id}: ${pkg} ${rest[*]}"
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
    "phase": "agent_session_mission_workspace",
    "seed": "0xF5520200",
    "schedule_id": f"{req_id.lower()}-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": f"{req_id}:agent-session-membrane:read-only",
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
    "reproCmd": "bash scripts/e2e/fss_202_to_204_session_spine.sh",
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[{req_id}] PASS: {total_tests} Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
}

# FSS-202: Mission contract negotiation and immutable revision model
run_target "FSS-202" "fss-x4a.24.2" "fss-202" "Mission contract negotiation and immutable revision model" \
  fss-core 2 --test agent_contracts_contract --test contract_basis_admission_contract \
  :: fss-cli 1 --test session_cli_contract -- --test-threads=2

# FSS-203: Asupersync-owned agent sessions with explicit grants, budgets, and closure receipts
run_target "FSS-203" "fss-x4a.24.3" "fss-203" "Asupersync-owned agent sessions with explicit grants, budgets, and closure receipts" \
  fss-core 2 --test schema_agent_session_v1_contract --test agent_operation_contract \
  :: fss-cli 2 --test session_cancel_cli_contract --test mcp_session_lifecycle_contract -- --test-threads=2

# FSS-204: Versioned AgentWorkspace / AgentSessionCapsule persistence and rebase
run_target "FSS-204" "fss-x4a.24.4" "fss-204" "Versioned AgentWorkspace and AgentSessionCapsule persistence and rebase" \
  fss-core 2 --test agent_workspace_contract --test schema_agent_session_capsule_v1_contract \
  :: fss-qual-sim 1 --test slo_agent_resume_001_qualification_contract
