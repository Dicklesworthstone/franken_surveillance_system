#!/usr/bin/env bash
# QL-AGENT-001 — Reusable local qualification lane: agent cognitive control (`fss-x4a.29.10`).
#
# Exact scope (`architecture/release_qualification.json`, `docs/LOCAL_QUALIFICATION_WITH_DSR.md`):
#   1. cognitive_facet_and_schemas     — agent schemas, semantic plane isolation, CognitiveFacet compatibility
#   2. epistemic_and_world_envelope    — WorldEnvelope retention, robust-control guards, authority separation
#   3. orientation_and_context         — cold/warm orientation, INV-092 context sufficiency, H0-H4/FSS-210 hydration
#   4. contingent_planning_and_effects — investigation, probe selection, mission objectives, rehearsal, durable effects
#   5. handoff_and_accretion           — follow/replay handoff, 14-tool MCP control/investigation/feedback accretion
#
# Never contacts external providers or networks (`CARGO_NET_OFFLINE=true`).
# Never upgrades a skipped, unavailable, or failed check into a pass.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE_ID="QL-AGENT-001"
LANE_NAME="agent"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/lanes/agent.sh [--list] [--receipt-dir DIR]
                              [--verify-receipt RECEIPT_JSON [--allow-static-only]]
                              [--only-case | --verify-case-log LOG]
                              [--only-static] [--dry-run-missing-prereq]
--only-case runs TEST-AGENT-CASE-001 without issuing a full agent receipt.
USAGE
}

MODE="run"
RECEIPT_DIR="${FSS_AGENT_RECEIPT_DIR:-}"
VERIFY_TARGET=""
CASE_LOG=""
ONLY_STATIC=0
ONLY_CASE=0
ALLOW_STATIC_ONLY=0
SIMULATE_MISSING_PREREQ=0

while (($#)); do
  case "$1" in
    --list) MODE="list"; shift ;;
    --receipt-dir) RECEIPT_DIR="${2:?missing path after --receipt-dir}"; shift 2 ;;
    --verify-receipt) MODE="verify"; VERIFY_TARGET="${2:?missing path after --verify-receipt}"; shift 2 ;;
    --allow-static-only) ALLOW_STATIC_ONLY=1; shift ;;
    --only-static) ONLY_STATIC=1; shift ;;
    --only-case) ONLY_CASE=1; shift ;;
    --verify-case-log) CASE_LOG="${2:?missing case log}"; shift 2 ;;
    --dry-run-missing-prereq) SIMULATE_MISSING_PREREQ=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'QL-AGENT-001: unknown argument: %s\n' "$1" >&2; usage; exit 4 ;;
  esac
done

if [[ -n "$CASE_LOG" ]]; then
  if [[ "$MODE" != "run" ]] || ((ONLY_STATIC || ALLOW_STATIC_ONLY)); then
    usage
    exit 4
  fi
  MODE="case-log"
fi
if ((ONLY_CASE)) && { ((ONLY_STATIC || ALLOW_STATIC_ONLY)) || [[ "$MODE" != "run" ]]; }; then
  usage
  exit 4
fi


if ((SIMULATE_MISSING_PREREQ)); then
  printf '{"laneId":"%s","status":"unavailable_prerequisite","reason":"simulated_missing_prerequisite","guidance":"install_pinned_toolchain_and_retry"}\n' "$LANE_ID" >&2
  exit 5
fi

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  CARGO_CMD=(rustup run "$TOOLCHAIN" cargo --offline)
elif [[ "$MODE" != "run" ]] || command -v cargo >/dev/null 2>&1; then
  CARGO_CMD=(cargo --offline)
else
  printf '{"laneId":"%s","status":"unavailable_prerequisite","reason":"cargo_unavailable","guidance":"provision_pinned_nightly_toolchain"}\n' "$LANE_ID" >&2
  exit 5
fi


# Keep command words intact, including the boundaries between Cargo invocations.
# --list, the executor and the verifier all consume this same ordered list.
STEP_PLAN=()
declare_step() { STEP_PLAN+=("$#" "$@"); }

# Static agent schema and semantic-plane constitution checks.
declare_step "agt-01-agent-schema-constitution" "cognitive_facet_and_schemas" python3 scripts/schema_validate.py
declare_step "agt-02-semantic-plane-isolation" "cognitive_facet_and_schemas" python3 scripts/semantic_plane_checker.py

declare_step "agt-03-core-agent-contracts-and-authority" "epistemic_and_world_envelope" \
  "${CARGO_CMD[@]}" test --locked -p fss-core \
    --test agent_contracts_contract \
    --test agent_operation_contract \
    --test context_expansion_binding_contract \
    --test context_expansion_metadata_contract \
    --test context_metadata_identity_contract \
    --test context_pack_and_compression_receipt_contract \
    --test contract_basis_contract \
    --test derived_belief_contract \
    --test hydration_admission_contract \
    --test hydration_availability_contract \
    --test hydration_cursor_contract \
    --test hydration_subject_binding_contract \
    --test provenance_contract \
    --test semantic_hydration_contract \
    --test world_fact_authority_guard_contract
declare_step "agt-03b-slo-core-qualification" "orientation_and_context" \
  "${CARGO_CMD[@]}" test --locked -p fss-qual-sim \
    --test slo_agent_accretion_001_qualification_contract \
    --test slo_agent_compression_001_qualification_contract \
    --test slo_agent_decision_001_qualification_contract \
    --test slo_agent_resume_001_qualification_contract \
    --test slo_agent_robustness_001_qualification_contract \
    --test slo_cost_001_qualification_contract \
    --test slo_cost_002_qualification_contract \
    --test slo_query_001_qualification_contract \
    --test slo_agent_001_qualification_contract \
    --test slo_agent_orient_001_qualification_contract \
    --test slo_agent_obligation_001_qualification_contract \
    --test slo_agent_follow_001_qualification_contract \
    --test slo_agent_handoff_001_qualification_contract
declare_step "agt-04-orientation-context-and-hydration" "orientation_and_context" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test agent_event_hydration_contract \
    --test context_selection_inv092_contract \
    --test deployment_supervision_orientation_contract \
    --test fss_210_semantic_hydration_contract \
    --test hydration_catalog_contract \
    --test hydration_cursor_lifecycle \
    --test session_source_hydration_contract \
    --test situation_invariants_contract \
    --test source_hydration_contract
declare_step "agt-05-mission-plans-and-effect-closure" "contingent_planning_and_effects" \
  run_multi_cargo \
    test --locked -p fss-reference \
      --test deployment_mission_lifecycle_contract \
      --test deployment_mission_objective_contract \
      --test durable_effect_authority \
      --test durable_effect_contract \
      --test effect_plane_contract
# TEST-AGENT-CASE-001. Keep each harness separate for target attribution.
# The scheduler emits fixture outcomes through libtest's captured stdout.
CASE_STEP="agt-05b-test-agent-case-001"
CASE_COMMAND=(
  run_multi_cargo --frame-case-targets
    test --locked -p fss-core --test agent_investigation_contract
    :: test --locked -p fss-reference --test fss_216_voi_scheduler_contract -- --show-output
    :: test --locked -p fss-cli --test investigate_cli_contract
    :: test --locked -p fss-cli --test mcp_investigation_contract
)
declare_step "$CASE_STEP" "contingent_planning_and_effects" "${CASE_COMMAND[@]}"
declare_step "agt-06-follow-replay-and-scale-stores" "handoff_and_accretion" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test agent_stores_scale_contract \
    --test follow_replay_contract \
    --test follow_session_delivery_contract
declare_step "agt-07-cli-orient-effect-and-rehearsal" "contingent_planning_and_effects" \
  "${CARGO_CMD[@]}" test --locked -p fss-cli \
    --test agent_effect_cli_contract \
    --test agent_rehearsal_contract \
    --test event_hydration_query_cli_contract \
    --test follow_cli_contract \
    --test hydration_rehearsal \
    --test orient_cli_contract \
    --test world_envelope_truth_tests
declare_step "agt-08-mcp-session-investigation-and-feedback" "handoff_and_accretion" \
  run_multi_cargo \
    test --locked -p fss-runtime \
      --test fss_178_durable_mcp_task_projection_contract \
      --test fss_180_no_mcp_escape_hatches_contract \
    :: \
    test --locked -p fss-search \
      --test fss_175_memory_non_authority_proof_contract \
    :: \
    test --locked -p fss-graph-algorithms \
      --test fss_167_capability_expansion \
    :: \
    test --locked -p fss-cli \
      --test doc_033_nl_query_plan_compiler_contract \
      --test fss_177_mcp_request_regions_contract \
      --test fss_179_protocol_taint_conformance \
      --test mcp_cli_contract \
      --test mcp_control_contract \
      --test mcp_coordination_contract \
      --test mcp_feedback_contract \
      --test mcp_session_lifecycle_contract \
      --test operational_mcp_targets_contract


visit_steps() {
  local count index=0
  while (($#)); do
    count="$1"
    shift
    if [[ "$MODE" == "list" ]]; then
      printf '%s\t%s\t%s\n' "$LANE_ID" "$2" "$1"
    elif ((ONLY_CASE)); then
      if [[ "$1" == "$CASE_STEP" ]]; then
        run_step "${@:1:count}"
      fi
    elif ((ONLY_STATIC == 0 || index < 2)); then
      run_step "${@:1:count}"
    fi
    shift "$count"
    index=$((index + 1))
  done
}

VERIFIER="$ROOT/scripts/lanes/verify_test_lane.py"
if [[ "$MODE" == "list" ]]; then
  visit_steps "${STEP_PLAN[@]}"
  exit 0
elif [[ "$MODE" == "verify" ]]; then
  exec python3 -B "$VERIFIER" "$LANE_NAME" "$VERIFY_TARGET" "$ALLOW_STATIC_ONLY" "${STEP_PLAN[@]}"
elif [[ "$MODE" == "case-log" ]]; then
  exec python3 -B "$VERIFIER" check-log "$CASE_LOG" "${CASE_COMMAND[@]}"
fi

cd "$ROOT"
export CARGO_TERM_COLOR=never
# Run multiple `cargo` invocations separated by `::` under one receipt step, failing closed on the
# first non-zero exit (explicit `|| return $?` because `run_step` invokes commands under `set +e`).
run_multi_cargo() {
  local args=() tok frame=0
  if [[ "$1" == "--frame-case-targets" ]]; then
    frame=1
    shift
  fi
  for tok in "$@" ::; do
    if [[ "$tok" == "::" ]]; then
      ((${#args[@]} > 0)) || return 2
      # Remote workers may deliver Cargo stderr after libtest stdout. These
      # boundaries isolate one target without guessing which assertions belong to it.
      if ((frame)); then printf '%s\n' 'TEST-AGENT-CASE-001 BEGIN'; fi
      "${CARGO_CMD[@]}" "${args[@]}" || return $?
      if ((frame)); then printf '%s\n' 'TEST-AGENT-CASE-001 END'; fi
      args=()
    else
      args+=("$tok")
    fi
  done
}

started_ns="$(python3 -c 'import time; print(time.time_ns())')"
if [[ -z "$RECEIPT_DIR" ]]; then
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-agent")"
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")"
fi

records="$RECEIPT_DIR/commands.jsonl"
steps_log="$RECEIPT_DIR/agent-steps.jsonl"
: > "$steps_log"
overall_status="passed"

run_step() {
  local step_id="$1"
  local pillar="$2"
  shift 2
  local log_name="${step_id}.log"
  local log_path="$RECEIPT_DIR/$log_name"
  local t0 t1 dur_ms rc status digest

  t0="$(python3 -c 'import time; print(time.time_ns())')"
  set +e
  "$@" > "$log_path" 2>&1
  rc=$?
  if ((rc == 0)); then
    python3 -B "$VERIFIER" check-log "$log_path" "$@"
    rc=$?
  fi
  set -e
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  digest="sha256:$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$log_path")"

  if ((rc == 0)); then
    status="passed"
  else
    status="failed"
    overall_status="failed"
  fi

  python3 - "$records" "$steps_log" "$LANE_ID" "$step_id" "$pillar" "$status" "$digest" "$log_name" "$dur_ms" "$@" <<'PY'
import json, os, pathlib, sys
rec_path, step_path, lane_id, step_id, pillar, status, digest, log_name, dur_ms = sys.argv[1:10]
argv = sys.argv[10:]
with pathlib.Path(rec_path).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"id": step_id, "status": status, "outputDigest": digest, "argv": argv}, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
with pathlib.Path(step_path).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "laneId": lane_id,
        "stepId": step_id,
        "pillar": pillar,
        "status": status,
        "outputDigest": digest,
        "logFile": log_name,
        "durationMs": int(dur_ms),
        "argv": argv,
        "guidance": "none" if status == "passed" else "inspect_step_log_and_repair_agent_cognitive_control",
    }, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
PY

  if ((rc != 0)); then
    printf '[FAIL] %s (%s/%s) — see %s\n' "$LANE_ID" "$pillar" "$step_id" "$log_path" >&2
    return 0
  fi
  printf '[PASS] %s (%s/%s) %s (%dms)\n' "$LANE_ID" "$pillar" "$step_id" "$digest" "$dur_ms" >&2
}

visit_steps "${STEP_PLAN[@]}"

if ((ONLY_CASE)); then
  [[ "$overall_status" == "passed" && -s "$RECEIPT_DIR/$CASE_STEP.log" ]] || exit 1
  printf 'TEST-AGENT-CASE-001 diagnostic log: %s/%s.log\n' "$RECEIPT_DIR" "$CASE_STEP" >&2
  exit 0
fi

finished_ns="$(python3 -c 'import time; print(time.time_ns())')"
source_commit="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
source_tree="git-tree:$(git rev-parse 'HEAD^{tree}' 2>/dev/null || printf unknown00000000)"
sibling_digest="${FSS_DSR_SIBLING_CLOSURE_DIGEST:-$(python3 "$ROOT/scripts/sibling_closure.py" "$ROOT")}"
host_digest="sha256:$(python3 -c 'import hashlib, os, platform; print(hashlib.sha256("|".join([platform.node(), platform.platform(), platform.machine(), os.environ.get("FSS_DSR_HOST_ID", "")]).encode()).hexdigest())')"
target="${FSS_TARGET_TRIPLE:-$(uname -s)-$(uname -m)}"
manifest_root="$(python3 scripts/manifest_audit.py 2>/dev/null | sed -n 's/^effectiveRoot=//p' | head -1 || true)"
[[ -n "$manifest_root" ]] || manifest_root="unavailable"

receipt_path="$RECEIPT_DIR/agent-receipt.json"
receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
  --output "$receipt_path" --records "$records" --lane "$LANE_NAME" \
  --source-commit "$source_commit" --source-tree "$source_tree" \
  --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
  --toolchain "${TOOLCHAIN:-unavailable}" --target "$target" \
  --started-ns "$started_ns" --finished-ns "$finished_ns" \
  --status "$overall_status" --manifest-root "$manifest_root" \
  --cargo-lock "$ROOT/Cargo.lock")"

printf 'QL-AGENT-001 receipt: %s (status=%s)\n' "$receipt_path" "$receipt_status" >&2
[[ "$receipt_status" == "passed" ]]
