#!/usr/bin/env bash
# QL-GEOMETRY-001 — Reusable local qualification lane: geometry for site+camera tuple (`fss-x4a.29.8`).
#
# Exact scope (`architecture/release_qualification.json`, `architecture/local_qualification.toml`):
#   1. reprojection_and_bundle        — schema/plane constitution, bundle adjustment, clock drift & registration
#   2. twin_localization_and_drift    — twin registration, calibration gate/monitor, joint refinement & metric gauntlet
#   3. association_and_tracking       — cross-camera association, foreground/HOG/MJPEG screening & tracking pipelines
#   4. coverage_and_graph_continuity  — visibility coverage maps, certified graph continuity/placement & SLO-CAL/CONTINUITY
#   5. shuttle_mask_and_cli_e2e       — NS-5 manual drone shuttle calibration, FSS-092 privacy mask reprojection & CLI E2E
#
# Never contacts external providers or networks (`CARGO_NET_OFFLINE=true`).
# Never upgrades a skipped, unavailable, or failed check into a pass.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE_ID="QL-GEOMETRY-001"
LANE_NAME="geometry"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/lanes/geometry.sh [--list] [--receipt-dir DIR]
                                 [--verify-receipt RECEIPT_JSON [--allow-static-only]]
                                 [--only-static] [--dry-run-missing-prereq]
USAGE
}

MODE="run"
RECEIPT_DIR="${FSS_GEOMETRY_RECEIPT_DIR:-${FSS_GEOMETRY_BUNDLE_DIR:-}}"
VERIFY_TARGET=""
ONLY_STATIC=0
ALLOW_STATIC_ONLY=0
SIMULATE_MISSING_PREREQ=0

while (($#)); do
  case "$1" in
    --list) MODE="list"; shift ;;
    --receipt-dir) RECEIPT_DIR="${2:?missing path after --receipt-dir}"; shift 2 ;;
    --verify-receipt) MODE="verify"; VERIFY_TARGET="${2:?missing path after --verify-receipt}"; shift 2 ;;
    --allow-static-only) ALLOW_STATIC_ONLY=1; shift ;;
    --only-static) ONLY_STATIC=1; shift ;;
    --dry-run-missing-prereq) SIMULATE_MISSING_PREREQ=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'QL-GEOMETRY-001: unknown argument: %s\n' "$1" >&2; usage; exit 4 ;;
  esac
done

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

STEP_PLAN=()
declare_step() { STEP_PLAN+=("$#" "$@"); }

# 8 ordered steps spanning all 5 registered QL-GEOMETRY-001 pillars (2 static + 6 compiled Rust/CLI steps).
declare_step "geo-01-schema-constitution" "reprojection_and_bundle" python3 scripts/schema_validate.py
declare_step "geo-02-semantic-plane-isolation" "reprojection_and_bundle" python3 scripts/semantic_plane_checker.py

declare_step "geo-03-geometry-core-and-bundle" "reprojection_and_bundle" \
  "${CARGO_CMD[@]}" test --locked -p fss-geometry \
    --test bundle_adjustment_contract \
    --test bundle_control_points_contract \
    --test clock_drift_contract \
    --test clock_validation_contract \
    --test focal_registration_contract \
    --test geometry_contract \
    --test handoff_contract \
    --test motion_contract \
    --test planar_registration_contract \
    --test registration_contract \
    --test temporal_alignment_contract \
    --test temporal_triangulation_contract \
    --test temporal_validation_contract \
    --test work_budget_probe_contract

declare_step "geo-04-twin-localization-and-calibration" "twin_localization_and_drift" \
  "${CARGO_CMD[@]}" test --locked -p fss-twin \
    --test asset_bridge_contract \
    --test atlas_archive_contract \
    --test calibration_gate_contract \
    --test calibration_monitor_contract \
    --test focal_localization_contract \
    --test frontier_handoff_contract \
    --test fss_093_capture_mission_manifest \
    --test fss_094_dji_recorded_importer \
    --test fss_095_dji_flip_live_capture_routes \
    --test fss_096_lab_reconstruction_backend \
    --test fss_097_sensor_localization_digital_twin \
    --test import_contract \
    --test joint_refinement_contract \
    --test localization_contract \
    --test native_focal_localization_contract \
    --test native_localization_contract \
    --test navigation_contract \
    --test observed_handoff_contract \
    --test planar_localization_contract \
    --test radial_localization_contract \
    --test reconstruction_atlas_contract \
    --test reconstruction_atlas_localization_contract \
    --test rectification_contract \
    --test rectified_localization_contract \
    --test risk_002_dji_flip_sdk_risk \
    --test risk_006_metric_reconstruction_gauntlet \
    --test route_frontier_contract \
    --test validated_radial_registration_contract \
    --test validated_registration_contract

declare_step "geo-05-twin-tracking-and-association" "association_and_tracking" \
  "${CARGO_CMD[@]}" test --locked -p fss-twin \
    --test association_contract \
    --test association_hypotheses_contract \
    --test feature_association_contract \
    --test foreground_contract \
    --test foreground_pipeline_contract \
    --test framed_hog_pipeline_contract \
    --test fss_099_cross_camera_association \
    --test hog_contract \
    --test hog_scan_contract \
    --test hog_zone_contract \
    --test http_mjpeg_pipeline_contract \
    --test image_foreground_tracking \
    --test image_motion_pipeline_contract \
    --test image_zone_pipeline_contract \
    --test jpeg_hog_pipeline_contract \
    --test mjpeg_pipeline_contract \
    --test mjpeg_screening_contract \
    --test multiview_feature_association_contract \
    --test multiview_motion_contract \
    --test pretrained_hog_contract \
    --test rectified_feature_association_contract \
    --test screened_jpeg_tracking_contract \
    --test screened_tracking_contract \
    --test screening_contract \
    --test temporal_feature_association_contract \
    --test temporal_feature_association_pipeline_contract \
    --test track_set_contract \
    --test tracking_contract

declare_step "geo-06-graph-coverage-and-continuity" "coverage_and_graph_continuity" \
  run_multi_cargo \
    test --locked -p fss-twin \
      --test fss_098_visibility_coverage_map \
    :: \
    test --locked -p fss-graph-algorithms \
      --test atlas_completion_certification \
      --test bridge_certification \
      --test continuity_contract \
      --test continuity_query_adapter \
      --test coverage_timeline_contract \
      --test evidence_availability_contract \
      --test evidence_brief_contract \
      --test evidence_history_contract \
      --test evidence_projection \
      --test failure_domains_contract \
      --test optimization_certification \
      --test path_time_certification \
      --test resilience_certification \
      --test resilient_cover_contract \
      --test retained_continuity_adapter \
      --test robust_placement_contract \
      --test set_cover_contract \
      --test shared_failure_placement_contract \
      --test stream_capacity_contract \
      --test submodular_contract \
      --test weighted_certification \
    :: \
    test --locked -p fss-qual-sim \
      --test slo_cal_001_qualification_contract \
      --test slo_continuity_001_qualification_contract

declare_step "geo-07-ns5-shuttle-and-mask-reprojection" "shuttle_mask_and_cli_e2e" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test ns_5_manual_drone_calibration_contract \
    --test fss_092_privacy_mask_reprojection_contract

declare_step "geo-08-geometry-cli-e2e" "shuttle_mask_and_cli_e2e" \
  run_multi_cargo \
    test --locked -p fss-cli --lib --bin fss -- unified::twin:: legacy_bins::fss_scene_fuse::world_forecast:: \
    :: \
    test --locked -p fss-cli \
    --test corroborate_stream_geometry_cli \
    --test coverage_geometry_gap_cli_contract \
    --test ns_5_manual_drone_calibration_cli_e2e_contract \
    --test scene_fusion_cli \
    -- --test-threads=2

visit_steps() {
  local count index=0
  while (($#)); do
    count="$1"
    shift
    if [[ "$MODE" == "list" ]]; then
      printf '%s\t%s\t%s\n' "$LANE_ID" "$2" "$1"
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
fi

cd "$ROOT"
export CARGO_TERM_COLOR=never

run_multi_cargo() {
  local args=() tok
  for tok in "$@"; do
    if [[ "$tok" == "::" ]]; then
      "${CARGO_CMD[@]}" "${args[@]}" || return $?
      args=()
    else
      args+=("$tok")
    fi
  done
  if ((${#args[@]})); then
    "${CARGO_CMD[@]}" "${args[@]}" || return $?
  fi
}

started_ns="$(python3 -c 'import time; print(time.time_ns())')"
if [[ -z "$RECEIPT_DIR" ]]; then
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-geometry")"
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")"
fi

records="$RECEIPT_DIR/commands.jsonl"
steps_log="$RECEIPT_DIR/geometry-steps.jsonl"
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
        "guidance": "none" if status == "passed" else "inspect_step_log_and_repair_geometry_lane",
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

finished_ns="$(python3 -c 'import time; print(time.time_ns())')"
source_commit="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
source_tree="git-tree:$(git rev-parse 'HEAD^{tree}' 2>/dev/null || printf unknown00000000)"
sibling_digest="${FSS_DSR_SIBLING_CLOSURE_DIGEST:-$(python3 "$ROOT/scripts/sibling_closure.py" "$ROOT")}"
host_digest="sha256:$(python3 -c 'import hashlib, os, platform; print(hashlib.sha256("|".join([platform.node(), platform.platform(), platform.machine(), os.environ.get("FSS_DSR_HOST_ID", "")]).encode()).hexdigest())')"
target="${FSS_TARGET_TRIPLE:-$(uname -s)-$(uname -m)}"
manifest_root="$(python3 scripts/manifest_audit.py 2>/dev/null | sed -n 's/^effectiveRoot=//p' | head -1 || true)"
[[ -n "$manifest_root" ]] || manifest_root="unavailable"

receipt_path="$RECEIPT_DIR/geometry-receipt.json"
receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
  --output "$receipt_path" --records "$records" --lane "$LANE_NAME" \
  --source-commit "$source_commit" --source-tree "$source_tree" \
  --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
  --toolchain "${TOOLCHAIN:-unavailable}" --target "$target" \
  --started-ns "$started_ns" --finished-ns "$finished_ns" \
  --status "$overall_status" --manifest-root "$manifest_root" \
  --cargo-lock "$ROOT/Cargo.lock")"

printf 'QL-GEOMETRY-001 receipt: %s (status=%s)\n' "$receipt_path" "$receipt_status" >&2
[[ "$receipt_status" == "passed" ]]
