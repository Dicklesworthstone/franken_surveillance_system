#!/usr/bin/env bash
# Shared RTSP capture smoke formatting and contract test driver (FSS-193).
set -euo pipefail

cd "$(dirname "$0")/.."

TOOLCHAIN_CHANNEL="${FSS_TOOLCHAIN_CHANNEL:-nightly-2026-08-31}"
TOOLCHAIN="+${TOOLCHAIN_CHANNEL}"
STAGE="${1:-all}"

run_formatting() {
  rustfmt "${TOOLCHAIN}" --check --edition 2024 --config skip_children=true \
    crates/fss-object/src/lib.rs \
    crates/fss-object/src/spool/capability.rs \
    crates/fss-object/src/spool/mod.rs \
    crates/fss-object/tests/staging_spool_io_faults.rs \
    crates/fss-publication/src/local/mod.rs \
    crates/fss-publication/tests/lock_lifetime_contract.rs \
    crates/fss-reference/src/deployment_session.rs \
    crates/fss-reference/src/reference_deployment.rs \
    crates/fss-reference/tests/reference_deployment_recovery_contract.rs \
    crates/fss-cli/src/fss_cmd.rs \
    crates/fss-cli/src/session_cmd.rs \
    crates/fss-cli/src/bin/fss-mcp.rs \
    crates/fss-cli/src/bin/fss_mcp/server.rs \
    crates/fss-cli/src/bin/fss_mcp/json.rs \
    crates/fss-cli/src/bin/fss_mcp/investigate.rs \
    crates/fss-cli/src/bin/fss_mcp/coordination.rs \
    crates/fss-cli/src/bin/fss_mcp/control.rs \
    crates/fss-cli/src/bin/fss_mcp/feedback.rs \
    crates/fss-cli/tests/mcp_feedback_contract.rs \
    crates/fss-cli/src/effect_cmd.rs \
    crates/fss-reference/src/deployment_session/plan.rs \
    crates/fss-cli/tests/mcp_control_contract.rs \
    crates/fss-cli/tests/agent_effect_cli_contract.rs \
    crates/fss-cli/tests/mcp_investigation_contract.rs \
    crates/fss-cli/tests/mcp_investigation_contract/wire.rs \
    crates/fss-cli/tests/mcp_coordination_contract.rs \
    crates/fss-cli/tests/finding_cli_contract.rs \
    crates/fss-reference/src/deployment_session/findings.rs \
    crates/fss-cli/tests/mcp_session_lifecycle_contract.rs \
    crates/fss-cli/tests/follow_subscription_cli_contract.rs \
    crates/fss-cli/src/bin/fss-capture-rtsp.rs \
    crates/fss-cli/src/bin/fss-capture-rtsp/*.rs \
    crates/fss-cli/tests/capture_rtsp_cli.rs \
    crates/fss-cli/tests/capture_rtsp_cli/*.rs \
    crates/fss-cli/src/bin/fss-archive/work.rs \
    crates/fss-cli/src/bin/fss-archive/pins.rs \
    crates/fss-cli/tests/hevc_archive_recovery_process.rs \
    crates/fss-cli/tests/capture_rtsp_reconnect_cli.rs \
    crates/fss-cli/tests/capture_rtsp_progress_cli.rs \
    crates/fss-reference/src/rtsp/live_avc.rs \
    crates/fss-reference/src/rtsp/live_avc/recording.rs \
    crates/fss-reference/src/rtsp/live_avc/recording/tests.rs \
    crates/fss-reference/src/rtsp/live_hevc_archive.rs \
    crates/fss-reference/tests/live_hevc_archive_contract.rs \
    crates/fss-cli/src/bin/fss-event/corroborate.rs \
    crates/fss-cli/src/bin/fss-event/corroborate/streaming.rs \
    crates/fss-cli/tests/corroborate_stream_cli.rs \
    crates/fss-cli/tests/corroborate_stream_geometry_cli.rs \
    crates/fss-reference/src/ingest/ground_visibility.rs \
    crates/fss-reference/src/ingest/recorded_corroboration.rs \
    crates/fss-reference/src/ingest/recorded_corroboration/streaming.rs \
    crates/fss-reference/src/ingest/recorded_corroboration/streaming/recipe.rs \
    crates/fss-reference/src/ingest/recorded_corroboration/streaming/geometry.rs \
    crates/fss-reference/src/ingest/long_event_replay/corroboration.rs \
    crates/fss-reference/src/ingest/long_event_replay/corroboration/detector.rs \
    crates/fss-reference/tests/rtsp_catalog_import_contract/pages.rs \
    crates/fss-reference/tests/rtsp_catalog_import_contract/pages/failures.rs \
    crates/fss-model-ir/tests/model_ir_contract.rs
}

run_agent_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-mcp || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib mission_cmd:: || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test session_cli_contract --test mcp_cli_contract --test mcp_session_lifecycle_contract \
    --test investigate_cli_contract --test mcp_investigation_contract --test mcp_coordination_contract \
    --test work_claim_cli_contract --test finding_cli_contract --test mcp_control_contract \
    --test agent_effect_cli_contract --test mcp_feedback_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib deployment_session::findings::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib mission || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test deployment_mission_lifecycle_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test follow_session_delivery_contract --test follow_replay_contract || status=1
  return "${status}"
}

run_writer_recovery() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-object --test staging_spool_contract --test staging_spool_io_faults || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-publication --test lock_lifetime_contract --test root_last_publication_contract --test local_publication_io_faults || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test reference_deployment_recovery_contract || status=1
  return "${status}"
}

run_model_schema() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-model-ir --test model_ir_contract || status=1
  python3 -B tests/test_schema_validate.py \
    TestSchemaConstitution.test_authoritative_constitution \
    TestSchemaConstitutionCrossReviewRegressions.test_unregistered_implemented_schemas_drift_detection || status=1
  return "${status}"
}

run_hevc_barriers() {
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference \
    --test hevc_archive_pin_contract --test archive_work_checkpoint \
    --test archive_write_ahead --test archive_pin_pipeline
}

run_capture_cli() {
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli \
    --bin fss-capture-rtsp --test capture_rtsp_cli --test capture_rtsp_reconnect_cli \
    --test capture_rtsp_progress_cli \
    --test corroborate_stream_geometry_cli --test corroborate_stream_cli \
    --test corroborate_stream_detector_cli --test historical_health_corroboration_cli \
    --test long_event_replay_cli
}

run_long_corroboration() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test long_corroboration_contract --test long_watch_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::long_event_replay || status=1
  return "${status}"
}

run_follow_continuity() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test follow_replay_contract --test follow_session_delivery_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib agent_session::checkpoint::journal::follow::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test follow_subscription_cli_contract || status=1
  return "${status}"
}

case "${STAGE}" in
  formatting) run_formatting ;;
  agent-contracts) run_agent_contracts ;;
  writer-recovery) run_writer_recovery ;;
  model-schema) run_model_schema ;;
  hevc-barriers) run_hevc_barriers ;;
  capture-cli) run_capture_cli ;;
  long-corroboration) run_long_corroboration ;;
  follow-continuity) run_follow_continuity ;;
  all)
    overall=0
    for fn in \
      run_formatting run_agent_contracts run_writer_recovery run_model_schema \
      run_hevc_barriers run_capture_cli run_long_corroboration run_follow_continuity; do
      "$fn" || overall=1
    done
    exit "${overall}"
    ;;
  *)
    echo "Unknown stage: ${STAGE}" >&2
    exit 2
    ;;
esac
