#!/usr/bin/env bash
# Focused native retained-perception contracts; supplementary feedback, not release authority.
# Provision the exact toolchain and locked dependencies with scripts/bootstrap_toolchain.sh.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

channel="$(sed -n 's/^channel[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' rust-toolchain.toml)"
[[ -n "$channel" ]] || { printf 'missing pinned toolchain\n' >&2; exit 1; }
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

status=0
check() {
    local name="$1"
    shift
    printf '==> %s\n' "$name"
    if "$@"; then
        printf '%s PASS\n' "$name"
    else
        status=1
        printf '%s FAIL\n' "$name" >&2
    fi
}

check package-detection-immutable cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test package_detect_immutable_contract -- --test-threads=1
check package-detection-preview-operator cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss legacy_bins::fss_infer::package_cli:: -- --test-threads=1
check alert-reconciliation-custody cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test alert_reconciliation_contract --test alert_operation_status_contract
check alert-lifecycle-operator cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --test alert_lifecycle_cli
check session-cancellation-journal cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib agent_session::checkpoint::journal::cancellation::tests
check session-cancellation-operator cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --test session_cancel_cli_contract
check session-cancellation-mcp cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss-mcp session_cancellation_
check selected-historical-learning cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --test agent_effect_cli_contract learning_explain::
check http-history-sentinel cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test http_history_sentinel_contract --test http_history_watch_contract \
    --test rtsp_campaign_sentinel_contract --test rtsp_campaign_sentinel_hevc_contract \
    --test rtsp_campaign_sentinel_plan_contract
check history-sentinel-resource-pool cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib ingest::long_sentinel::pool::tests
check http-history-sentinel-operator cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss --test http_history_sentinel_cli \
    --test http_history_watch_cli
check http-capture-sentinel-operator cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss --test capture_reconnect_sentinel_cli
check http-prefix-sentinel cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test http_prefix_sentinel_contract
check sentinel-output-reservation cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss legacy_bins::fss_infer::
check sentinel-replay-admission cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss legacy_bins::fss_infer::long_sentinel_cli::tests
check retained-localization cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test recorded_twin_localization_contract
check retained-scene-calibration cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib ingest::scene_calibration::
check retained-scene-reconstruction cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss legacy_bins::fss_scene_fuse::
check incremental-dwell cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib ingest::long_dwell
check package-detection-source-shape cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib ingest::package_event::source_validation::tests::
check package-zones cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test package_zones_contract
check package-zone-observations cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib package_zones
check package-track-confirmation cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib exact_sample_confirmation_matches_native_lifecycle
check rtsp-history-continuation cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test rtsp_campaign_history_contract
check rtsp-continuation-controller cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss legacy_bins::fss_capture_rtsp::reconnect::history_tests
check rtsp-cold-process-continuation cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --test capture_rtsp_cli history::continuation
check retained-agent-probe cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --lib probe_cmd::
check retained-agent-probe-mcp cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss-mcp investigate::probe_tests
check cognitive-context-envelope cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-core --lib agent_cognitive_context::
check probe-contract-profile cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-core --lib probe_profile_tests::
check retained-probe-case-custody cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib probe_citation::
check retained-probe-state-admission cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test deployment_supervision_orientation_contract
check registered-operation-compatibility cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --test operation_crosswalk_contract
check retained-delivery-recovery cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --test original_media_export_contract --test onvif_capture_operation \
    --test deployment_missing_journal_contract --test doctor_deployment_contract
check durable-follow-wait cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib deployment_session::follow::wait::tests
check historical-health-catalog cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-reference --lib ingest::historical_health::exposure::
check event-fusion cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --lib event_fusion::
check durable-follow-cli cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --lib follow_cmd::
check native-onvif-cli cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss legacy_bins::fss_onvif_metadata::
check durable-follow-mcp cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss-mcp durable_follow
check episode-learning-compatibility cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --test agent_effect_cli_contract \
    closed_episode_feedback_publishes_captured_learning_with_cold_cli_mcp_recovery
check operator-unit cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --bin fss
# Integration targets require Cargo's normal executable builds. These suites also invoke
# fss and fss-replay-dwell; limiting unit-test binaries does not suppress those executable builds.
check operator-integration cargo "+$channel" test --locked --offline --no-fail-fast \
    -p fss-cli --test retained_localization_cli --test watch_stream_dwell_cli \
    --test agent_rehearsal_contract --test watch_stream_detector_cli \
    --test event_fusion_cli --test fusion_profile_cli \
    --test rtsp_event_media_export_cli --test onvif_native_capture_cli \
    --test follow_subscription_cli_contract --test supervisor_retained_contract \
    --test package_zones_cli_contract
exit "$status"
