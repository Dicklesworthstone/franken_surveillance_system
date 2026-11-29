#!/usr/bin/env bash
# Shared supplementary reference Rust regression and formatting driver.
# Keeps all multi-command test orchestration in-tree so .github/workflows/reference-rust.yml
# remains a portable executable specification with no inline logic (FSS-193).
set -euo pipefail

cd "$(dirname "$0")/.."

TOOLCHAIN_CHANNEL="${FSS_TOOLCHAIN_CHANNEL:-nightly-2026-08-31}"
TOOLCHAIN="+${TOOLCHAIN_CHANNEL}"
STAGE="${1:-all}"

run_digest_registry() {
  python3 -B tests/test_schema_validate.py \
    TestSchemaConstitutionCrossReviewRegressions.test_digest_domain_markdown_structure_is_not_a_declaration \
    TestSchemaConstitutionCrossReviewRegressions.test_digest_domains_validation_errors \
    TestSchemaConstitutionCrossReviewRegressions.test_digest_domain_names_admit_published_hyphenated_tags_only_there
}

run_event_read() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::recorded_event::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test package_event_reader_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test long_event_replay_immutable_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test recorded_event_cli_contract || status=1
  return "${status}"
}

run_health_read() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::historical_health::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test historical_health_cli || status=1
  return "${status}"
}

run_sources() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib agent_orient::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test agent_sources_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-mcp --test sources_query_cli_contract || status=1
  return "${status}"
}

run_explanations() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test agent_event_changes_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib event_counterfactual:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-mcp --test explain_fusion_cli_contract --test event_counterfactual_cli_contract || status=1
  return "${status}"
}

run_hydration() {
  local status=0
  python3 scripts/agent_hydration_profile_checker.py || status=1
  python3 -m unittest discover -s tests -p test_json_instance_validate.py || status=1
  python3 -m unittest discover -s tests -p test_agent_hydration_profile_checker.py || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-core --lib contract_basis::hydration_profile_tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test agent_event_hydration_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib deployment_session::evidence_hydration::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib agent_session::checkpoint::journal::disclosure::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib event_hydration_query_cmd:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test event_hydration_query_cli_contract || status=1
  return "${status}"
}

run_qsr_parity() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::qsr_observations::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test package_zones_contract health::qsr || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test qsr_observations_existing_contract --test qsr_observations_immutable_contract --test agent_qsr_contract --test agent_tracks_contract --test agent_report_catalog_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-mcp || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test qsr_query_cli_contract --test tracks_query_cli_contract --test report_catalog_query_cli_contract || status=1
  return "${status}"
}

run_review() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-core --test review_delivery_record_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib review_media:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test review_media_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-export review:: || status=1
  return "${status}"
}

run_onvif_metadata() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-packet --test onvif_metadata_receiver_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test onvif_rtp_metadata_custody --test agent_onvif_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-onvif-metadata --test onvif_rtp_metadata_cli || status=1
  return "${status}"
}

run_activity() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-object --test effect_journal_contract --test spool_read_budget || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test recorded_activity_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-infer --test recorded_activity_cli_contract --test evidence_activity_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib agent_session::checkpoint::journal::supervision:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::historical_health::exposure:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib alert::source_health:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib json_input:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib supervisor::retained:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib custody_review:: || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli --test supervisor_retained_contract --test supervisor_e2e_contract --test query_surface_contract || status=1
  return "${status}"
}

run_export() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test original_media_export_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-export --bin fss-review --test rtsp_event_media_export_cli || status=1
  return "${status}"
}

run_status() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib deployment_status::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test status_real_root || status=1
  return "${status}"
}

run_doctor() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib doctor::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test doctor_deployment_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test doctor_cli_contract --test doctor_real_root || status=1
  return "${status}"
}

run_deployment_session() {
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib deployment_session::
}

run_writer_recovery() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-object --test staging_spool_contract --test staging_spool_io_faults || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-publication --test lock_lifetime_contract --test root_last_publication_contract --test local_publication_io_faults || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test reference_deployment_recovery_contract --test reference_deployment_contract --test activity_belief_contract || status=1
  return "${status}"
}

run_discovery_liveness() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test discovery_watchdog_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib discovery::retained_liveness || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib network_outage_and_rediscovery_cannot_reuse_a_prior_absence_witness || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib overlapping_prior_liveness_cannot_be_hidden_by_a_new_coverage_basis || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-discover || status=1
  return "${status}"
}

run_localization() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test recorded_twin_localization_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-file --test retained_localization_cli || status=1
  return "${status}"
}

run_dwell() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::long_dwell::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::long_dwell_replay::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::long_event_replay:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test watch_stream_detector_cli --test watch_stream_dwell_cli --test long_event_replay_cli || status=1
  return "${status}"
}

run_follow() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib agent_follow:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test follow_wait_partitioned_custody_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test follow_replay_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --test follow_session_delivery_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib agent_session::checkpoint::journal::follow::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib follow_cmd:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss-mcp || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test follow_cli_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --test follow_subscription_cli_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli --test session_cli_contract --test mcp_cli_contract --test mcp_session_lifecycle_contract --test investigate_cli_contract --test mcp_investigation_contract --test mcp_coordination_contract --test work_claim_cli_contract --test finding_cli_contract --test mcp_control_contract --test agent_effect_cli_contract --test mcp_feedback_contract --test fss_177_mcp_request_regions_contract --test fss_242_universal_envelope_dispatch || status=1
  return "${status}"
}

run_adapter_protocols() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-tutk --lib --test crypto_contract --test digest_contract --test field_contract --test wire_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-tuya --lib --test client_sim_contract --test crypto_contract --test sim_contract --test wire_contract || status=1
  return "${status}"
}

run_core_contracts() {
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-core --lib --tests
}

run_runtime_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-runtime \
    --test asupersync_admission_contract \
    --test async_execution_contract \
    --test authority_scope_contract \
    --test cancellation_completion_contract \
    --test drained_blocking_contract \
    --test durable_effect_contract \
    --test effect_authority_contract \
    --test effect_proof_contract \
    --test formal_001_region_closure_conformance \
    --test fss_057_live_preview_fanout_contract \
    --test lease_contract \
    --test owned_execution_contract || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-codec-mjpeg \
    --test rtsp_jpeg_contract || status=1
  return "${status}"
}

run_agent_recordings() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test agent_native_footage_contract \
    --test agent_recording_set_context_contract \
    --test agent_recording_utc_sessions_context_contract \
    --test agent_recordings_contract \
    --test agent_recordings_discovery_contract \
    --test agent_recordings_set_contract \
    --test agent_recordings_utc_contract \
    --test agent_recordings_utc_discovery_contract \
    --test agent_recordings_utc_sessions_contract \
    --test agent_recordings_utc_set_contract
}

run_authority_invariants() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test activity_gate \
    --test adapter_aosu_contract \
    --test adapter_replay_contract \
    --test adapter_rows_batch_contract \
    --test adapter_wyze_contract \
    --test annexb_contract \
    --test context_selection_inv092_contract \
    --test deletion_custody_refusal_contract \
    --test deployment_mission_objective_contract \
    --test doctor0_deployment_inspect \
    --test durable_context_disclosure \
    --test durable_effect_authority \
    --test effect_plane_contract \
    --test evidence_hold_contract \
    --test situation_invariants_contract
}

run_cli_contracts() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test cli_argument_parsing \
    --test coverage_cli_contract \
    --test custody_authority_cli \
    --test evidence_hold_cli_contract \
    --test negative_evidence_cli_contract \
    --test onvif_agent_query_cli \
    --test orient_cli_contract \
    --test qsr_cli_contract \
    --test recorded_health_cli_contract \
    --test recording_query_contract \
    --test retention_deadline_cli_contract \
    --test trauma_guard_cli_contract
}

run_calibration_clock_ops() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test calibration_invalidation_contract \
    --test calibration_invalidation_coverage_contract \
    --test calibration_invalidators_rollback_contract \
    --test clock_projection_contract \
    --test clock_recalibration_contract \
    --test clock_skew_estimator_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test alert_lifecycle_cli \
    --test clock_alignment_cli \
    --test clock_drift_cli \
    --test clock_validation_cli \
    --test deployment_backup_cli || status=1
  return "${status}"
}

run_jpeg_media() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test media_fixture_jpeg_contract \
    --test decode_jpeg_contract
}

run_provision_contracts() {
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-provision --lib
}

run_custody_coverage_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test context_slot_hydration \
    --test context_source_hydration \
    --test deployment_backup_contract \
    --test doc_028_adapter_compatibility_contract \
    --test effect_journal_inspect_contract \
    --test evidence_export_contract \
    --test hydration_cursor_lifecycle \
    --test legacy_effect_journal_contract \
    --test reference_deployment_tamper_contract \
    --test retention_deadline_contract \
    --test retention_source_hydration || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test corroboration_dependencies_contract \
    --test cross_camera_extrinsics_contract \
    --test cross_camera_global_contract \
    --test decode_gap_coverage_contract \
    --test geometry_coverage_contract \
    --test ground_visibility_coverage_contract \
    --test guarded_coverage_currency_contract \
    --test historical_health_coverage_contract \
    --test interval_corroboration_contract \
    --test intrinsics_certificate_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test meaningful_delta_invariants \
    --test pose_uncertainty_coverage_contract \
    --test privacy_mask_reprojection_contract \
    --test replay_admission_contract \
    --test sensor_tamper_stickiness_contract \
    --test session_source_hydration_contract \
    --test site_clock_contract \
    --test time_uncertainty_budget_contract \
    --test virtual_clock_source_contract \
    --test watchdog_provision_contract || status=1
  return "${status}"
}

run_cli_analysis_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test coverage_timeline_cli \
    --test decoded_media_cli_contract \
    --test evaluation_cli \
    --test event_review_cli_contract \
    --test explain_availability_cli \
    --test export_package_cli \
    --test graph_analyze_cli_contract \
    --test graph_failure_cuts_cli \
    --test graph_reliability_cli || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test graph_single_points_cli_contract \
    --test hydration_rehearsal_cli \
    --test onvif_metadata_tracks_cli \
    --test onvif_metadata_zones_cli \
    --test recording_analysis_cli_contract \
    --test shared_failure_domains_cli_contract \
    --test site_calibration_cli_contract \
    --test site_calibration_frames_cli_contract || status=1
  return "${status}"
}

run_cli_media_watch_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test detection_tracking_cli_contract \
    --test fusion_ablation_cli \
    --test fusion_cli \
    --test fusion_sequence_cli \
    --test h264_decode_cli_contract \
    --test h265_decode_cli_contract \
    --test hevc_recipe_authoring_cli \
    --test hevc_reconstruction_recipe_process \
    --test historical_recipe_process \
    --test http_capture_cli_contract \
    --test http_check_process \
    --test http_rgb_replay_cli_contract \
    --test native_capture_plan_api || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test reconstruction_recipe_process \
    --test replay_dwell_cli \
    --test retained_package_evaluation_cli \
    --test rtpplay_file_cli_contract \
    --test rtsp_jpeg_import_cli \
    --test scene_fusion_cli \
    --test video_motion_cli_contract \
    --test video_publication_cli \
    --test video_selection_cli \
    --test watch_cli_contract \
    --test watch_dwell_cli \
    --test watch_stream_entry_cli \
    --test watch_stream_health_cli || status=1
  return "${status}"
}

run_cli_sentinel_contracts() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test long_sentinel_cli_contract \
    --test package_continuity_cli_contract \
    --test package_detect_cli_contract \
    --test sentinel_detection_cli_contract
}

run_adapter_kernel_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test fss_038_uvc_enumeration \
    --test fss_039_uvc_mode_negotiation \
    --test fss_040_uvc_capture_session_lifecycle \
    --test fss_041_uvc_audio_disabled_zero_artifacts \
    --test fss_042_uvc_unplug_replug_soak \
    --test fss_045_profile_t_media_config \
    --test fss_046_profile_m_analytics \
    --test fss_050_ptz_prepare_commit_leases \
    --test fss_051_protocol_fixture_corpus || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test fss_139_scalar_detector_contract \
    --test fss_140_scratch_planner_contract \
    --test fss_141_static_dispatch_contract \
    --test fss_142_packed_tiled_kernels_contract \
    --test fss_143_fusion_laws_contract \
    --test fss_150_model_scheduler_contract \
    --test detector_cascade_contract \
    --test detector_cascade_recovery_contract \
    --test discovery_census_contract \
    --test discovery_pipeline_contract \
    --test discovery_protocol_liveness_contract \
    --test encoded_camera_fixture_contract \
    --test annexb_split_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test media_fixture_contract \
    --test media_fixture_h264_contract \
    --test media_fixture_rtsp_contract \
    --test media_fixture_xcheck_contract \
    --test media_kernel_contract_family \
    --test image_kernels_family \
    --test image_kernels_simd_contract \
    --test image_resize || status=1
  return "${status}"
}

run_ingest_custody_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test datagram_avc_reconstruction \
    --test datagram_hevc_reconstruction \
    --test datagram_hevc_recording_reconstruction \
    --test datagram_recording_reconstruction \
    --test file_import_retry_integrity_contract \
    --test file_ingest_adapter_contract \
    --test file_ingest_fault_contract \
    --test file_ingest_parts_contract \
    --test file_publication_parts_contract \
    --test file_session_contract \
    --test hevc_archive_read_contract \
    --test hevc_archive_write_contract \
    --test hevc_catalog_contract \
    --test hevc_collection_contract \
    --test hevc_recipe_authoring_contract \
    --test hevc_reconstruction_operation \
    --test hevc_recording_contract \
    --test hevc_recording_recipe_contract \
    --test historical_reconstruction || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test http_check \
    --test http_rgb_capture \
    --test http_rgb_custody \
    --test http_rgb_evidence_recording \
    --test http_rgb_history_replay_contract \
    --test http_rgb_recording \
    --test http_rgb_replay \
    --test ingest_gauntlet \
    --test ingest_tuya_contract \
    --test mjpeg_split_contract \
    --test mjpeg_splitter_contract \
    --test mock_model_contract \
    --test mpeg_ts_import_contract \
    --test native_preview_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test onvif_analytics_metadata_contract \
    --test onvif_cleanup_attempt_custody \
    --test onvif_control_custody \
    --test onvif_control_deletion \
    --test onvif_control_termination \
    --test onvif_create_outcome_custody \
    --test onvif_deletion_contract \
    --test onvif_event_metadata_contract \
    --test onvif_metadata_custody || status=1
  return "${status}"
}

run_recording_rtpdump_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test onvif_metadata_lifecycle_custody \
    --test onvif_metadata_tracks_custody \
    --test onvif_metadata_zones_custody \
    --test onvif_native_metadata_custody \
    --test onvif_pullpoint_wire_contract \
    --test package_handoffs_contract \
    --test perception_pipeline_contract \
    --test planned_scalar_contract \
    --test r66_effect_probe \
    --test reconstruction_operation \
    --test recorded_analysis_contract \
    --test recorded_detection_contract \
    --test recorded_feature_extraction_contract \
    --test recorded_health_coverage_contract \
    --test recorded_publication_revalidation \
    --test recording_archive_contract \
    --test recording_archive_writer_contract \
    --test recording_capture_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test recording_catalog_contract \
    --test recording_catalog_golden_contract \
    --test recording_collector_contract \
    --test recording_golden_contract \
    --test recording_pipeline_contract \
    --test recording_publication_contract \
    --test recording_recipe \
    --test retained_import_parts_contract \
    --test retained_import_root_binding_contract \
    --test retained_movie_selection_contract \
    --test retained_package_evaluation_contract \
    --test rgb_archive_contract \
    --test rgb_detection_pipeline \
    --test rgb_evidence_contract \
    --test rgb_inference_contract \
    --test rgb_jpeg_zone_pipeline || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test rgb_tracking_contract \
    --test rtp_continuity_contract \
    --test rtpdump_access_unit_contract \
    --test rtpdump_annexb_equivalence_contract \
    --test rtpdump_avc_deadline_contract \
    --test rtpdump_fixture_contract \
    --test rtpdump_framing \
    --test rtpdump_hevc_contract \
    --test rtpdump_import_contract \
    --test rtpdump_ingest_contract \
    --test rtpdump_replay_contract \
    --test sampled_recording_contract \
    --test scalar_activation_execution \
    --test scalar_executor_contract \
    --test scalar_layout_execution \
    --test scalar_normalization_execution || status=1
  return "${status}"
}

run_rtsp_unifi_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test rtsp_authentication_contract \
    --test rtsp_avc_client_contract \
    --test rtsp_campaign_watch_contract \
    --test rtsp_client_contract \
    --test rtsp_contract \
    --test rtsp_digest_avc_contract \
    --test rtsp_digest_client_contract \
    --test rtsp_digest_offers_contract \
    --test rtsp_framed_contract \
    --test rtsp_hevc_client_contract \
    --test rtsp_hevc_picture_contract \
    --test rtsp_hevc_session_contract \
    --test rtsp_jpeg_import_contract \
    --test rtsp_jpeg_retained_contract \
    --test rtsp_metadata_client_contract \
    --test rtsp_metadata_selection_contract \
    --test rtsp_metadata_source_contract \
    --test rtsp_selected_watch_contract \
    --test rtsp_session_auth_family \
    --test rtsp_ssrc_selection_contract \
    --test rtsp_utc_query_import_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test site_clock_proof_contract \
    --test site_clock_receipt_contract \
    --test site_probe_route_contract \
    --test unifi_bluez_bus_contract \
    --test unifi_direct_camera_api_contract \
    --test unifi_direct_controller_contract \
    --test unifi_direct_event_archive_contract \
    --test unifi_direct_event_contract \
    --test unifi_direct_event_worker_contract \
    --test unifi_direct_handoff_contract \
    --test unifi_direct_inbox_contract \
    --test unifi_direct_management_effect_contract \
    --test unifi_direct_metered_contract \
    --test unifi_direct_neighbor_contract \
    --test unifi_direct_recording_contract \
    --test unifi_direct_sender_clock_contract \
    --test unifi_direct_sender_segment_contract \
    --test unifi_direct_source_archive_contract \
    --test unifi_direct_source_worker_contract \
    --test unifi_direct_storage_capacity_contract \
    --test unifi_direct_stream_effect_contract \
    --test unifi_direct_video_still_contract \
    --test video_motion_contract \
    --test video_publication_contract \
    --test watch_coverage_golden \
    --test watch_report_golden || status=1
  return "${status}"
}

run_deployment_archive_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test activity_model_contract \
    --test activity_replay_contract \
    --test agent_localizations_contract \
    --test agent_recording_replay_context_contract \
    --test alert_operation_status_contract \
    --test alert_reconciliation_contract \
    --test archive_work_checkpoint \
    --test archive_write_ahead \
    --test decode_receipt_contract \
    --test deployment_disclosure_contract \
    --test deployment_missing_journal_contract \
    --test deployment_source_hydration_contract \
    --test executor_observation_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test hevc_archive_pin_contract \
    --test hevc_catalog_local_contract \
    --test http_history_sentinel_contract \
    --test http_prefix_sentinel_contract \
    --test immutable_retained_localization_contract \
    --test local_source_hydration_contract \
    --test long_corroboration_contract \
    --test long_watch_contract \
    --test model_receipt_contract \
    --test onnx_package_import \
    --test onvif_capture_operation \
    --test onvif_wire_contract \
    --test recording_catalog_local_contract || status=1
  return "${status}"
}

run_rtpdump_campaign_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test retention_cohort_contract \
    --test rtpdump_avc_contract \
    --test rtpdump_custody_decode_contract \
    --test rtpdump_decode_contract \
    --test rtpdump_deletion_contract \
    --test rtpdump_detection_contract \
    --test rtpdump_frame_receipt_contract \
    --test rtpdump_hold_contract \
    --test rtpdump_motion_contract \
    --test rtpdump_receipt_stream_contract \
    --test rtpdump_recovery_contract \
    --test rtpdump_retained_decode_contract \
    --test rtpdump_sampled_tracking_contract \
    --test rtpdump_tracking_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test rtpdump_tracking_stream_contract \
    --test rtsp_campaign_history_contract \
    --test rtsp_campaign_sentinel_contract \
    --test rtsp_campaign_sentinel_hevc_contract \
    --test rtsp_campaign_sentinel_plan_contract \
    --test rtsp_prefix_recovery_contract \
    --test rtsp_replay_import_contract \
    --test rtsp_replay_import_lifecycle_contract \
    --test rtsp_replay_time_pinned_contract \
    --test rtsp_retained_replay_time_contract \
    --test source_binding_recovery_contract \
    --test source_binding_registration_contract \
    --test source_deletion_closure_contract || status=1
  return "${status}"
}

run_recording_supervision_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test archive_pin_pipeline \
    --test deployment_mission_lifecycle_contract \
    --test deployment_supervision_orientation_contract \
    --test fss_057_live_preview_fanout \
    --test hevc_capture_contract \
    --test hevc_recording_publication_contract \
    --test http_history_watch_contract \
    --test long_sentinel_contract \
    --test onvif_authentication_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test onvif_recording_contract \
    --test recording_clock_contract \
    --test recording_replay_contract \
    --test rtsp_catalog_import_contract \
    --test rtsp_import_contract \
    --test rtsp_keepalive_contract \
    --test rtsp_payload_selection_streaming \
    --test rtsp_replay_contract || status=1
  return "${status}"
}

run_model_inference_contracts() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test onnx_import_execution \
    --test yolox_nano_conformance \
    --test yolox_package_detect
}

run_loopback_media_onvif_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test automatic_avc_keepalive_contract \
    --test fss_043_scoped_onvif_discovery \
    --test fss_044_onvif_capability_negotiation \
    --test hevc_interruption_custody_contract \
    --test hevc_recording_selection_contract \
    --test http_completion \
    --test http_reconnect_barriers \
    --test http_recording || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test http_wire_replay \
    --test live_onvif_metadata_contract \
    --test onvif_onboarding_contract \
    --test onvif_pullpoint_capture_contract \
    --test onvif_snapshot_contract \
    --test rtsp_hevc_payload_selection \
    --test supervised_hevc_recording_contract || status=1
  return "${status}"
}

run_loopback_rtsp_unifi_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test rtsp_read_reset_contract \
    --test rtsp_transcript_contract \
    --test site_live_probe_contract \
    --test unifi_direct_camera_http_contract \
    --test unifi_direct_discovery_contract \
    --test unifi_direct_handoff_dispatch_contract \
    --test unifi_direct_http_stream_dispatch_contract \
    --test unifi_direct_ingress_contract \
    --test unifi_direct_ipc_diagnostic_io_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test unifi_direct_ipc_diagnostic_unix_contract \
    --test unifi_direct_listener_reconnect_contract \
    --test unifi_direct_name_probe_contract \
    --test unifi_direct_owner_contract \
    --test unifi_direct_pipeline_audio_contract \
    --test unifi_direct_receive_contract \
    --test unifi_direct_recording_live \
    --test unifi_direct_task_effect_contract \
    --test unifi_direct_upgrade_contract || status=1
  return "${status}"
}

run_loopback_live_archive_contracts() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-reference \
    --test automatic_archive_control_backpressure \
    --test automatic_control_backpressure \
    --test automatic_live_archive_contract \
    --test journaled_live_hevc_archive_contract \
    --test live_hevc_archive_contract \
    --test live_hevc_recording_contract
}

run_cli_bin_unittests() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --bin fss-archive \
    --bin fss-capture \
    --bin fss-capture-onvif \
    --bin fss-capture-reconnect \
    --bin fss-capture-rtsp \
    --bin fss-capture-tutk \
    --bin fss-capture-tuya \
    --bin fss-clock-align \
    --bin fss-cover \
    --bin fss-custody \
    --bin fss-dashboard \
    --bin fss-decode-rtp \
    --bin fss-evaluate \
    --bin fss-event \
    --bin fss-evidence \
    --bin fss-export-package || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --bin fss-fuse \
    --bin fss-hold \
    --bin fss-import-http \
    --bin fss-import-rtsp \
    --bin fss-import-s3 \
    --bin fss-provision \
    --bin fss-recover-http \
    --bin fss-replay \
    --bin fss-scene-fuse \
    --bin fss-sentinel-http-history \
    --bin fss-sentinel-rtsp-campaign \
    --bin fss-unifi-discover \
    --bin fss-video \
    --bin fss-watch-http-history \
    --bin fss-watch-rtsp-campaign \
    --bin fss-watch-rtsp-selected || status=1
  return "${status}"
}

run_cli_lib_unittests() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli --lib
}

run_cli_custody_rtp_contracts() {
  local status=0
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test dashboard_cli \
    --test event_changes_cli_contract \
    --test event_fusion_cli \
    --test explain_custody_cli \
    --test explain_support_cli_contract \
    --test file_cli_contract \
    --test file_video_stream_cli \
    --test file_video_stream_core \
    --test fusion_profile_cli \
    --test hevc_archive_recovery_process \
    --test historical_health_corroboration_cli \
    --test localizations_query_cli_contract \
    --test operation_crosswalk_contract \
    --test package_zones_cli_contract \
    --test recording_replay_query_contract || status=1
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test retained_localization_immutable_cli \
    --test retained_rtp_decode_cli \
    --test retention_cli_contract \
    --test review_expiry_cli_contract \
    --test rtp_current_custody_cli \
    --test rtp_detection_cli \
    --test rtp_lifecycle_cli \
    --test rtp_motion_cli \
    --test rtp_receipts_cli \
    --test rtp_report_verification_cli \
    --test rtp_tracking_cli \
    --test rtsp_catalog_import_cli \
    --test rtsp_import_cli \
    --test rtsp_replay_import_cli \
    --test session_cancel_cli_contract || status=1
  return "${status}"
}

run_loopback_cli_contracts() {
  cargo "${TOOLCHAIN}" test --no-fail-fast --locked --offline -p fss-cli \
    --test capture_rtsp_reset_cli \
    --test capture_rtsp_source_cli \
    --test fss_049_transport_fallback_reconnect \
    --test fss_235_transcript_equivalence \
    --test lab_pipeline \
    --test mcp_full_rehearsal_contract \
    --test native_clock_contract \
    --test site_cli_contract \
    --test site_probe_cli_contract \
    --test site_probe_file \
    --test vit_002_site_plan_e2e_contract \
    --test vit_004_unifi_site_e2e_contract
}

run_fmt_follow() {
  rustup run "${TOOLCHAIN_CHANNEL}" rustfmt --check --edition 2024 --config skip_children=true \
    crates/fss-object/src/lib.rs \
    crates/fss-object/src/spool/capability.rs \
    crates/fss-object/src/spool/mod.rs \
    crates/fss-object/tests/staging_spool_io_faults.rs \
    crates/fss-publication/src/local/mod.rs \
    crates/fss-publication/tests/lock_lifetime_contract.rs \
    crates/fss-reference/src/deployment_session.rs \
    crates/fss-reference/src/reference_deployment.rs \
    crates/fss-reference/tests/reference_deployment_recovery_contract.rs \
    crates/fss-reference/src/agent_follow.rs \
    crates/fss-reference/src/agent_follow/replay.rs \
    crates/fss-reference/tests/follow_replay_contract.rs \
    crates/fss-reference/src/deployment_session/follow.rs \
    crates/fss-reference/src/agent_session/checkpoint/journal/follow.rs \
    crates/fss-reference/src/agent_session/checkpoint/journal/follow/tests.rs \
    crates/fss-reference/tests/follow_session_delivery_contract.rs \
    crates/fss-cli/src/follow_cmd/subscription.rs \
    crates/fss-cli/tests/follow_subscription_cli_contract.rs \
    crates/fss-reference/src/agent_follow/wait.rs \
    crates/fss-reference/src/agent_follow/wait/custody.rs \
    crates/fss-reference/src/agent_follow/wait/custody/recorded.rs \
    crates/fss-reference/src/agent_follow/wait/tests.rs \
    crates/fss-reference/tests/follow_wait_partitioned_custody_contract.rs \
    crates/fss-cli/src/follow_cmd.rs \
    crates/fss-cli/src/follow_cmd/wait.rs \
    crates/fss-cli/src/follow_cmd/wait/tests.rs \
    crates/fss-cli/src/fss_cmd.rs \
    crates/fss-cli/src/session_cmd.rs \
    crates/fss-cli/src/bin/fss-mcp.rs \
    crates/fss-cli/tests/mcp_session_lifecycle_contract.rs \
    crates/fss-cli/src/orient_cmd.rs \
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
    crates/fss-cli/tests/agent_rehearsal_contract.rs \
    crates/fss-cli/tests/mcp_investigation_contract.rs \
    crates/fss-cli/tests/mcp_investigation_contract/wire.rs \
    crates/fss-cli/tests/mcp_coordination_contract.rs \
    crates/fss-cli/tests/finding_cli_contract.rs \
    crates/fss-reference/src/deployment_session/findings.rs \
    crates/fss-cli/tests/follow_cli_contract.rs \
    crates/fss-core/tests/context_expansion_binding_contract.rs
}

run_fmt_localization() {
  rustup run "${TOOLCHAIN_CHANNEL}" rustfmt --check --edition 2024 --config skip_children=true \
    crates/fss-reference/src/ingest/twin_localization.rs \
    crates/fss-reference/src/ingest/twin_localization/receipt.rs \
    crates/fss-reference/src/ingest/twin_localization/retained.rs \
    crates/fss-reference/src/ingest/twin_localization/retained/wire.rs \
    crates/fss-reference/tests/recorded_twin_localization/retained.rs \
    crates/fss-reference/tests/recorded_twin_localization/archive_fixture.rs \
    crates/fss-reference/src/ingest/mod.rs \
    crates/fss-reference/tests/recorded_twin_localization_contract.rs \
    crates/fss-cli/src/bin/fss-file.rs \
    crates/fss-cli/src/bin/fss-file/localize.rs \
    crates/fss-cli/src/bin/fss-file/localization_replay.rs \
    crates/fss-cli/tests/retained_localization_cli.rs \
    crates/fss-reference/tests/reference_deployment_contract.rs
}

run_fmt_liveness() {
  rustup run "${TOOLCHAIN_CHANNEL}" rustfmt --check --edition 2024 --config skip_children=true \
    crates/fss-reference/src/discovery/mod.rs \
    crates/fss-reference/src/discovery/retained_liveness.rs \
    crates/fss-reference/src/discovery/retained_liveness/tests.rs \
    crates/fss-reference/src/reference_deployment.rs \
    crates/fss-reference/src/agent_orient.rs \
    crates/fss-reference/src/agent_orient/liveness.rs \
    crates/fss-reference/src/meaningful_delta.rs \
    crates/fss-reference/src/ingest/source_coverage/tests.rs \
    crates/fss-cli/src/bin/fss-discover.rs \
    crates/fss-cli/src/bin/fss-discover/liveness.rs
}

run_fmt_dwell() {
  rustup run "${TOOLCHAIN_CHANNEL}" rustfmt --check --edition 2024 --config skip_children=true \
    crates/fss-reference/src/ingest/long_dwell.rs \
    crates/fss-reference/src/ingest/long_dwell/incremental.rs \
    crates/fss-reference/src/ingest/long_dwell/tests.rs \
    crates/fss-reference/src/ingest/long_dwell/tests/incremental.rs \
    crates/fss-reference/src/ingest/long_event_replay.rs \
    crates/fss-reference/src/ingest/long_event_replay/watch.rs \
    crates/fss-reference/src/ingest/long_event_replay/dwell.rs \
    crates/fss-cli/src/bin/fss-event/replay.rs \
    crates/fss-cli/src/bin/fss-event/replay/tests.rs \
    crates/fss-cli/src/bin/fss-event.rs \
    crates/fss-cli/src/bin/fss-event/watch.rs \
    crates/fss-cli/src/bin/fss-event/watch/incremental.rs \
    crates/fss-cli/tests/watch_stream_dwell_cli.rs \
    crates/fss-cli/tests/watch_stream_dwell_cli/incremental.rs \
    crates/fss-reference/src/ingest/long_event_replay/tests.rs \
    crates/fss-reference/src/ingest/long_event_replay/tests/dwell.rs \
    crates/fss-cli/tests/long_event_replay_cli.rs \
    crates/fss-cli/tests/long_event_replay_cli/dwell.rs \
    crates/fss-cli/src/event_fusion/dwell/tests.rs \
    crates/fss-cli/src/event_fusion/dwell/tests/native.rs \
    crates/fss-cli/src/event_fusion/render.rs \
    crates/fss-cli/tests/event_fusion_cli.rs \
    crates/fss-cli/tests/watch_stream_detector_cli/fusion.rs \
    crates/fss-cli/tests/watch_stream_detector_cli/fusion/dwell.rs \
    crates/fss-cli/tests/watch_stream_dwell_cli/incremental/classifier.rs \
    crates/fss-cli/tests/watch_stream_dwell_cli/fusion/incremental.rs \
    crates/fss-cli/tests/watch_stream_dwell_cli/incremental/health.rs \
    crates/fss-reference/src/ingest/long_dwell/health.rs \
    crates/fss-reference/src/ingest/long_dwell/health_tests.rs \
    crates/fss-reference/src/ingest/long_dwell/health_tests/incremental.rs \
    crates/fss-reference/src/ingest/long_dwell/classify.rs \
    crates/fss-reference/src/ingest/long_dwell/tests/classify.rs
}

run_fmt_jpeg_media() {
  rustup run "${TOOLCHAIN_CHANNEL}" rustfmt --check --edition 2024 --config skip_children=true \
    crates/fss-reference/src/media_fixture/mod.rs \
    crates/fss-reference/src/media_fixture/jpeg.rs \
    crates/fss-reference/tests/media_fixture_jpeg_contract.rs \
    crates/fss-reference/tests/decode_jpeg_contract.rs
}

case "${STAGE}" in
  digest-registry) run_digest_registry ;;
  event-read) run_event_read ;;
  health-read) run_health_read ;;
  sources) run_sources ;;
  explanations) run_explanations ;;
  hydration) run_hydration ;;
  qsr-parity) run_qsr_parity ;;
  review) run_review ;;
  onvif-metadata) run_onvif_metadata ;;
  activity) run_activity ;;
  export) run_export ;;
  status) run_status ;;
  doctor) run_doctor ;;
  deployment-session) run_deployment_session ;;
  writer-recovery) run_writer_recovery ;;
  discovery-liveness) run_discovery_liveness ;;
  localization) run_localization ;;
  dwell) run_dwell ;;
  follow) run_follow ;;
  adapter-protocols) run_adapter_protocols ;;
  core-contracts) run_core_contracts ;;
  runtime-contracts) run_runtime_contracts ;;
  agent-recordings) run_agent_recordings ;;
  authority-invariants) run_authority_invariants ;;
  cli-contracts) run_cli_contracts ;;
  calibration-clock-ops) run_calibration_clock_ops ;;
  jpeg-media) run_jpeg_media ;;
  provision-contracts) run_provision_contracts ;;
  custody-coverage-contracts) run_custody_coverage_contracts ;;
  cli-analysis-contracts) run_cli_analysis_contracts ;;
  cli-bin-unittests) run_cli_bin_unittests ;;
  cli-lib-unittests) run_cli_lib_unittests ;;
  cli-custody-rtp-contracts) run_cli_custody_rtp_contracts ;;
  cli-media-watch-contracts) run_cli_media_watch_contracts ;;
  cli-sentinel-contracts) run_cli_sentinel_contracts ;;
  adapter-kernel-contracts) run_adapter_kernel_contracts ;;
  ingest-custody-contracts) run_ingest_custody_contracts ;;
  recording-rtpdump-contracts) run_recording_rtpdump_contracts ;;
  rtsp-unifi-contracts) run_rtsp_unifi_contracts ;;
  deployment-archive-contracts) run_deployment_archive_contracts ;;
  rtpdump-campaign-contracts) run_rtpdump_campaign_contracts ;;
  recording-supervision-contracts) run_recording_supervision_contracts ;;
  model-inference-contracts) run_model_inference_contracts ;;
  loopback-media-onvif-contracts) run_loopback_media_onvif_contracts ;;
  loopback-rtsp-unifi-contracts) run_loopback_rtsp_unifi_contracts ;;
  loopback-live-archive-contracts) run_loopback_live_archive_contracts ;;
  loopback-cli-contracts) run_loopback_cli_contracts ;;
  fmt-follow) run_fmt_follow ;;
  fmt-localization) run_fmt_localization ;;
  fmt-liveness) run_fmt_liveness ;;
  fmt-dwell) run_fmt_dwell ;;
  fmt-jpeg-media) run_fmt_jpeg_media ;;
  all)
    overall=0
    for fn in \
      run_digest_registry run_event_read run_health_read run_sources run_explanations \
      run_hydration run_qsr_parity run_review run_onvif_metadata run_activity \
      run_export run_status run_doctor run_deployment_session run_writer_recovery \
      run_discovery_liveness run_localization run_dwell run_follow \
      run_adapter_protocols run_core_contracts run_runtime_contracts \
      run_agent_recordings run_authority_invariants run_cli_contracts \
      run_calibration_clock_ops run_jpeg_media \
      run_provision_contracts run_custody_coverage_contracts run_cli_analysis_contracts \
      run_cli_bin_unittests run_cli_lib_unittests run_cli_custody_rtp_contracts \
      run_cli_media_watch_contracts run_cli_sentinel_contracts \
      run_adapter_kernel_contracts run_ingest_custody_contracts \
      run_recording_rtpdump_contracts run_rtsp_unifi_contracts \
      run_deployment_archive_contracts run_rtpdump_campaign_contracts \
      run_recording_supervision_contracts run_model_inference_contracts \
      run_loopback_media_onvif_contracts run_loopback_rtsp_unifi_contracts \
      run_loopback_live_archive_contracts run_loopback_cli_contracts \
      run_fmt_follow run_fmt_localization run_fmt_liveness run_fmt_dwell run_fmt_jpeg_media; do
      "$fn" || overall=1
    done
    exit "${overall}"
    ;;
  *)
    echo "Unknown stage: ${STAGE}" >&2
    exit 2
    ;;
esac
