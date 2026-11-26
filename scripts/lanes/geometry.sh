#!/usr/bin/env bash
# geometry claim lane — stream geometry corroboration and coverage-gap contracts.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi
"${RUN[@]}" cargo --offline test -q -p fss-geometry \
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
  --test slo_cal_001_qualification_contract \
  --test temporal_alignment_contract \
  --test temporal_triangulation_contract \
  --test temporal_validation_contract \
  --test work_budget_probe_contract
# WP-100 pure-Rust capture mission, DJI recorded/live bridge, digital twin, localization, visibility coverage, cross-camera association & RISK-002/RISK-006 contracts:
"${RUN[@]}" cargo --offline test -q -p fss-twin \
  --test association_contract \
  --test association_hypotheses_contract \
  --test atlas_archive_contract \
  --test calibration_gate_contract \
  --test calibration_monitor_contract \
  --test feature_association_contract \
  --test focal_localization_contract \
  --test foreground_contract \
  --test foreground_pipeline_contract \
  --test framed_hog_pipeline_contract \
  --test frontier_handoff_contract \
  --test fss_093_capture_mission_manifest \
  --test fss_094_dji_recorded_importer \
  --test fss_095_dji_flip_live_capture_routes \
  --test fss_096_lab_reconstruction_backend \
  --test fss_097_sensor_localization_digital_twin \
  --test fss_098_visibility_coverage_map \
  --test fss_099_cross_camera_association \
  --test hog_contract \
  --test hog_scan_contract \
  --test hog_zone_contract \
  --test http_mjpeg_pipeline_contract \
  --test image_foreground_tracking \
  --test image_motion_pipeline_contract \
  --test image_zone_pipeline_contract \
  --test import_contract \
  --test joint_refinement_contract \
  --test jpeg_hog_pipeline_contract \
  --test localization_contract \
  --test mjpeg_pipeline_contract \
  --test mjpeg_screening_contract \
  --test multiview_feature_association_contract \
  --test multiview_motion_contract \
  --test native_focal_localization_contract \
  --test native_localization_contract \
  --test navigation_contract \
  --test observed_handoff_contract \
  --test planar_localization_contract \
  --test pretrained_hog_contract \
  --test radial_localization_contract \
  --test reconstruction_atlas_contract \
  --test reconstruction_atlas_localization_contract \
  --test rectification_contract \
  --test rectified_feature_association_contract \
  --test rectified_localization_contract \
  --test risk_002_dji_flip_sdk_risk \
  --test risk_006_metric_reconstruction_gauntlet \
  --test route_frontier_contract \
  --test screened_jpeg_tracking_contract \
  --test screened_tracking_contract \
  --test screening_contract \
  --test temporal_feature_association_contract \
  --test temporal_feature_association_pipeline_contract \
  --test track_set_contract \
  --test tracking_contract \
  --test validated_radial_registration_contract \
  --test validated_registration_contract
# Pure-Rust certified graph analytics, coverage continuity, placement & SLO-CONTINUITY-001 (`fss-x4a.30.58`, GATE-030) contracts:
"${RUN[@]}" cargo --offline test -q -p fss-graph-algorithms \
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
  --test slo_continuity_001_qualification_contract \
  --test stream_capacity_contract \
  --test submodular_contract \
  --test weighted_certification
# NS-5 (`fss-x4a.5.58.5`) manual drone-assisted calibration proof matrix & root-last bundle contracts:
"${RUN[@]}" cargo --offline test -q -p fss-reference \
  --test ns_5_manual_drone_calibration_contract
"${RUN[@]}" cargo --offline test -q -p fss-cli \
  --test corroborate_stream_geometry_cli \
  --test coverage_geometry_gap_cli_contract \
  --test ns_5_manual_drone_calibration_cli_e2e_contract
