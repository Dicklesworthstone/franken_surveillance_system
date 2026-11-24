#!/usr/bin/env bash
# geometry claim lane — stream geometry corroboration and coverage-gap contracts.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi
"${RUN[@]}" cargo --offline test -q -p fss-geometry \
  --test slo_cal_001_qualification_contract
# WP-100 pure-Rust digital twin, localization, visibility coverage, cross-camera association & RISK-006 contracts:
"${RUN[@]}" cargo --offline test -q -p fss-twin \
  --test fss_096_lab_reconstruction_backend \
  --test fss_097_sensor_localization_digital_twin \
  --test fss_098_visibility_coverage_map \
  --test fss_099_cross_camera_association \
  --test risk_006_metric_reconstruction_gauntlet
# SLO-CONTINUITY-001 (`fss-x4a.30.58`, GATE-030) qualified observation-window continuity contract:
"${RUN[@]}" cargo --offline test -q -p fss-graph-algorithms \
  --test slo_continuity_001_qualification_contract
"${RUN[@]}" cargo --offline test -q -p fss-cli \
  --test corroborate_stream_geometry_cli \
  --test coverage_geometry_gap_cli_contract
