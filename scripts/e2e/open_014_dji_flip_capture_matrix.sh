#!/usr/bin/env bash
# Canonical TEST-E2E-HARNESS-001 runner for OPEN-014 (fss-x4a.4.14).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/e2e/lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_014_dji_flip_capture_matrix.sh"
e2e_init "open_014_dji_flip_capture_matrix" "fss-x4a.4.14" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_014_bundle"

e2e_step "unit_and_dji_flip_open_014_suite" \
  python3 -m unittest -v tests/test_open_014_dji_flip_capture_matrix.py
e2e_expect_exit "unit_and_dji_flip_open_014_suite_exit" 0

e2e_step "live_open_014_experiment_and_bundle_publish" \
  python3 scripts/open_014_dji_flip_capture_matrix_experiment.py run \
    --authority "e2e-open-014" \
    --bundle-dir "$BUNDLE_DIR" \
    --surface cli
e2e_expect_exit "live_open_014_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
  python3 scripts/open_014_dji_flip_capture_matrix_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_flight_screen_capture_latest_and_unauthorized" bash -c '
set -euo pipefail
python3 scripts/open_014_dji_flip_capture_matrix_experiment.py run --authority "e2e-neg" --inject-flight-authority-escalation --surface cli >/dev/null && exit 1 || true
python3 scripts/open_014_dji_flip_capture_matrix_experiment.py run --authority "e2e-neg" --inject-screen-capture-native-claim --surface cli >/dev/null && exit 1 || true
python3 scripts/open_014_dji_flip_capture_matrix_experiment.py run --authority "e2e-neg" --generation "fss-open-014:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_014_dji_flip_capture_matrix_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_014_negative_controls=ok"
'
e2e_expect_exit "negative_controls_flight_screen_capture_latest_and_unauthorized_exit" 0

e2e_summary
