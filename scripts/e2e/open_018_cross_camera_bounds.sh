#!/usr/bin/env bash
# OPEN-018 (fss-x4a.4.18): Bounded research experiment formally verifying exact integer-arithmetic
# interval time and metric geometry gates over finite cross-camera hypothesis graphs.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_018_cross_camera_bounds.sh"
e2e_init "open_018_cross_camera_bounds" "fss-x4a.4.18" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_018_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_soundness_open_018_suite" \
    python3 -m unittest -v tests/test_open_018_cross_camera_bounds.py
e2e_expect_exit "unit_and_soundness_open_018_suite_exit" 0

e2e_step "live_open_018_experiment_and_bundle_publish" \
    python3 scripts/open_018_cross_camera_bounds_experiment.py run \
        --authority "e2e-open-018" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_018_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_018_cross_camera_bounds_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_unsound_prune_latest_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_018_cross_camera_bounds_experiment.py run --authority "e2e-neg" --inject-unsound-prune --surface cli >/dev/null && exit 1 || true
python3 scripts/open_018_cross_camera_bounds_experiment.py run --authority "e2e-neg" --generation "fss-open-018:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_018_cross_camera_bounds_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_018_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unsound_prune_latest_and_unauthorized_exit" 0

e2e_summary
