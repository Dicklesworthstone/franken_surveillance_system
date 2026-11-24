#!/usr/bin/env bash
# OPEN-006 (fss-x4a.4.6): Bounded research experiment optimizing sentinel sampling rates
# over injected subthreshold, camouflaged, slow-motion, brief-darting, and phase-synchronized
# activity-gate misses on the recall-energy frontier.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_006_sentinel_sampling_frontier.sh"
e2e_init "open_006_sentinel_sampling_frontier" "fss-x4a.4.6" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_006_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_frontier_open_006_suite" \
    python3 -m unittest -v tests/test_open_006_sentinel_sampling_frontier.py
e2e_expect_exit "unit_and_frontier_open_006_suite_exit" 0

e2e_step "live_open_006_experiment_and_bundle_publish" \
    python3 scripts/open_006_sentinel_sampling_frontier_experiment.py run \
        --authority "e2e-open-006" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_006_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_006_sentinel_sampling_frontier_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_phase_reset_latest_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_006_sentinel_sampling_frontier_experiment.py run --authority "e2e-neg" --inject-phase-reset-policy --surface cli >/dev/null && exit 1 || true
python3 scripts/open_006_sentinel_sampling_frontier_experiment.py run --authority "e2e-neg" --generation "fss-open-006:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_006_sentinel_sampling_frontier_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_006_negative_controls=ok"
'
e2e_expect_exit "negative_controls_phase_reset_latest_and_unauthorized_exit" 0

e2e_summary
