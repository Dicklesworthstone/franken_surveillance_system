#!/usr/bin/env bash
# OPEN-019 (fss-x4a.4.19): Bounded research experiment evaluating Eidetic exponential
# confidence decay and asymmetric trauma-guard inversion on 180-day longitudinal household rules.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_019_feedback_decay_trauma.sh"
e2e_init "open_019_feedback_decay_trauma" "fss-x4a.4.19" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_019_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_longitudinal_open_019_suite" \
    python3 -m unittest -v tests/test_open_019_feedback_decay_trauma.py
e2e_expect_exit "unit_and_longitudinal_open_019_suite_exit" 0

e2e_step "live_open_019_experiment_and_bundle_publish" \
    python3 scripts/open_019_feedback_decay_trauma_experiment.py run \
        --authority "e2e-open-019" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_019_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_019_feedback_decay_trauma_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_silent_mutation_latest_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_019_feedback_decay_trauma_experiment.py run --authority "e2e-neg" --inject-silent-policy-mutation --surface cli >/dev/null && exit 1 || true
python3 scripts/open_019_feedback_decay_trauma_experiment.py run --authority "e2e-neg" --generation "fss-open-019:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_019_feedback_decay_trauma_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_019_negative_controls=ok"
'
e2e_expect_exit "negative_controls_silent_mutation_latest_and_unauthorized_exit" 0

e2e_summary
