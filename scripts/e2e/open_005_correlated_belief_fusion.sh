#!/usr/bin/env bash
# OPEN-005 (fss-x4a.4.5): Bounded research experiment comparing dependency-aware evidence-graph
# fusion against naive Bayesian/logit and global temperature-scaled fusion under shared failure domains.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_005_correlated_belief_fusion.sh"
e2e_init "open_005_correlated_belief_fusion" "fss-x4a.4.5" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_005_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_calibration_open_005_suite" \
    python3 -m unittest -v tests/test_open_005_correlated_belief_fusion.py
e2e_expect_exit "unit_and_calibration_open_005_suite_exit" 0

e2e_step "live_open_005_experiment_and_bundle_publish" \
    python3 scripts/open_005_correlated_belief_fusion_experiment.py run \
        --authority "e2e-open-005" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_005_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_005_correlated_belief_fusion_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_single_domain_latest_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_005_correlated_belief_fusion_experiment.py run --authority "e2e-neg" --inject-single-domain-corroboration --surface cli >/dev/null && exit 1 || true
python3 scripts/open_005_correlated_belief_fusion_experiment.py run --authority "e2e-neg" --generation "fss-open-005:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_005_correlated_belief_fusion_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_005_negative_controls=ok"
'
e2e_expect_exit "negative_controls_single_domain_latest_and_unauthorized_exit" 0

e2e_summary
