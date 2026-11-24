#!/usr/bin/env bash
# Canonical TEST-E2E-HARNESS-001 runner for OPEN-016 (fss-x4a.4.16).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/e2e/lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_016_minimal_onboarding_masks_anchors.sh"
e2e_init "open_016_minimal_onboarding_masks_anchors" "fss-x4a.4.16" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_016_bundle"

e2e_step "unit_and_onboarding_open_016_suite" \
  python3 -m unittest -v tests/test_open_016_minimal_onboarding_masks_anchors.py
e2e_expect_exit "unit_and_onboarding_open_016_suite_exit" 0

e2e_step "live_open_016_experiment_and_bundle_publish" \
  python3 scripts/open_016_minimal_onboarding_masks_anchors_experiment.py run \
    --authority "e2e-open-016" \
    --bundle-dir "$BUNDLE_DIR" \
    --surface cli
e2e_expect_exit "live_open_016_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
  python3 scripts/open_016_minimal_onboarding_masks_anchors_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_unconfirmed_mask_latest_and_unauthorized" bash -c '
set -euo pipefail
python3 scripts/open_016_minimal_onboarding_masks_anchors_experiment.py run --authority "e2e-neg" --inject-unconfirmed-mask-activation --surface cli >/dev/null && exit 1 || true
python3 scripts/open_016_minimal_onboarding_masks_anchors_experiment.py run --authority "e2e-neg" --generation "fss-open-016:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_016_minimal_onboarding_masks_anchors_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_016_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unconfirmed_mask_latest_and_unauthorized_exit" 0

e2e_summary
