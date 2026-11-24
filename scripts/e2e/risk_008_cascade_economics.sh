#!/usr/bin/env bash
# RISK-008 (fss-x4a.3.8): Full-resolution continuous inference is economically impossible —
# progressive-cascade economics, hardware-profile, admitted-fraction, and witnessed load-shedding E2E.
#
# Verifies:
#   1. Unit, adversarial trigger, storm-shedding, overclaim, tamper, and redaction suite
#   2. Live repository RISK-008 verification + narrow GATE-120 exclusion generation + root-last bundle publish
#   3. Standalone offline verify-bundle + manifest verdict check
#   4. Negative controls (excluded overclaim, continuous full-res simulation, storm breach, unauthorized,
#      stale generation, and clean cancellation)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/risk_008_cascade_economics.sh"
e2e_init "risk_008_cascade_economics" "fss-x4a.3.8" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/risk_008_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_adversarial_risk_008_suite" \
    python3 -m unittest -v tests/test_risk_008_cascade_economics.py
e2e_expect_exit "unit_and_adversarial_risk_008_suite_exit" 0

e2e_step "live_risk_008_verification_and_bundle_publish" \
    python3 scripts/risk_008_cascade_economics_verifier.py verify \
        --authority "e2e-qual-risk-008" \
        --generation 8 \
        --expected-generation 8 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_risk_008_verification_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/risk_008_cascade_economics_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_overclaim_fullres_storm_unauthorized_stale_cancel" \
    bash -c '
set -euo pipefail
python3 scripts/risk_008_cascade_economics_verifier.py verify --authority "e2e-neg" --claim full_resolution_continuous_inference_qualified --surface cli >/dev/null && exit 1 || true
python3 scripts/risk_008_cascade_economics_verifier.py verify --authority "e2e-neg" --simulate-continuous-fullres --surface cli >/dev/null && exit 1 || true
python3 scripts/risk_008_cascade_economics_verifier.py verify --authority "e2e-neg" --storm-multiplier 6.0 --surface cli >/dev/null && exit 1 || true
python3 scripts/risk_008_cascade_economics_verifier.py verify --authority "" --surface cli >/dev/null && exit 1 || true
python3 scripts/risk_008_cascade_economics_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 8 --surface cli >/dev/null && exit 1 || true
python3 scripts/risk_008_cascade_economics_verifier.py verify --authority "e2e-neg" --cancel-after-phase 1 --surface cli >/dev/null && exit 1 || true
echo "risk_008_negative_controls=ok"
'
e2e_expect_exit "negative_controls_overclaim_fullres_storm_unauthorized_stale_cancel_exit" 0

e2e_summary
