#!/usr/bin/env bash
# RISK-009 (fss-x4a.3.9): Pure-Rust codec and model scope delays capabilities — risk-control E2E.
# Verifies:
#   1. Unit, adversarial trigger/fallback/overclaim/recovery & bundle suite
#   2. Live repository RISK-009 verification + narrow GATE-120 exclusion generation + root-last bundle publish
#   3. Standalone offline verify-bundle
#   4. Independent foreign-runtime and lab-oracle absence harnesses
#   5. Negative controls (excluded claim overreach, unauthorized & stale-generation refusal)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/risk_009_pure_rust_scope.sh"
e2e_init "risk_009_pure_rust_scope" "fss-x4a.3.9" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/risk_009_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_adversarial_risk_009_suite" \
    python3 -m unittest -v tests/test_risk_009_pure_rust_scope.py
e2e_expect_exit "unit_and_adversarial_risk_009_suite_exit" 0

e2e_step "live_risk_009_verification_and_bundle_publish" \
    python3 scripts/risk_009_pure_rust_scope_verifier.py verify \
        --authority "e2e-qual-risk-009" \
        --generation 9 \
        --expected-generation 9 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_risk_009_verification_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/risk_009_pure_rust_scope_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "independent_foreign_runtime_and_lab_oracle_absence" \
    bash -c 'python3 scripts/lab_oracle_absence.py && python3 scripts/foreign_model_runtime_absence.py'
e2e_expect_exit "independent_foreign_runtime_and_lab_oracle_absence_exit" 0

e2e_step "negative_controls_overclaim_unauthorized_and_stale" \
    bash -c '
set -euo pipefail
python3 scripts/risk_009_pure_rust_scope_verifier.py verify --authority "e2e-neg" --claim production_threat_detection_yolox_nano >/dev/null && exit 1 || true
python3 scripts/risk_009_pure_rust_scope_verifier.py verify --authority "" >/dev/null && exit 1 || true
python3 scripts/risk_009_pure_rust_scope_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 9 >/dev/null && exit 1 || true
echo "risk_009_negative_controls=ok"
'
e2e_expect_exit "negative_controls_overclaim_unauthorized_and_stale_exit" 0

e2e_summary
