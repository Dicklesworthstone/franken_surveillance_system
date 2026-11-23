#!/usr/bin/env bash
# DEP-INV-008 (fss-x4a.30.88.13): Laboratory oracles cannot become hidden production paths E2E.
# Verifies:
#   1. 5-suite unit & adversarial closure campaign (tests/test_dep_inv_008_lab_oracle_quarantine.py)
#   2. Live repo DEP-INV-008 verification with real locked-offline cargo metadata --all-features
#      + root-last 6-file proof-bundle publication
#   3. Standalone offline verify-bundle + manifest verdict=='pass' check
#   4. Independent production-absence harnesses (lab_oracle_absence.py + foreign_model_runtime_absence.py)
#   5. Negative controls (unauthorized & stale-generation refusal)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/dep_inv_008_lab_oracle_quarantine.sh"
e2e_init "dep_inv_008_lab_oracle_quarantine" "fss-x4a.30.88.13" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR}/dep_inv_008_bundle"
mkdir -p "$BUNDLE_DIR"

e2e_step "unit_and_adversarial_lab_quarantine_campaign" \
    python3 -m unittest -v tests/test_dep_inv_008_lab_oracle_quarantine.py
e2e_expect_exit "unit_and_adversarial_lab_quarantine_campaign" 0

e2e_step "live_dep_inv_008_verification_and_bundle_publish" \
    python3 scripts/dep_inv_008_lab_oracle_quarantine_verifier.py verify \
        --authority "e2e-qual-dep-inv-008" \
        --generation 8 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_dep_inv_008_verification_and_bundle_publish" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/dep_inv_008_lab_oracle_quarantine_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "independent_production_absence_harnesses" \
    bash -c 'python3 scripts/lab_oracle_absence.py && python3 scripts/foreign_model_runtime_absence.py'
e2e_expect_exit "independent_production_absence_harnesses" 0

e2e_step "negative_controls_unauthorized_and_stale_generation" \
    bash -c '
set -euo pipefail
python3 scripts/dep_inv_008_lab_oracle_quarantine_verifier.py verify --authority "" >/dev/null && exit 1 || true
python3 scripts/dep_inv_008_lab_oracle_quarantine_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 2 >/dev/null && exit 1 || true
echo "dep_inv_008_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unauthorized_and_stale_generation" 0

e2e_summary
