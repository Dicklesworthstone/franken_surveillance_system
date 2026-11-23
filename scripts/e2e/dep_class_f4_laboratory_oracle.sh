#!/usr/bin/env bash
# DEP-CLASS-F4 (fss-x4a.30.88.20): Realize dependency class DEP-CLASS-F4 (laboratory-oracle) E2E.
# Verifies:
#   1. 5-suite unit & adversarial fixture closure campaign (tests/test_dep_class_f4_laboratory_oracle.py)
#   2. Live repository DEP-CLASS-F4 verification with real locked-offline cargo metadata + root-last bundle publish
#   3. Standalone offline verify-bundle
#   4. Independent production-absence cross-checks (lab_oracle_absence.py & foreign_model_runtime_absence.py)
#   5. Negative controls (unauthorized & stale-generation refusal)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/dep_class_f4_laboratory_oracle.sh"
e2e_init "dep_class_f4_laboratory_oracle" "fss-x4a.30.88.20" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR}/dep_class_f4_bundle"
mkdir -p "$BUNDLE_DIR"

e2e_step "unit_and_adversarial_closure_campaign" \
    python3 -m unittest -v tests/test_dep_class_f4_laboratory_oracle.py
e2e_expect_exit "unit_and_adversarial_closure_campaign" 0

e2e_step "live_dep_class_f4_verification_and_bundle_publish" \
    python3 scripts/dep_class_f4_verifier.py verify \
        --authority "e2e-qual-dep-class-f4" \
        --generation 4 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_dep_class_f4_verification_and_bundle_publish" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/dep_class_f4_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "independent_production_absence_harnesses" \
    bash -c 'python3 scripts/lab_oracle_absence.py && python3 scripts/foreign_model_runtime_absence.py'
e2e_expect_exit "independent_production_absence_harnesses" 0

e2e_step "negative_controls_unauthorized_and_stale_generation" \
    bash -c '
set -euo pipefail
python3 scripts/dep_class_f4_verifier.py verify --authority "" >/dev/null && exit 1 || true
python3 scripts/dep_class_f4_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 2 >/dev/null && exit 1 || true
echo "dep_class_f4_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unauthorized_and_stale_generation" 0

e2e_summary
