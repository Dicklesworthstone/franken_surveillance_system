#!/usr/bin/env bash
# REG-DEPENDENCIES-001 (fss-x4a.30.88): Reconcile dependency constitution classes registry row by row E2E.
# Verifies:
#   1. Unit & adversarial suite (tests/test_reg_dependencies_001_reconciliation.py)
#   2. Live repository REG-DEPENDENCIES-001 aggregate reconciliation + root-last bundle publish
#   3. Standalone offline verify-bundle
#   4. Independent 6-scenario scripts/dependency_registry_e2e.py conformance run (S0..S5)
#   5. Negative controls (unauthorized & stale-generation refusal)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/reg_dependencies_001_reconciliation.sh"
e2e_init "reg_dependencies_001_reconciliation" "fss-x4a.30.88" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/reg_dependencies_001_bundle"
DEP_E2E_OUT="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/dependency_registry_e2e_out"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR" "$DEP_E2E_OUT"
fi

e2e_step "unit_and_adversarial_reg_dependencies_001_suite" \
    python3 -m unittest -v tests/test_reg_dependencies_001_reconciliation.py
e2e_expect_exit "unit_and_adversarial_reg_dependencies_001_suite_exit" 0

e2e_step "live_reg_dependencies_001_reconciliation_and_bundle_publish" \
    python3 scripts/reg_dependencies_001_reconciliation_verifier.py verify \
        --authority "e2e-qual-reg-dependencies-001" \
        --generation 2 \
        --expected-generation 2 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_reg_dependencies_001_reconciliation_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/reg_dependencies_001_reconciliation_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "independent_dependency_registry_e2e_six_scenarios" \
    python3 scripts/dependency_registry_e2e.py --out "$DEP_E2E_OUT"
e2e_expect_exit "independent_dependency_registry_e2e_six_scenarios_exit" 0

e2e_step "negative_controls_unauthorized_and_stale_generation" \
    bash -c '
set -euo pipefail
python3 scripts/reg_dependencies_001_reconciliation_verifier.py verify --authority "" --skip-registry-checker >/dev/null && exit 1 || true
python3 scripts/reg_dependencies_001_reconciliation_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 2 --skip-registry-checker >/dev/null && exit 1 || true
echo "reg_dependencies_001_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unauthorized_and_stale_generation_exit" 0

e2e_summary
