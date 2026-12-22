#!/usr/bin/env bash
# DEP-INV-002 (fss-x4a.30.88.7): Enforce DEP-INV-002 — one shipping language.
# Verifies:
#   1. Unit, adversarial-fixture, authority/stale/cancel, and bundle-integrity test suite
#   2. Live repository DEP-INV-002 verification with real locked-offline `cargo metadata`
#      and root-last 6-file proof bundle publication
#   3. Standalone offline `verify-bundle` integrity & secret-leak check
#   4. Independent production foreign-runtime absence cross-check
#   5. Negative controls (unauthorized & stale-generation fail-closed refusals)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/dep_inv_002_one_shipping_language.sh"
e2e_init "dep_inv_002_one_shipping_language" "fss-x4a.30.88.7" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/dep_inv_002_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_adversarial_dep_inv_002_suite" \
    python3 -m unittest -v tests/test_dep_inv_002_one_shipping_language.py
e2e_expect_exit "unit_and_adversarial_dep_inv_002_suite" 0

e2e_step "live_dep_inv_002_verification_and_bundle_publish" \
    python3 scripts/dep_inv_002_one_shipping_language_verifier.py verify \
        --authority "e2e-qual-dep-inv-002" \
        --generation 2 \
        --expected-generation 2 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_dep_inv_002_verification_and_bundle_publish" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/dep_inv_002_one_shipping_language_verifier.py verify-bundle "$BUNDLE_DIR" --require-live
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "independent_foreign_runtime_absence_crosscheck" \
    python3 scripts/foreign_model_runtime_absence.py
e2e_expect_exit "independent_foreign_runtime_absence_crosscheck" 0

e2e_step "unauthorized" \
    python3 scripts/dep_inv_002_one_shipping_language_verifier.py verify --authority "" \
        --bundle-dir "${BUNDLE_DIR}_unauthorized" --surface cli
e2e_expect_exit "unauthorized" 1
e2e_expect_json_field "unauthorized_code" "${BUNDLE_DIR}_unauthorized/manifest.json" \
    ".errorCode" '"ERR-DEP-INV-002-UNAUTHORIZED-001"'

e2e_step "stale_generation" \
    python3 scripts/dep_inv_002_one_shipping_language_verifier.py verify --authority "e2e-neg" \
        --generation 1 --expected-generation 2 --bundle-dir "${BUNDLE_DIR}_stale" --surface cli
e2e_expect_exit "stale_generation" 1
e2e_expect_json_field "stale_generation_code" "${BUNDLE_DIR}_stale/manifest.json" \
    ".errorCode" '"ERR-DEP-INV-002-STALE-GENERATION-001"'

e2e_summary
