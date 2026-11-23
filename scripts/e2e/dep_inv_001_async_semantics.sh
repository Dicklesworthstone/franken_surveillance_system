#!/usr/bin/env bash
# DEP-INV-001 (fss-x4a.30.88.6): One asynchronous semantics (Asupersync-only) E2E.
# Verifies:
#   1. 5-suite unit & adversarial fixture closure campaign (tests/test_dep_inv_001_async_semantics.py)
#   2. Live repository DEP-INV-001 verification with real locked-offline cargo metadata --all-features
#      + root-last 6-file proof-bundle publication
#   3. Standalone offline verify-bundle + manifest verdict=='pass' check
#   4. Independent registry & architecture consistency cross-checks (dependency_registry_checker.py + architecture_registry_consistency.py)
#   5. Negative controls (unauthorized & stale-generation refusal)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/dep_inv_001_async_semantics.sh"
e2e_init "dep_inv_001_async_semantics" "fss-x4a.30.88.6" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR}/dep_inv_001_bundle"
mkdir -p "$BUNDLE_DIR"

e2e_step "unit_and_adversarial_async_closure_campaign" \
    python3 -m unittest -v tests/test_dep_inv_001_async_semantics.py
e2e_expect_exit "unit_and_adversarial_async_closure_campaign" 0

e2e_step "live_dep_inv_001_verification_and_bundle_publish" \
    python3 scripts/dep_inv_001_async_semantics_verifier.py verify \
        --authority "e2e-qual-dep-inv-001" \
        --generation 1 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_dep_inv_001_verification_and_bundle_publish" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/dep_inv_001_async_semantics_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "independent_registry_and_architecture_cross_checks" \
    bash -c 'python3 scripts/dependency_registry_checker.py && python3 scripts/architecture_registry_consistency.py'
e2e_expect_exit "independent_registry_and_architecture_cross_checks" 0

e2e_step "negative_controls_unauthorized_and_stale_generation" \
    bash -c '
set -euo pipefail
python3 scripts/dep_inv_001_async_semantics_verifier.py verify --authority "" >/dev/null && exit 1 || true
python3 scripts/dep_inv_001_async_semantics_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 2 >/dev/null && exit 1 || true
echo "dep_inv_001_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unauthorized_and_stale_generation" 0

e2e_summary
