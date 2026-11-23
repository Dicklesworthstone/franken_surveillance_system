#!/usr/bin/env bash
# DEP-CLASS-F0 (fss-x4a.30.88.16): Realize dependency class DEP-CLASS-F0 (rust-language-and-stdlib) E2E.
# Verifies:
#   1. Unit, adversarial-fixture, unstable-feature bijection, toolchain-pin & bundle tests
#   2. Live repository DEP-CLASS-F0 verification with real rustc -Vv, cargo -Vv, locked-offline
#      cargo metadata across all 22 workspace crates + root-last proof bundle publish
#   3. Standalone offline verify-bundle
#   4. Independent dependency_registry_checker.py cross-check
#   5. Negative controls (unauthorized & stale-generation refusal)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/dep_class_f0_rust_language_stdlib.sh"
e2e_init "dep_class_f0_rust_language_stdlib" "fss-x4a.30.88.16" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/dep_class_f0_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_adversarial_dep_class_f0_suite" \
    python3 -m unittest -v tests/test_dep_class_f0.py
e2e_expect_exit "unit_and_adversarial_dep_class_f0_suite_exit" 0

e2e_step "live_dep_class_f0_verification_and_bundle_publish" \
    python3 scripts/dep_class_f0_rust_language_stdlib_verifier.py verify \
        --authority "e2e-qual-dep-class-f0" \
        --generation 7 \
        --expected-generation 7 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_dep_class_f0_verification_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/dep_class_f0_rust_language_stdlib_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "independent_dependency_registry_cross_check" \
    python3 scripts/dependency_registry_checker.py
e2e_expect_exit "independent_dependency_registry_cross_check_exit" 0

e2e_step "negative_controls_unauthorized_and_stale_generation" \
    bash -c '
set -euo pipefail
python3 scripts/dep_class_f0_rust_language_stdlib_verifier.py verify --authority "" --skip-cargo-metadata >/dev/null && exit 1 || true
python3 scripts/dep_class_f0_rust_language_stdlib_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 7 --skip-cargo-metadata >/dev/null && exit 1 || true
echo "dep_class_f0_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unauthorized_and_stale_generation_exit" 0

e2e_summary
