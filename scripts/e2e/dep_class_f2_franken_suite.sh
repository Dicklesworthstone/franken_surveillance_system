#!/usr/bin/env bash
# DEP-CLASS-F2 (fss-x4a.30.88.18): Realize dependency class DEP-CLASS-F2 (franken-suite) E2E.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/dep_class_f2_franken_suite.sh"
e2e_init "dep_class_f2_franken_suite" "fss-x4a.30.88.18" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR}/dep_class_f2_bundle"
mkdir -p "$BUNDLE_DIR"

e2e_step "unit_and_adversarial_tests" -- python3 -m unittest -v tests/test_dep_class_f2_franken_suite.py
e2e_expect_exit "unit_and_adversarial_tests" 0

e2e_step "live_dep_class_f2_verify_and_publish" -- python3 scripts/dep_class_f2_verifier.py verify --authority "e2e-qual-dep-class-f2" --generation 2 --expected-generation 2 --bundle-dir "$BUNDLE_DIR" --surface cli
e2e_expect_exit "live_dep_class_f2_verify_and_publish" 0

e2e_step "offline_verify_bundle" -- python3 scripts/dep_class_f2_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_unauthorized_and_stale_generation" -- bash -c '
set -euo pipefail
python3 scripts/dep_class_f2_verifier.py verify --authority "" >/dev/null && exit 1 || true
python3 scripts/dep_class_f2_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 2 >/dev/null && exit 1 || true
echo "dep_class_f2_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unauthorized_and_stale_generation" 0

e2e_summary
