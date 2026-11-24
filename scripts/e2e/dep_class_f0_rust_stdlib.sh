#!/usr/bin/env bash
# DEP-CLASS-F0 (fss-x4a.30.88.16): Realize dependency class DEP-CLASS-F0 (rust-language-and-stdlib) E2E.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/dep_class_f0_rust_stdlib.sh"
e2e_init "dep_class_f0_rust_stdlib" "fss-x4a.30.88.16" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR}/dep_class_f0_bundle"
mkdir -p "$BUNDLE_DIR"

e2e_step "unit_and_adversarial_tests" -- python3 -m unittest -v tests/test_dep_class_f0_rust_stdlib.py
e2e_expect_exit "unit_and_adversarial_tests" 0

e2e_step "live_dep_class_f0_verify_and_publish" -- python3 scripts/dep_class_f0_verifier.py verify --authority "e2e-qual-dep-class-f0" --generation 1 --expected-generation 1 --bundle-dir "$BUNDLE_DIR" --surface cli
e2e_expect_exit "live_dep_class_f0_verify_and_publish" 0

e2e_step "offline_verify_bundle" -- python3 scripts/dep_class_f0_verifier.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_unauthorized_and_stale_generation" -- bash -c '
set -euo pipefail
python3 scripts/dep_class_f0_verifier.py verify --authority "" >/dev/null && exit 1 || true
python3 scripts/dep_class_f0_verifier.py verify --authority "e2e-neg" --generation 1 --expected-generation 2 >/dev/null && exit 1 || true
echo "dep_class_f0_negative_controls=ok"
'
e2e_expect_exit "negative_controls_unauthorized_and_stale_generation" 0

e2e_summary
