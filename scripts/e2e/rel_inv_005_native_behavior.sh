#!/usr/bin/env bash
# REL-INV-005 native receipt and host/target conformance.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/rel_inv_005_native_behavior.sh"
e2e_init "rel_inv_005_native_behavior" "fss-x4a.29.16.5" "$@"

e2e_step "rel_inv_005_native_admission_and_receipt_drift" -- python3 -B -m unittest -v \
  tests.test_rel_inv_005_native_behavior \
  tests.test_release_artifacts.ReleaseArtifactTests.test_native_stage_accepts_long_commit_and_complete_layered_manifest \
  tests.test_release_artifacts.ReleaseArtifactTests.test_native_identity_required_before_verification_or_packaging
e2e_expect_exit "rel_inv_005_native_admission_and_receipt_drift" 0

e2e_step "rel_inv_005_cli_proof" -- python3 -B scripts/rel_inv_checker.py check-rel-inv-005
e2e_expect_exit "rel_inv_005_cli_proof" 0
e2e_summary
