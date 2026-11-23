#!/usr/bin/env bash
# REG-REPOSITORY-MANIFEST-001 (`fss-x4a.30.100`) clean-snapshot E2E qualification script.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/reg_repository_manifest_001.sh"
e2e_init "reg_repository_manifest_001" "fss-x4a.30.100" "$@"

e2e_step "reg_manifest_unit_fault_and_redaction_suite" -- python3 -m unittest -v tests/test_reg_repository_manifest_001.py
e2e_expect_exit "reg_manifest_unit_fault_and_redaction_suite" 0

LIVE_BUNDLE="$(e2e_tmpdir)"
e2e_step "reg_manifest_live_repo_validate" -- python3 scripts/repository_manifest_validator.py validate --integrity-mode presence-with-drift-report --corpus-source git --bundle-dir "${LIVE_BUNDLE}" --format text
e2e_expect_exit "reg_manifest_live_repo_validate" 0

e2e_step "reg_manifest_live_bundle_offline_verify" -- python3 scripts/repository_manifest_validator.py verify-bundle --bundle-dir "${LIVE_BUNDLE}" --format text
e2e_expect_exit "reg_manifest_live_bundle_offline_verify" 0

FAULT_BUNDLE="$(e2e_tmpdir)"
e2e_step "reg_manifest_missing_manifest_fail_closed" -- python3 scripts/repository_manifest_validator.py validate --manifest architecture/nonexistent_manifest.json --integrity-mode strict --corpus-source git --bundle-dir "${FAULT_BUNDLE}" --format text
e2e_expect_exit "reg_manifest_missing_manifest_fail_closed" 1

e2e_step "reg_manifest_fault_bundle_offline_verify" -- python3 scripts/repository_manifest_validator.py verify-bundle --bundle-dir "${FAULT_BUNDLE}" --format text
e2e_expect_exit "reg_manifest_fault_bundle_offline_verify" 0

e2e_summary
