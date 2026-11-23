#!/usr/bin/env bash
# DOC-040 (`fss-x4a.5.40`) Source Census & Research Ledger E2E qualification script.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_040_source_census_auditor.sh"
e2e_init "doc_040_source_census_auditor" "fss-x4a.5.40" "$@"

e2e_step "doc040_unit_fault_redaction_and_alias_suite" -- python3 -m unittest -v tests/test_doc_040_source_census_auditor.py
e2e_expect_exit "doc040_unit_fault_redaction_and_alias_suite" 0

BUNDLE_CENSUS="$(e2e_tmpdir)"
e2e_step "doc040_source_census_alias_run" -- python3 scripts/source_census_auditor.py source-census --bundle-dir "${BUNDLE_CENSUS}" --surface cli
e2e_expect_exit "doc040_source_census_alias_run" 0

BUNDLE_LEDGER="$(e2e_tmpdir)"
e2e_step "doc040_research_ledger_alias_run" -- python3 scripts/source_census_auditor.py research-ledger --bundle-dir "${BUNDLE_LEDGER}" --surface human
e2e_expect_exit "doc040_research_ledger_alias_run" 0

e2e_step "doc040_offline_verify_census_bundle" -- python3 scripts/source_census_auditor.py verify-bundle --bundle-dir "${BUNDLE_CENSUS}" --surface cli
e2e_expect_exit "doc040_offline_verify_census_bundle" 0

e2e_step "doc040_offline_verify_ledger_bundle" -- python3 scripts/source_census_auditor.py verify-bundle --bundle-dir "${BUNDLE_LEDGER}" --surface cli
e2e_expect_exit "doc040_offline_verify_ledger_bundle" 0

FAULT_BUNDLE="$(e2e_tmpdir)"
e2e_step "doc040_missing_registry_fail_closed" -- python3 scripts/source_census_auditor.py source-census --registry docs/nonexistent_census.json --bundle-dir "${FAULT_BUNDLE}" --surface cli
e2e_expect_exit "doc040_missing_registry_fail_closed" 1

e2e_step "doc040_offline_verify_fault_bundle" -- python3 scripts/source_census_auditor.py verify-bundle --bundle-dir "${FAULT_BUNDLE}" --surface cli
e2e_expect_exit "doc040_offline_verify_fault_bundle" 0

e2e_summary
