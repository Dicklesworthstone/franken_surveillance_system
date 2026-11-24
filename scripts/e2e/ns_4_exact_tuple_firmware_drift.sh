#!/usr/bin/env bash
# North Star Scenario NS-4 (`fss-x4a.5.58.4`):
# Prove exact-tuple firmware drift fails closed or enters declared degraded mode.
#
# Exercises:
#   1. Deterministic Rust 20-field single-field property matrix, wildcards/aliases/unknown-field
#      refusal, complete 18-step before/after drift/quarantine/degraded/rollback/shadow/privacy/
#      crash-recovery/claim-impact proof matrix, byte-identical repeatability, and standalone
#      tamper/expiry/ContractBasis/credential-injection verifier (`ns_4_exact_tuple_drift_contract`).
#   2. Real compiled `fss` CLI binary E2E (`fss adapter-compat prove-ns4` + `verify-ns4` +
#      fail-closed unauthorized/expired/tampered checks via `ns_4_exact_tuple_drift_cli_e2e_contract`).
#   3. Live repository `scripts/public_claim_evaluator.py` claim-impact bridge proving before-drift
#      exact-tuple qualification, post-drift/wildcard refusal, declared-degraded exclusion honesty,
#      and expiry refusal (`scripts/ns_4_public_claim_bridge.py`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/ns_4_exact_tuple_firmware_drift.sh"
e2e_init "ns_4_exact_tuple_firmware_drift" "fss-x4a.5.58.4" "$@"

export FSS_EXPECTED_ROSTER="ns4_property_every_single_tuple_field_change_triggers_quarantine_and_digest_change,ns4_full_18_step_matrix_deterministic_repeatability_and_standalone_verify,ns4_standalone_verifier_rejects_tamper_expiry_basis_drift_and_cred_injection"
e2e_cargo_test "fss-reference" "ns_4_exact_tuple_drift_contract"

if [[ -n "${RCH_WORKER:-}" ]]; then
  rch workers probe "${RCH_WORKER}" >/dev/null 2>&1 || true
fi

export FSS_EXPECTED_ROSTER="ns4_cli_prove_and_verify_root_last_bundle_and_refuse_tamper_expiry_unauth"
e2e_cargo_test "fss-cli" "ns_4_exact_tuple_drift_cli_e2e_contract"

e2e_step "ns4_public_claim_evaluator_bridge" -- python3 scripts/ns_4_public_claim_bridge.py
e2e_expect_exit "ns4_public_claim_evaluator_bridge" 0

e2e_summary
