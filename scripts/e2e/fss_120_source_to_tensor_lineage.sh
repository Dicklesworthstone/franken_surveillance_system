#!/usr/bin/env bash
# FSS-120 (fss-x4a.12.19): Source-to-tensor span and transform lineage e2e.
# Runs the fss-tensor source_to_tensor_lineage_contract suite (full hash-chained scalar transform
# execution + deterministic replay verification + inverse coordinate back-projection with privacy
# redaction transparency, metamorphic composed-crop equivalence, adversarial forgery gauntlet,
# atomic FSS-058 BufferAccountingLedger binding/rollback, work-budget ceilings, and stale/auth/
# cancel/indeterminate/quarantine fail-closed behavior) via the standard JSON-lines harness.
#
# No-Claim: verifies deterministic pure-Rust scalar source-to-tensor span/transform lineage in
# fss-tensor; does not certify SIMD/GPU transform kernels (FSS-123) or GATE-040 authority.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_120_source_to_tensor_lineage.sh"
e2e_init "fss_120_source_to_tensor_lineage" "fss-x4a.12.19" "$@"
export FSS_EXPECTED_ROSTER="full_chain_replay_and_backprojection,metamorphic_composed_crops_equivalence,adversarial_forgery_gauntlet,fss_058_accounted_lineage_binding,work_budget_and_invalid_transforms,stale_auth_cancel_indeterminate_quarantine"
e2e_cargo_test "fss-tensor" "source_to_tensor_lineage_contract"
e2e_summary
