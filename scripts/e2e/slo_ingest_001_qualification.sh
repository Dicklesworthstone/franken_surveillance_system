#!/usr/bin/env bash
# SLO-INGEST-001 (fss-x4a.30.57): No acknowledged source segment lost after canonical publish
# under qualified local storage profile and declared crash model, verified by GATE-040.
#
# No-Claim: proves pure-Rust DurableReferenceLedger canonical append, fsync-barrier
# reconciliation, restart replay, repair quarantine, corruption detection, and GATE-040
# verification under POSIX local storage + software crash-phase injection; does not test
# physical NVMe power-loss capacitors or remote archive durability.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_ingest_001_qualification.sh"
e2e_init "slo_ingest_001_qualification" "fss-x4a.30.57" "$@"
export FSS_EXPECTED_ROSTER="slo_ingest_001_registry_provenance_matches_normative_files,slo_ingest_001_reference_campaign_is_bit_identical_and_passes_gate_040,gate_040_rejects_all_13_loss_tamper_expiry_drift_and_overclaim_classes,slo_ingest_001_never_drops_nominal_failures_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_ingest_001_qualification_contract"
e2e_summary
