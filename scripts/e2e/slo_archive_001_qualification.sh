#!/usr/bin/env bash
# SLO-ARCHIVE-001 (fss-x4a.30.65): every published event root passes scheduled restore sample
# under declared sample cadence and backend availability, verified by GATE-040 / QL-ARCHIVE-001.
#
# No-Claim: certifies deterministic pure-Rust root-last publication, targeted custody closure
# auditing, byte-for-byte restore sampling across immediate/hourly/daily-deep cadences,
# zero-tolerance failure accounting, Wilson 95% LCB + binomial 95% UCB statistics, all 10
# fault/corruption/deletion/cut-point/availability regimes, and GATE-040 tamper/breach/overclaim
# rejection over local POSIX reference storage; does not certify remote cloud object-store WAN
# availability or global achieved status without full QL-ARCHIVE-001 / QL-RELEASE-001 closure.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_archive_001_qualification.sh"
e2e_init "slo_archive_001_qualification" "fss-x4a.30.65" "$@"
export FSS_EXPECTED_ROSTER="slo_archive_001_registry_provenance_matches_normative_files,slo_archive_001_reference_campaign_is_bit_identical_and_satisfies_gate_040,gate_040_rejects_all_15_restore_tamper_expiry_drift_and_overclaim_classes,slo_archive_001_never_drops_nominal_restore_failures_and_segregates_unavailable_backend"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-publication" "slo_archive_001_qualification_contract"
e2e_summary
