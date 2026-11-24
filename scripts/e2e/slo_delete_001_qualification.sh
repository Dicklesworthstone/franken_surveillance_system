#!/usr/bin/env bash
# SLO-DELETE-001 (fss-x4a.30.72): deletion closure reaches terminal proof or explicit blocker by
# policy deadline under exact backend/hold class, verified by GATE-120 / QL-PRIVACY-001.
#
# No-Claim: certifies deterministic pure-Rust FSS-037 graph-complete local POSIX deletion closure,
# approval-gated legal evidence holds, crash-resumable cut-point commit (STAGE_DELETION_RECORD_APPENDED),
# tombstone-first & unlink-verified completion proofs, nonparametric deadline compliance (p95 +
# binomial 95% UCB + Wilson 95% LCB), all 10 fault/hold/reopen/resume/unsupported-backend regimes,
# and GATE-120 tamper/deadline-breach/silent-bypass/overclaim rejection; does not claim
# cryptographic erasure (spool unencrypted), remote cloud replica erasure, or global achieved status.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_delete_001_qualification.sh"
e2e_init "slo_delete_001_qualification" "fss-x4a.30.72" "$@"
export FSS_EXPECTED_ROSTER="slo_delete_001_registry_provenance_matches_normative_files,slo_delete_001_reference_campaign_is_bit_identical_and_satisfies_gate_120,gate_120_rejects_all_15_deletion_deadline_bypass_tamper_and_overclaim_classes,slo_delete_001_never_drops_deadline_breaches_and_segregates_remote_backends"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-reference" "slo_delete_001_qualification_contract"
e2e_summary
