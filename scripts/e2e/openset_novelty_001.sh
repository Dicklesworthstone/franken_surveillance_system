#!/usr/bin/env bash
# OPENSET-NOVELTY-001 (fss-x4a.15.7): Open-set novelty escalation without threat laundering.
# Proves property/mode/environment/generation-pinned embedding novelty across all 6 distinct
# signal classes, hard-negative ("usually a raccoon") non-authority, drift & privacy-TTL
# invalidation, zero raw-embedding logging, FSS-121 pressure shedding, and crash/restart recovery.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/openset_novelty_001.sh"
e2e_init "openset_novelty_001" "fss-x4a.15.7" "$@"
export FSS_EXPECTED_ROSTER="openset_novelty_held_out_scenarios_preserve_all_six_distinctions_without_threat_laundering,openset_novelty_refuses_generation_mixing_invalidation_ttl_expiry_privacy_leak_and_faults,openset_novelty_checkpoint_recovery_cancel_quarantine_and_distance_properties"
e2e_cargo_test "fss-model-ir" "openset_novelty_001"
e2e_summary
