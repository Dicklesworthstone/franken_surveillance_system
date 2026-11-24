#!/usr/bin/env bash
# FSS-210 (`fss-x4a.24.10`, mandatory for QL-AGENT-001 / GATE-115):
# Semantic handles and H0-H4 bounded progressive hydration end-to-end proof.
#
# Exercises:
#   1. Full 6-case `fss-reference` `fss_210_semantic_hydration_contract` suite covering:
#      - H0 -> H1 -> H2 -> H3 (live PublishedSourceReader) -> H4 (quarantined laboratory expansion)
#        single-use continuation cursor ladder and replay/cross-session/expiry/tamper refusals
#      - INV-086 non-rebinding, monotonic availability lifecycle (Deleted/Expired), resurrection refusal
#      - Capability, privacy, budget downgrade (explicit-downgrade invalidator), and H4 quarantine gates
#      - Live root-scoped H3 source custody, SourceMismatch cursor survival, NotReachable, cache-bypass refusal
#      - Real on-disk ReferenceDeployment H0/H1/H2 epistemic preservation, redaction, and secret-absence proof
#      - Deterministic replay digest equality
#   2. Frozen fss/1 agent hydration profile & schema pin verification (`agent_hydration_profile_checker.py`).
#   3. QL-AGENT-001 qualification lane contract verification (`tests/test_ql_agent_001_lane.py`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_210_semantic_hydration.sh"
e2e_init "fss_210_semantic_hydration" "fss-x4a.24.10" "$@"

export FSS_EXPECTED_ROSTER="fss210_progressive_h0_h1_h2_h3_h4_cursor_ladder,fss210_inv_086_non_rebinding_and_monotonic_availability_lifecycle,fss210_capability_privacy_budget_downgrade_and_h4_quarantine,fss210_live_source_custody_binding_and_mismatch_cursor_survival,fss210_deployment_h0_h1_h2_epistemic_preservation_and_redaction,fss210_deterministic_replay_produces_identical_digests"

e2e_cargo_test "fss-reference" "fss_210_semantic_hydration_contract"

e2e_step "fss210_agent_hydration_profile_checker" -- \
  python3 scripts/agent_hydration_profile_checker.py
e2e_expect_exit "fss210_agent_hydration_profile_checker" 0

e2e_step "fss210_ql_agent_001_lane_tests" -- \
  python3 -m unittest -v tests/test_ql_agent_001_lane.py
e2e_expect_exit "fss210_ql_agent_001_lane_tests" 0

e2e_summary
