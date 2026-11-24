#!/usr/bin/env bash
# VIT-012 (`fss-vit-je36t.12`):
# QSR observation vocabulary (`registries/QSR_OBSERVATIONS.md`, `fss.qsr_observation_report.v1`,
# `fss.qsr_lane_traversal_report.v1`, `fss.agent_qsr_query.v1`) end-to-end proof across
# `fss-event qsr`, `fss query --target=qsr`, `fss-mcp` (`query target=qsr`), and `SiteZone`
# exact-integer dwell reduction.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_012_qsr_observations.sh"
e2e_init "vit_012_qsr_observations" "fss-vit-je36t.12" "$@"

export FSS_EXPECTED_ROSTER="vit012_qsr_event_cli_and_canonical_query_mcp_parity,vit012_whole_lane_traversal_order_sensitivity_and_epistemic_uncertainty,vit012_grant_budget_malformed_and_corrupt_source_refusals,vit012_zone_dwell_exact_integer_geometry_and_gap_splitting"

e2e_cargo_test "fss-cli" "vit_012_qsr_e2e_contract"

e2e_step "vit012_schema_validate" -- \
  python3 scripts/schema_validate.py
e2e_expect_exit "vit012_schema_validate" 0

e2e_summary
