#!/usr/bin/env bash
# SLO-COST-002 (fss-x4a.30.67): archive cost/object operation stays within provider manifest budget
# over dated price manifests and retention workloads, verified by GATE-040 / QL-ARCHIVE-001.
#
# No-Claim: certifies deterministic pure-Rust dated provider-pricing manifest lookup, exact integer
# pico-currency monthly & per-operation billing across Cloudflare R2, Backblaze B2, and S3 Standard
# reference manifests, nonparametric p95 + binomial 95% UCB + Wilson 95% LCB statistics, all 10
# fault/clock-skew/provenance/overflow/latest-alias regimes, and GATE-040 tamper/breach/overclaim
# rejection; does not claim live cloud-provider invoice reconciliation or global achieved status.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_cost_002_qualification.sh"
e2e_init "slo_cost_002_qualification" "fss-x4a.30.67" "$@"
export FSS_EXPECTED_ROSTER="slo_cost_002_registry_provenance_matches_normative_files,slo_cost_002_reference_campaign_is_bit_identical_and_satisfies_gate_040,gate_040_rejects_all_15_breach_tamper_expiry_drift_and_overclaim_classes,slo_cost_002_never_drops_nominal_breaches_or_failures_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_cost_002_qualification_contract"
e2e_summary
