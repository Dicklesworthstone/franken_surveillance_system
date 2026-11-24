#!/usr/bin/env bash
# SLO-ALERT-001 (fss-x4a.30.60): p95 alert dispatch <= 3 s after policy corroboration
# under healthy configured channel with delivery reported separately, verified by GATE-060.
#
# No-Claim: certifies deterministic pure-Rust alert preparation, authority revalidation,
# durable commitment, provider dispatch acceptance, separate external observation/verification,
# nonparametric p95 + binomial 95% UCB + Wilson 95% LCB statistics, all 12 fault-conditioned
# regimes, COST-ALERT-001 accounting, and GATE-060 breach/tamper/conflation/overclaim rejection
# over local reference provider channels; does not claim live internet SMS/push/email/webhook
# carrier delivery networks.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_alert_001_qualification.sh"
e2e_init "slo_alert_001_qualification" "fss-x4a.30.60" "$@"
export FSS_EXPECTED_ROSTER="slo_alert_001_registry_provenance_matches_normative_files,slo_alert_001_reference_campaign_is_bit_identical_and_passes_gate_060,gate_060_rejects_all_15_breach_tamper_expiry_drift_conflation_and_overclaim_classes,slo_alert_001_never_drops_nominal_failures_and_reports_delivery_separately"
e2e_step "slo_registry_validate" -- python3 scripts/slo_validate.py --quiet
e2e_cargo_test "fss-reference" "slo_alert_001_qualification_contract"
e2e_summary
