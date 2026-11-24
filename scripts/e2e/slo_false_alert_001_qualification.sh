#!/usr/bin/env bash
# SLO-FALSE-ALERT-001 (fss-x4a.30.70): release-specific upper bound on false alerts/property-day
# under defined benign exposure distribution; value set at GATE-080.
#
# No-Claim: proves deterministic pure-Rust FSS-080 PerceptionEvalHarness false-alert measurement,
# exact Garwood/Poisson 95% UCB per property-day across 60.0 property-days of wildlife, spider-web
# IR lens, foliage/wind, and adversarial display/print replay exposure, coupled with a
# non-degeneracy threat-recall floor and standalone GATE-080 verifier. Does not certify unmeasured
# customer properties or live field cameras; registries/SLOS.md retains SLO-FALSE-ALERT-001 as target.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_false_alert_001_qualification.sh"
e2e_init "slo_false_alert_001_qualification" "fss-x4a.30.70" "$@"
export FSS_EXPECTED_ROSTER="slo_false_alert_001_registry_provenance_matches_normative_files,slo_false_alert_001_garwood_poisson_ucb_math_is_monotone_and_exact,slo_false_alert_001_reference_campaign_is_bit_identical_and_passes_gate_080,gate_080_rejects_all_18_false_alert_tamper_spike_degeneracy_and_overclaim_classes,slo_false_alert_001_never_drops_false_alert_bursts_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-model-ir" "slo_false_alert_001_qualification_contract"
e2e_summary
