#!/usr/bin/env bash
# SLO-AGENT-FOLLOW-001 (fss-x4a.30.74): p95 material committed delta available to a subscribed
# local agent <= 250 ms (excludes source capture latency; terminal/coverage/contradiction/
# effect-uncertainty deltas never coalesced away), verified by standalone GATE-115.
#
# No-Claim: proves deterministic pure-Rust fss-reference follow_session, follow_deployment,
# follow_deployment_wait, classify_reference_meaningful_delta(_in_lineage), exact nonparametric
# binomial 95% UCB on p95 (n=60), zero protected-delta coalescing, and standalone GATE-115
# verification under local reference profiles; does not certify physical sensor capture latency
# or remote WAN network delivery.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_follow_001_qualification.sh"
e2e_init "slo_agent_follow_001_qualification" "fss-x4a.30.74" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_follow_001_registry_provenance_matches_normative_files,slo_agent_follow_001_reference_campaign_is_bit_identical_and_qualifies_gate_115,gate_115_follow_rejects_all_22_latency_coalescing_capture_tamper_expiry_and_overclaim_classes,slo_agent_follow_001_never_drops_nominal_failures_from_denominator_or_percentiles"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-reference" "slo_agent_follow_001_qualification_contract"
e2e_summary
