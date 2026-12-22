#!/usr/bin/env bash
# SLO-AGENT-RESUME-001 (fss-x4a.30.81): p95 local resume/rebase emits stale/invalidated state
# and first valid affordances within 750 ms over warm mission ledger and bounded workspace size,
# verified by GATE-115 / QL-AGENT-001.
#
# No-Claim: certifies deterministic pure-Rust local resume/rebase driving real classify_session_resume,
# admit_handoff, HandoffCapsule, KnowledgeCell StaleBasis::OlderAnchor, WorldEnvelope,
# ActionAffordance, SituationCapsule, and orient_projection across 60 nominal warm bounded trials
# (<= 128 items), exact nearest-rank p95 + nonparametric binomial 95% UCB <= 750 ms, 100% stale
# item classification, 100% world-validated first affordances, 11-axis COST-HANDOFF-001 vectors,
# all 10 fault/drift/tamper/affordance-escalation/cold-unbounded-segregation regimes, and GATE-115
# 16-class fail-closed rejection; does not certify cold disk recovery, unbounded workspaces, or
# global achieved status without full QL-AGENT-001 / QL-RELEASE-001 closure.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_resume_001_qualification.sh"
e2e_init "slo_agent_resume_001_qualification" "fss-x4a.30.81" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_resume_001_registry_provenance_matches_normative_files,slo_agent_resume_001_reference_campaign_is_bit_identical_and_satisfies_gate_115,gate_115_rejects_all_16_resume_latency_staleness_affordance_tamper_and_overclaim_classes,slo_agent_resume_001_never_drops_nominal_timeouts_and_segregates_cold_unbounded_runs"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_agent_resume_001_qualification_contract"
e2e_summary
