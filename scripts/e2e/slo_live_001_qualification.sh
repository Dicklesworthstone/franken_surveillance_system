#!/usr/bin/env bash
# SLO-LIVE-001 (fss-x4a.30.58): p95 glass-to-glass live-proxy latency <= 750 ms on LAN
# under qualified camera/codec/profile (excluding vendor-cloud relay unless separately measured),
# verified by GATE-020.
#
# No-Claim: certifies deterministic pure-Rust JPEG proxy encoding (FSS-055), root-last live
# preview fan-out (FSS-057), nonparametric p95 + binomial 95% UCB + Wilson 95% LCB statistics,
# all 11 fault-conditioned regimes, and GATE-020 tamper/breach/overclaim rejection over local
# loopback/reference workloads; does not claim physical LAN hardware capture or vendor-cloud relay.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_live_001_qualification.sh"
e2e_init "slo_live_001_qualification" "fss-x4a.30.58" "$@"
export FSS_EXPECTED_ROSTER="slo_live_001_registry_provenance_matches_normative_files,slo_live_001_reference_campaign_is_bit_identical_and_passes_gate_020,gate_020_rejects_all_14_breach_tamper_expiry_drift_relay_and_overclaim_classes,slo_live_001_never_drops_nominal_failures_and_excludes_vendor_cloud_relay"
e2e_step "slo_registry_validate" -- python3 scripts/slo_validate.py --quiet
e2e_cargo_test "fss-reference" "slo_live_001_qualification_contract"
e2e_summary
