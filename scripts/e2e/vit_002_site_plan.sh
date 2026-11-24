#!/usr/bin/env bash
# VIT-002 (`fss-vit-je36t.2`):
# `fss site plan` end-to-end differential & refusal proof through the canonical
# `fss` and `fss-capture-rtsp` binaries.
#
# Exercises:
#   1. Differential byte-identical plan equivalence against `fss-capture-rtsp` across
#      AVC, HEVC (with unopened credential path), JPEG, protected ONVIF (`from-onvif`),
#      and protected UniFi (`from-unifi`).
#   2. Single site approval digest sensitivity to every input coordinate + v2 subset plans.
#   3. Atomic refusals for missing/ambiguous/stale probes, policy gates, payment privacy
#      floor, overlapping output roots, unbound ONVIF/UniFi routes, and tampered bindings
#      with zero canary leaks and zero camera/credential side effects.
#   4. Schema validation (`scripts/schema_validate.py`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_002_site_plan.sh"
e2e_init "vit_002_site_plan" "fss-vit-je36t.2" "$@"

export FSS_EXPECTED_ROSTER="vit002_differential_byte_identical_plans_avc_hevc_jpeg,vit002_approval_digest_sensitivity_and_v2_selected_subset,vit002_missing_ambiguous_and_stale_probe_refusals,vit002_policy_gates_payment_floor_and_unsupported_route_refusals,vit002_protected_onvif_and_unifi_differential_roundtrip"

e2e_cargo_test "fss-cli" "vit_002_site_plan_e2e_contract"

e2e_step "vit002_schema_validate" -- \
  python3 scripts/schema_validate.py
e2e_expect_exit "vit002_schema_validate" 0

e2e_summary
