#!/usr/bin/env bash
# agent claim lane — agent effect, semantic hydration (FSS-210), and rehearsal contracts over on-disk state.
# No provider or device is contacted.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi
"${RUN[@]}" cargo --offline test -q -p fss-core \
  --test provenance_contract \
  --test derived_belief_contract \
  --test context_pack_and_compression_receipt_contract \
  --test context_metadata_identity_contract \
  --test context_expansion_metadata_contract \
  --test context_expansion_binding_contract \
  --test slo_agent_accretion_001_qualification_contract \
  --test slo_agent_compression_001_qualification_contract \
  --test slo_agent_decision_001_qualification_contract \
  --test slo_agent_resume_001_qualification_contract \
  --test slo_agent_robustness_001_qualification_contract \
  --test slo_cost_001_qualification_contract \
  --test slo_cost_002_qualification_contract \
  --test slo_query_001_qualification_contract \
  --test semantic_hydration_contract \
  --test hydration_admission_contract \
  --test hydration_availability_contract \
  --test hydration_cursor_contract \
  --test hydration_subject_binding_contract
"${RUN[@]}" cargo --offline test -q -p fss-reference \
  --test fss_210_semantic_hydration_contract \
  --test agent_event_hydration_contract \
  --test hydration_catalog_contract \
  --test source_hydration_contract \
  --test slo_agent_001_qualification_contract \
  --test slo_agent_orient_001_qualification_contract \
  --test slo_agent_follow_001_qualification_contract \
  --test slo_agent_handoff_001_qualification_contract
"${RUN[@]}" cargo --offline test -q -p fss-runtime \
  --test fss_178_durable_mcp_task_projection_contract \
  --test fss_180_no_mcp_escape_hatches_contract \
  --test slo_agent_obligation_001_qualification_contract
"${RUN[@]}" cargo --offline test -q -p fss-cli \
  --test agent_effect_cli_contract \
  --test agent_rehearsal_contract \
  --test event_hydration_query_cli_contract \
  --test fss_177_mcp_request_regions_contract \
  --test fss_179_protocol_taint_conformance \
  --test hydration_rehearsal
