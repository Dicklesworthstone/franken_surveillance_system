#!/usr/bin/env bash
# QL-LAB-001 (local half) — deterministic lab replays, crash matrix, recovery, ingest, and
# TEST-SCHEDULE-001 cancellation/fault schedule exploration contracts.
#
# Cold-process tests over the lab runtime; no camera or provider is contacted.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi
"${RUN[@]}" cargo --offline test --locked -q -p fss-runtime \
  --test asupersync_admission_contract \
  --test asupersync_lab_fault_campaign \
  --test authority_scope_contract \
  --test cancellation_completion_contract \
  --test doc_019_service_lifecycle \
  --test drained_blocking_contract \
  --test durable_effect_contract \
  --test effect_authority_contract \
  --test effect_proof_contract \
  --test formal_001_region_closure_conformance \
  --test fss_057_live_preview_fanout_contract \
  --test lab_schedule_exploration \
  --test lease_contract \
  --test owned_execution_contract \
  --test runtime_contract \
  --test task_effect_contract \
  --test test_schedule_001_proof_family
"${RUN[@]}" cargo --offline test --locked -q -p fss-cli \
  --test lab_cli \
  --test lab_crash_matrix_cli \
  --test lab_decode_cli \
  --test lab_file_activity_cli \
  --test lab_ingest_cli \
  --test lab_real_crates \
  --test lab_recover_cli \
  --test ns_4_exact_tuple_drift_cli_e2e_contract \
  --test doc_019_service_cli_e2e_contract \
  --test doc_028_adapter_compat_cli_e2e_contract \
  --test vit_001_site_e2e_contract \
  --test vit_012_qsr_e2e_contract \
  --test vit_019_clock_check_e2e_contract \
  --test vit_022_recorder_retrieval_cli_e2e_contract
"${RUN[@]}" cargo --offline test --locked -q -p fss-reference \
  --test packet_fault_injector_contract \
  --test ns_4_exact_tuple_drift_contract
