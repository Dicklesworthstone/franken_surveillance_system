#!/usr/bin/env bash
# Shared native event-explanation, localization, counterfactual, and custody checks.
# Keeps all command logic in-tree so .github/workflows/event-explanations.yml stays a
# portable specification with no unique workflow-only logic (FSS-193).
set -euo pipefail

cd "$(dirname "$0")/.."

TOOLCHAIN="${FSS_TOOLCHAIN:-+nightly-2026-12-07}"
STAGE="${1:-all}"

run_localization_custody() {
  cargo "${TOOLCHAIN}" test --locked --offline --no-fail-fast \
    -p fss-reference \
    --test agent_localizations_contract \
    --test immutable_retained_localization_contract \
    --test recorded_twin_localization_contract
}

run_localization_cli() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss legacy_bins::fss_file::localization_replay:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline --no-fail-fast -p fss-cli \
    --test localizations_query_cli_contract \
    --test retained_localization_cli \
    --test retained_localization_immutable_cli || status=1
  return "${status}"
}

run_source_loss() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib event_counterfactual:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --lib orient_cmd::what_if:: || status=1
  return "${status}"
}

run_alert() {
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib alert_tests::
}

run_lineage() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib agent_orient::tests || status=1
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-reference --lib ingest::long_event_replay:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline --no-fail-fast -p fss-reference \
    --test agent_event_changes_contract \
    --test agent_report_catalog_contract \
    --test agent_sources_contract \
    --test long_event_replay_immutable_contract || status=1
  return "${status}"
}

run_transport() {
  local status=0
  cargo "${TOOLCHAIN}" test --locked --offline -p fss-cli --bin fss legacy_bins::fss_event::replay:: || status=1
  cargo "${TOOLCHAIN}" test --locked --offline --no-fail-fast -p fss-cli \
    --bin fss-mcp \
    --test event_counterfactual_cli_contract \
    --test explain_fusion_cli_contract \
    --test event_changes_cli_contract \
    --test explain_support_cli_contract \
    --test explain_custody_cli \
    --test sources_query_cli_contract \
    --test long_event_replay_cli || status=1
  return "${status}"
}

case "${STAGE}" in
  localization-custody)
    run_localization_custody
    ;;
  localization-cli)
    run_localization_cli
    ;;
  source-loss)
    run_source_loss
    ;;
  alert)
    run_alert
    ;;
  lineage)
    run_lineage
    ;;
  transport)
    run_transport
    ;;
  all)
    overall=0
    run_localization_custody || overall=1
    run_localization_cli || overall=1
    run_source_loss || overall=1
    run_alert || overall=1
    run_lineage || overall=1
    run_transport || overall=1
    exit "${overall}"
    ;;
  *)
    echo "Usage: $0 [all|localization-custody|localization-cli|source-loss|alert|lineage|transport]" >&2
    exit 2
    ;;
esac
