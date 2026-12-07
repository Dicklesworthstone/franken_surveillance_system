#!/usr/bin/env bash
# End-to-end proof for DOC-007 (fss-x4a.5.7):
# Seven network isolation zones (source, vendor-lab, archive, model, notification,
# update, operator), capability/generation destination allowlists, anti-SSRF and
# DNS pinning, compromise containment (RISK-030), remote model privacy gate (RISK-026),
# resource pressure shedding, cancellation drain, crash/restart canonical persistence,
# policy migration/tombstoning/rollback, and fail-closed sanitized audit + tracing.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_007_network_zones_allowlist.sh"

e2e_init "doc_007_network_zones_allowlist" "fss-x4a.5.7" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "runtime_network_zone_unit_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-runtime --lib network_zone -- --nocapture
e2e_expect_exit "runtime_network_zone_unit_suite" 0

e2e_step "doc_007_network_zones_allowlist_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-runtime --test doc_007_network_zones_allowlist_contract -- --nocapture
e2e_expect_exit "doc_007_network_zones_allowlist_contract" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
