#!/usr/bin/env bash
# End-to-end proof for DOC-044 (fss-x4a.5.44):
# Privacy-safe tracing, append-only hash-chained audit, multidimensional health
# telemetry (§26.2), bounded-cardinality metrics, adversarial secret/media/prompt
# leak containment, six-scenario incident reconstruction (proving telemetry alone
# cannot certify success), and sanitized reproducible support bundles (§26.5).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_044_observability_audit_telemetry.sh"

e2e_init "doc_044_observability_audit_telemetry" "fss-x4a.5.44" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "observability_unit_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-runtime --lib observability -- --nocapture
e2e_expect_exit "observability_unit_suite" 0

e2e_step "doc_044_observability_audit_telemetry_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-runtime --test doc_044_observability_audit_telemetry_contract -- --nocapture
e2e_expect_exit "doc_044_observability_audit_telemetry_contract" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
