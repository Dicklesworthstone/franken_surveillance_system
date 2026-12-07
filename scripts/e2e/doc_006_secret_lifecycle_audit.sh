#!/usr/bin/env bash
# End-to-end proof for DOC-006 (fss-x4a.5.6):
# Platform secret providers, capability-scoped reveal/use, fenced lease expiry,
# rotation, revocation, idempotency, cancellation drain, crash/restart persistence,
# cross-provider migration, fail-closed append-only audit, redacted diagnostics,
# and zero-secret fixtures verified clean against CanaryLeakScanner.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_006_secret_lifecycle_audit.sh"

e2e_init "doc_006_secret_lifecycle_audit" "fss-x4a.5.6" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "vault_unit_and_lifecycle_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-vault --lib -- --nocapture
e2e_expect_exit "vault_unit_and_lifecycle_suite" 0

e2e_step "vault_security_and_os_backend_contracts" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-vault --test vault_security_contract --test os_backend_contract -- --nocapture
e2e_expect_exit "vault_security_and_os_backend_contracts" 0

e2e_step "doc_006_secret_lifecycle_audit_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-vault --test doc_006_secret_lifecycle_audit_contract -- --nocapture
e2e_expect_exit "doc_006_secret_lifecycle_audit_contract" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
