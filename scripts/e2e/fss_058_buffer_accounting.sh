#!/usr/bin/env bash
# FSS-058 (`fss-x4a.12.7`) E2E verification: deterministic decoded-frame and tensor buffer
# accounting (pre-allocation aligned checked reservations, quiescence leak enforcement,
# shared-storage deduplication, per-class/per-generation/per-owner balances & ceilings,
# integer basis-point pressure bands/tiers, peak watermarks, idempotent replay/conflict,
# stale-generation & revocation fences, authority refusal, laboratory-digest quarantine,
# canonical snapshots, drain, indeterminate, permanent quarantine, and cancellation).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_058_buffer_accounting.sh"

e2e_init "fss_058_buffer_accounting" "fss-x4a.12.7" "$@"

FSS_EXPECTED_ROSTER="tensor_and_frame_accounting_deterministic_quiescent,shared_storage_deduplication_and_refcount_release,pressure_bands_and_scoped_ceilings,idempotent_replay_conflict_and_rollback,stale_authority_lab_cancel_drain_indeterminate_quarantine" \
  e2e_cargo_test "fss-tensor" "buffer_accounting_contract"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "fss_058_buffer_accounting_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-tensor --test fss_058_buffer_accounting_contract -- --nocapture
e2e_expect_exit "fss_058_buffer_accounting_contract" 0

e2e_summary
