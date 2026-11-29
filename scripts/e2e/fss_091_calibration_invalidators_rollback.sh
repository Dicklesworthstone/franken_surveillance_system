#!/usr/bin/env bash
# End-to-end proof for FSS-091 (fss-x4a.17.4):
# Calibration invalidators (movement, optics, crop/resolution drift, hardware/firmware drift,
# intrinsics & extrinsics reprojection contradiction, validity expiry, clock-sync skew/offset
# drift, owner revocation), automatic cascading cross-camera extrinsics withdrawal, two-phase
# EffectCoordinator activation & safe rollback with permanent tombstone enforcement, durable
# FSSCAL01 snapshot crash/restart + 1-byte tamper refusal, and existing ReferenceDeployment
# owner-withdrawal & cold coverage/orient/follow cascade suites.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_091_calibration_invalidators_rollback.sh"

e2e_init "fss_091_calibration_invalidators_rollback" "fss-x4a.17.4" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "calibration_lifecycle_unit_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-reference --lib calibration_lifecycle -- --nocapture
e2e_expect_exit "calibration_lifecycle_unit_suite" 0

e2e_step "fss_091_calibration_invalidators_rollback_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-reference --test fss_091_calibration_invalidators_rollback_contract -- --nocapture
e2e_expect_exit "fss_091_calibration_invalidators_rollback_contract" 0

e2e_step "calibration_invalidation_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-reference --test calibration_invalidation_contract -- --nocapture
e2e_expect_exit "calibration_invalidation_contract" 0

e2e_step "calibration_invalidation_coverage_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-reference --test calibration_invalidation_coverage_contract -- --nocapture
e2e_expect_exit "calibration_invalidation_coverage_contract" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
