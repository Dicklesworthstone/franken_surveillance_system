#!/usr/bin/env bash
# End-to-end proof for FSS-092 (`fss-x4a.17.5`):
# Uncertainty-aware privacy-mask reprojection with provably conservative safety margins
# (camera-local, cross-camera via ExtrinsicsCertificate, world-anchored, Brown-Conrady &
# Kannala-Brandt edge subdivisions, 2D calibration/crop migration), metamorphic margin
# monotonicity & 100-trial 3-sigma perturbation zero-leak proof, MaskBinding luma/RGB redaction
# enforcement, effective coverage impact, fail-closed calibration gating (drift/expiry/
# near-plane/excessive-margin full-frame redaction), two-phase commit/reconcile &
# EffectCoordinator rollback, durable FSSPMR01 snapshot crash/restart + 1-byte tamper refusal,
# and existing ingest::privacy_mask unit suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_092_privacy_mask_reprojection.sh"

e2e_init "fss_092_privacy_mask_reprojection" "fss-x4a.17.5" "$@"

e2e_cargo_test "fss-reference" "privacy_mask_reprojection_contract"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "privacy_mask_reprojection_unit_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-reference --lib privacy_mask_reprojection -- --nocapture
e2e_expect_exit "privacy_mask_reprojection_unit_suite" 0

e2e_step "fss_092_privacy_mask_reprojection_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-reference --test fss_092_privacy_mask_reprojection_contract -- --nocapture
e2e_expect_exit "fss_092_privacy_mask_reprojection_contract" 0

e2e_step "ingest_privacy_mask_policy_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-reference --lib ingest::privacy_mask::tests -- --nocapture
e2e_expect_exit "ingest_privacy_mask_policy_suite" 0

e2e_step "fss_091_upstream_calibration_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-reference --test fss_091_calibration_invalidators_rollback_contract -- --nocapture
e2e_expect_exit "fss_091_upstream_calibration_contract" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
