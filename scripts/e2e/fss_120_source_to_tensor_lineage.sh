#!/usr/bin/env bash
# FSS-120 (`fss-x4a.12.19`) E2E verification: source-to-tensor span and transform lineage
# (checked SourceByteSpan bounds, Decode-led hash-chained scalar TransformStep execution +
# deterministic replay verification + inverse coordinate back-projection with privacy redaction
# transparency, metamorphic composed-crop equivalence, canonical Tensor digest verification,
# non-inheritance of source custody, forbidden latest refusal, adversarial forgery gauntlet,
# atomic FSS-058 BufferAccountingLedger binding/rollback, work-budget ceilings, and stale/auth/
# cancel/indeterminate/quarantine fail-closed behavior).
#
# No-Claim: verifies deterministic pure-Rust scalar source-to-tensor span/transform lineage in
# fss-tensor; does not certify SIMD/GPU transform kernels (FSS-123) or GATE-040 authority.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_120_source_to_tensor_lineage.sh"

e2e_init "fss_120_source_to_tensor_lineage" "fss-x4a.12.19" "$@"

FSS_EXPECTED_ROSTER="full_chain_replay_and_backprojection,metamorphic_composed_crops_equivalence,adversarial_forgery_gauntlet,fss_058_accounted_lineage_binding,work_budget_and_invalid_transforms,stale_auth_cancel_indeterminate_quarantine" \
  e2e_cargo_test "fss-tensor" "source_to_tensor_lineage_contract"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "fss_120_source_to_tensor_lineage_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-tensor --test fss_120_source_to_tensor_lineage_contract -- --nocapture
e2e_expect_exit "fss_120_source_to_tensor_lineage_contract" 0

e2e_summary
