#!/usr/bin/env bash
# privacy claim lane — privacy masking, deletion SLO (SLO-DELETE-001), FLDT rights verdict
# leases (VIT-010), and payment-zone compliance (VIT-011) contracts. No provider or device is contacted.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi
"${RUN[@]}" cargo --offline test -q -p fss-reference \
  --test deletion_audit_role_contract \
  --test deletion_batches_contract \
  --test deletion_belief_admission_contract \
  --test deletion_belief_contract \
  --test deletion_effect_lifecycle_contract \
  --test deletion_index_proof_contract \
  --test slo_delete_001_qualification_contract \
  --test vit_010_rights_lease_contract \
  --test vit_011_payment_zone_contract
"${RUN[@]}" cargo --offline test -q -p fss-cli \
  --test deletion_scope_cli_contract \
  --test privacy_mask_cli_contract \
  --test raw_export_privacy_cli_contract \
  --test vit_010_rights_lease_e2e_contract \
  --test vit_011_payment_zone_e2e_contract
