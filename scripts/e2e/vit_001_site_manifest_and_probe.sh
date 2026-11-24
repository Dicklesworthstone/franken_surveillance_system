#!/usr/bin/env bash
# VIT-001 (`fss-vit-je36t.1`):
# Site camera manifest (`fss.site_camera_manifest.v1`) and probe-receipt
# (`fss.site_probe_receipt.v1`) schemas + sans-IO parser end-to-end proof through
# the canonical `fss` CLI binary.
#
# Exercises:
#   1. Canonical `fss site validate`, `fss site probe-file` (AVC/HEVC/JPEG fixtures),
#      and `fss site plan` round-trip with determinism, refusal matrix (malformed JSON,
#      bounds, inline credentials/secrets, DNS peers, duplicates, stale manifest,
#      source mismatch, out-of-bounds masks, bowtie polygons), and zero-leak / zero-side-effect checks.
#   2. JSON Schema validation across all registered schemas (`scripts/schema_validate.py`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_001_site_manifest_and_probe.sh"
e2e_init "vit_001_site_manifest_and_probe" "fss-vit-je36t.1" "$@"

export FSS_EXPECTED_ROSTER="vit001_canonical_manifest_validate_and_determinism,vit001_probe_file_avc_hevc_jpeg_and_plan_roundtrip,vit001_malformed_bounds_and_unknown_field_secret_refusals,vit001_stale_manifest_duplicate_and_source_mismatch_refusals,vit001_payment_zone_mask_and_all_source_kinds"

e2e_cargo_test "fss-cli" "vit_001_site_e2e_contract"

e2e_step "vit001_schema_validate" -- \
  python3 scripts/schema_validate.py
e2e_expect_exit "vit001_schema_validate" 0

e2e_summary
