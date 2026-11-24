#!/usr/bin/env bash
# VIT-004 (`fss-vit-je36t.4`):
# UniFi Protect (`unifi_protect`) site compilation, export-state refusals, and live loopback
# RTSP probing end-to-end proof through the canonical `fss` and `fss-capture-rtsp` binaries.
#
# Exercises:
#   1. Differential byte-identical `native_plan` and `native_approval` equivalence against
#      `fss-capture-rtsp from-unifi` across `main` (`high`/`medium`/`low`) and `package`
#      (`hasPackageCamera: true`) views for AVC and HEVC in whole-site (`v1`) and `--source` (`v2`) plans.
#   2. Export-state refusal matrix: disabled (`null`), missing quality key, RTSPS-only without
#      silent downgrade, package without `hasPackageCamera: true`, and inline API key/header smuggling.
#   3. Live loopback RTSP harness: `fss site probe --unifi-bindings ... --receipt-file ...`
#      (preview -> exact `--approve` -> `OPTIONS..TEARDOWN` -> create-only `0600` receipt array +
#      redacted `fss.site_unifi_probe_result.v1`) feeding directly into `fss site plan` and
#      matching `fss-capture-rtsp from-unifi` byte-for-byte.
#   4. Private-file hygiene (`0644`, symlink, hardlink, tampered digest, replacement inode
#      sensitivity) with zero stream-token, camera-ID/name, or API-key leaks.
#   5. Schema validation (`scripts/schema_validate.py`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_004_unifi_protect_site.sh"
e2e_init "vit_004_unifi_protect_site" "fss-vit-je36t.4" "$@"

export FSS_EXPECTED_ROSTER="vit004_compiler_differential_main_and_package_avc_hevc,vit004_export_state_refusals_disabled_missing_rtsps_and_unprivileged_package,vit004_live_loopback_unifi_probe_to_plan_and_capture_parity,vit004_private_file_hygiene_replacement_sensitivity_and_no_leaks"

e2e_cargo_test "fss-cli" "vit_004_unifi_site_e2e_contract"

e2e_step "vit004_schema_validate" -- \
  python3 scripts/schema_validate.py
e2e_expect_exit "vit004_schema_validate" 0

e2e_summary
