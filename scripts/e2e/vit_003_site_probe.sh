#!/usr/bin/env bash
# VIT-003 (`fss-vit-je36t.3`):
# `fss site probe` end-to-end loopback proof through the canonical `fss` binary.
#
# Exercises:
#   1. Approval gate: preview and mismatched `--approve` never contact the camera or read
#      credentials.
#   2. Approved live loopback RTSP probes (`OPTIONS -> DESCRIBE -> SETUP -> PLAY -> TEARDOWN`)
#      across AVC (with SHA-256 Digest auth on Linux), HEVC, and JPEG, feeding emitted
#      `fss.site_probe_receipt.v1` receipts directly into `fss site plan` with zero media
#      retention and zero canary leaks.
#   3. Fault matrix: lost TEARDOWN ACK, mid-stream SSRC switch, cadence drift, malformed SDP,
#      and unsolicited Digest challenge fail closed with accurate `remote_session_may_exist`.
#   4. `--output session` JPEG reconstruction proof and missing-credential fail-before-connect.
#   5. Schema validation (`scripts/schema_validate.py`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_003_site_probe.sh"
e2e_init "vit_003_site_probe" "fss-vit-je36t.3" "$@"

export FSS_EXPECTED_ROSTER="vit003_preview_and_mismatched_approval_never_contact_camera_or_read_credentials,vit003_approved_rtsp_probe_avc_hevc_jpeg_and_digest_auth_to_plan,vit003_fault_matrix_teardown_loss_sender_switch_cadence_and_bad_sdp,vit003_session_output_and_missing_credential_refusal"

e2e_cargo_test "fss-cli" "vit_003_site_probe_e2e_contract"

e2e_step "vit003_schema_validate" -- \
  python3 scripts/schema_validate.py
e2e_expect_exit "vit003_schema_validate" 0

e2e_summary
