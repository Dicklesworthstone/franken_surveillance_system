#!/usr/bin/env bash
# VIT-007 (`fss-vit-je36t.7`):
# RTSP and ONVIF Digest authentication on macOS & Linux: platform-explicit
# `O_NONBLOCK | O_NOFOLLOW` flags, Darwin XNU devfs `/dev/urandom` cross-verification
# against `/dev/random` and `/dev/null`/`/dev/zero` anti-spoofing, macOS `private_file`
# support for `fss-onvif`, real-process canonical CLI loopback RTSP & ONVIF Digest E2E,
# and zero-leak secret hygiene audit.
#
# No-Claim: verifies live Linux native execution + canonical CLI loopback RTSP/ONVIF Digest
# flows + deterministic unit/contract verification of Darwin ABI flags and XNU `/dev/urandom`
# verification rules; on-Darwin kernel execution requires a native macOS build host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_007_digest_macos.sh"
e2e_init "vit_007_digest_macos" "fss-vit-je36t.7" "$@"

export FSS_EXPECTED_ROSTER="vit007_darwin_and_linux_entropy_and_open_flags_contract,vit007_canonical_cli_rtsp_digest_loopback_e2e,vit007_canonical_cli_onvif_digest_loopback_e2e,vit007_malformed_stale_and_duplicate_refusals_fail_closed"
e2e_cargo_test "fss-cli" "vit_007_digest_macos_e2e"

e2e_summary
